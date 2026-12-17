//! Local, device-bound, signed write-ahead audit journal.
use anyhow::{Context, Result, ensure};
use nexv_crypto::{Identity, PublicDevice};
use nexv_vault::{Scope, storage};
use rusqlite::{Connection, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::path::Path;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

mod export;
pub use export::{Filter, Format, export};

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub timestamp: String,
    pub project_id: String,
    pub environment: String,
    pub operation: String,
    pub actor_type: String,
    pub device: String,
    pub pid: u32,
    pub parents: Vec<(u32, String)>,
    pub executable: Option<String>,
    pub variables: Vec<String>,
}

impl Event {
    /// # Errors
    /// Fails when the system time cannot be formatted.
    pub fn new(scope: &Scope, operation: &str, actor: &str, device: PublicDevice) -> Result<Self> {
        Ok(Self {
            timestamp: OffsetDateTime::now_utc().format(&Rfc3339)?,
            project_id: scope.project_id.clone(),
            environment: scope.environment.clone(),
            operation: operation.to_owned(),
            actor_type: actor.to_owned(),
            device: device.fingerprint(),
            pid: std::process::id(),
            parents: vec![],
            executable: None,
            variables: vec![],
        })
    }
}

#[derive(Debug, Serialize)]
pub struct Record {
    pub position: i64,
    #[serde(flatten)]
    pub event: Event,
    pub prev_hash: String,
    pub entry_hash: String,
    pub signature: String,
}

pub struct Audit {
    db: Connection,
    public: PublicDevice,
}

fn hash(prev: &[u8; 32], position: i64, event: &Event) -> Result<[u8; 32]> {
    let mut h = blake3::Hasher::new();
    h.update(prev);
    h.update(&serde_json::to_vec(&("nexv/v1/audit", position, event))?);
    Ok(*h.finalize().as_bytes())
}

fn witness(position: i64, digest: &[u8; 32]) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&(
        "nexv/v1/checkpoint",
        position,
        digest,
    ))?)
}

fn checkpoint(db: &Connection, public: PublicDevice) -> Result<(i64, [u8; 32])> {
    let (position, bytes, signature) = db
        .query_row(
            "SELECT position,digest,signature FROM checkpoint WHERE id=1",
            [],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, String>(2)?,
                ))
            },
        )
        .context("missing audit checkpoint")?;
    let digest = bytes.as_slice().try_into()?;
    public
        .verify(&witness(position, &digest)?, &signature)
        .context("invalid audit checkpoint")?;
    Ok((position, digest))
}

fn set_checkpoint(db: &Connection, id: &Identity, position: i64, digest: &[u8; 32]) -> Result<()> {
    let signature = id.sign(&witness(position, digest)?)?;
    db.execute(
        "INSERT OR REPLACE INTO checkpoint VALUES(1,?1,?2,?3)",
        params![position, digest.as_slice(), signature],
    )?;
    Ok(())
}

impl Audit {
    /// # Errors
    /// Requires private disk storage. Only new devices may initialize a log.
    pub fn open(dir: &Path, id: &Identity, initialize: bool) -> Result<Self> {
        let public = id.public();
        let path = dir.join(format!("audit-{}.sqlite", public.fingerprint()));
        let new = !path.try_exists()?;
        ensure!(!new || initialize, "missing audit database");
        let mut db = storage::database(&path)?;
        if new {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(
                "CREATE TABLE audit_events (
              position INTEGER PRIMARY KEY, payload BLOB NOT NULL, prev_hash BLOB NOT NULL,
              entry_hash BLOB NOT NULL, signature TEXT NOT NULL
            ) STRICT;
            CREATE TABLE checkpoint (id INTEGER PRIMARY KEY CHECK(id=1),position INTEGER NOT NULL,
              digest BLOB NOT NULL,signature TEXT NOT NULL) STRICT;
            CREATE TRIGGER reject_update BEFORE UPDATE ON audit_events
                BEGIN SELECT RAISE(ABORT,'append-only audit'); END;
            CREATE TRIGGER reject_delete BEFORE DELETE ON audit_events
                BEGIN SELECT RAISE(ABORT,'append-only audit'); END;",
            )?;
            set_checkpoint(&tx, id, 0, &[0; 32])?;
            tx.commit()?;
        }
        Ok(Self { db, public })
    }

    /// Commit intent before any corresponding secret access.
    ///
    /// # Errors
    /// Aborts on disk failure, mismatched identity, or an invalid journal tail.
    pub fn append(&mut self, id: &Identity, event: &Event) -> Result<()> {
        ensure!(
            id.public() == self.public && event.device == self.public.fingerprint(),
            "incorrect audit identity"
        );
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (position, prev) = checkpoint(&tx, self.public)?;
        let last: i64 = tx.query_row(
            "SELECT coalesce(max(position),0) FROM audit_events",
            [],
            |row| row.get(0),
        )?;
        ensure!(
            position == last,
            "audit tail mismatch at row {}",
            position.min(last) + 1
        );
        if position > 0 {
            let tail: Vec<u8> = tx.query_row(
                "SELECT entry_hash FROM audit_events WHERE position=?1",
                [position],
                |r| r.get(0),
            )?;
            ensure!(tail == prev, "modified audit tail at row {position}");
        }
        let next = position.checked_add(1).context("audit overflow")?;
        let digest = hash(&prev, next, event)?;
        let signature = id.sign(&digest)?;
        tx.execute(
            "INSERT INTO audit_events VALUES(?1,?2,?3,?4,?5)",
            params![
                next,
                serde_json::to_vec(event)?,
                prev.as_slice(),
                digest.as_slice(),
                signature
            ],
        )?;
        set_checkpoint(&tx, id, next, &digest)?;
        tx.commit()?;
        Ok(())
    }

    /// # Errors
    /// Validates canonical payloads, positions, hash links, signatures and the
    /// signed high-water mark in a single read transaction.
    pub fn verify(&mut self) -> Result<Vec<Record>> {
        let tx = self.db.transaction()?;
        let (last, head) = checkpoint(&tx, self.public)?;
        let mut stmt=tx.prepare("SELECT position,payload,prev_hash,entry_hash,signature FROM audit_events ORDER BY position")?;
        let mut rows = stmt.query([])?;
        let mut prev = [0u8; 32];
        let mut records = Vec::new();
        let mut expected = 1;
        while let Some(row) = rows.next()? {
            let record = verify_row(row, self.public, expected, &prev)
                .with_context(|| format!("invalid audit row {expected}"))?;
            hex::decode_to_slice(&record.entry_hash, &mut prev)?;
            records.push(record);
            expected += 1;
        }
        ensure!(
            last == expected - 1 && head == prev,
            "audit truncation or invalid checkpoint at row {expected}"
        );
        Ok(records)
    }
}

fn verify_row(
    row: &rusqlite::Row<'_>,
    public: PublicDevice,
    position: i64,
    prev: &[u8; 32],
) -> Result<Record> {
    ensure!(
        row.get::<_, i64>(0)? == position,
        "missing or reordered event"
    );
    let payload: Vec<u8> = row.get(1)?;
    let event: Event = serde_json::from_slice(&payload)?;
    ensure!(
        event.device == public.fingerprint() && serde_json::to_vec(&event)? == payload,
        "invalid event payload"
    );
    let digest = hash(prev, position, &event)?;
    ensure!(
        row.get::<_, Vec<u8>>(2)? == prev.as_slice() && row.get::<_, Vec<u8>>(3)? == digest,
        "invalid hash link"
    );
    let signature: String = row.get(4)?;
    public.verify(&digest, &signature)?;
    Ok(Record {
        position,
        event,
        prev_hash: hex::encode(prev),
        entry_hash: hex::encode(digest),
        signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexv_crypto::generate_key;

    fn test_scope() -> Scope {
        Scope {
            project_id: "a".repeat(64),
            environment: "prod".into(),
        }
    }

    #[test]
    fn append_verify_and_triggers_enforce_append_only_chain() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let data = temp.path().join("private");
        storage::private_dir(&data)?;
        let id = Identity::from_seed(&generate_key()?)?;
        let mut audit = Audit::open(&data, &id, true)?;
        let scope = test_scope();

        let mut e1 = Event::new(&scope, "set", "human", id.public())?;
        e1.variables = vec!["DB_URL".into()];
        audit.append(&id, &e1)?;

        let mut e2 = Event::new(&scope, "run", "ai_agent", id.public())?;
        e2.variables = vec!["DB_URL".into()];
        e2.executable = Some("cargo".into());
        audit.append(&id, &e2)?;

        let records = audit.verify()?;
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].position, 1);
        assert_eq!(records[1].prev_hash, records[0].entry_hash);

        assert!(
            audit
                .db
                .execute(
                    "UPDATE audit_events SET payload=payload WHERE position=1",
                    []
                )
                .is_err()
        );
        assert!(
            audit
                .db
                .execute("DELETE FROM audit_events WHERE position=2", [])
                .is_err()
        );

        let wrong = Identity::from_seed(&generate_key()?)?;
        assert!(audit.append(&wrong, &e1).is_err());
        Ok(())
    }

    #[test]
    fn one_bit_tamper_and_truncation_detected_with_row_context() -> Result<()> {
        for column in ["payload", "prev_hash", "entry_hash", "signature"] {
            let temp = tempfile::tempdir()?;
            let data = temp.path().join("private");
            storage::private_dir(&data)?;
            let id = Identity::from_seed(&generate_key()?)?;
            let mut audit = Audit::open(&data, &id, true)?;
            let scope = test_scope();
            audit.append(&id, &Event::new(&scope, "init", "human", id.public())?)?;
            audit.append(&id, &Event::new(&scope, "run", "human", id.public())?)?;

            audit.db.execute("DROP TRIGGER reject_update", [])?;
            match column {
                "payload" => {
                    let mut payload: Vec<u8> = audit.db.query_row(
                        "SELECT payload FROM audit_events WHERE position=2",
                        [],
                        |r| r.get(0),
                    )?;
                    // Flip 1 bit in the operation string inside canonical JSON payload.
                    let idx = payload
                        .windows(3)
                        .position(|w| w == b"run")
                        .expect("operation in payload");
                    payload[idx] ^= 1;
                    audit.db.execute(
                        "UPDATE audit_events SET payload=?1 WHERE position=2",
                        [payload],
                    )?;
                }
                "prev_hash" | "entry_hash" => {
                    let sql = format!("SELECT {column} FROM audit_events WHERE position=2");
                    let mut blob: Vec<u8> = audit.db.query_row(&sql, [], |r| r.get(0))?;
                    blob[0] ^= 1;
                    let update = format!("UPDATE audit_events SET {column}=?1 WHERE position=2");
                    audit.db.execute(&update, [blob])?;
                }
                "signature" => {
                    let sig: String = audit.db.query_row(
                        "SELECT signature FROM audit_events WHERE position=2",
                        [],
                        |r| r.get(0),
                    )?;
                    let mut raw = hex::decode(&sig)?;
                    raw[0] ^= 1;
                    audit.db.execute(
                        "UPDATE audit_events SET signature=?1 WHERE position=2",
                        [hex::encode(raw)],
                    )?;
                }
                _ => unreachable!(),
            }

            let err = format!("{:#}", audit.verify().unwrap_err());
            assert!(err.contains("row 2"), "column {column}: {err}");
        }

        // Checkpoint digest 1-bit tamper + row truncation checks
        let temp = tempfile::tempdir()?;
        let data = temp.path().join("private");
        storage::private_dir(&data)?;
        let id = Identity::from_seed(&generate_key()?)?;
        let mut audit = Audit::open(&data, &id, true)?;
        let scope = test_scope();
        audit.append(&id, &Event::new(&scope, "init", "human", id.public())?)?;
        audit.append(&id, &Event::new(&scope, "run", "human", id.public())?)?;

        let mut cp_digest: Vec<u8> =
            audit
                .db
                .query_row("SELECT digest FROM checkpoint WHERE id=1", [], |r| r.get(0))?;
        cp_digest[0] ^= 1;
        audit
            .db
            .execute("UPDATE checkpoint SET digest=?1 WHERE id=1", [&cp_digest])?;
        assert!(audit.verify().is_err());

        cp_digest[0] ^= 1;
        audit
            .db
            .execute("UPDATE checkpoint SET digest=?1 WHERE id=1", [&cp_digest])?;
        audit.db.execute("DROP TRIGGER reject_delete", [])?;
        audit
            .db
            .execute("DELETE FROM audit_events WHERE position=2", [])?;
        let err = format!("{:#}", audit.verify().unwrap_err());
        assert!(err.contains("truncation") || err.contains("row 2"), "{err}");
        Ok(())
    }
}
