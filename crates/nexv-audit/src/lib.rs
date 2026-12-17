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
