use crate::{Scope, Snapshot, storage};
use anyhow::{Result, ensure};
use nexv_crypto::{AlgSuite, Identity};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The last state independently verified against the signed remote history.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Head {
    pub revision: u64,
    pub hash: String,
    pub state: Snapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cache {
    pub state: Snapshot,
    pub base: Option<Head>,
    pub directory: PathBuf,
    #[serde(skip)]
    generation: i64,
}

impl Cache {
    #[must_use]
    pub fn new(state: Snapshot, directory: &Path) -> Self {
        Self {
            state,
            base: None,
            directory: directory.into(),
            generation: 0,
        }
    }

    fn validate(&self, scope: &Scope) -> Result<()> {
        ensure!(&self.state.scope == scope, "vault scope mismatch");
        self.state.validate()?;
        if let Some(head) = &self.base {
            ensure!(
                &head.state.scope == scope && head.revision > 0 && head.hash.len() == 64,
                "invalid saved revision"
            );
            head.state.validate()?;
        }
        Ok(())
    }
}

pub struct Repository(Connection);

fn message(generation: i64, bytes: &[u8]) -> blake3::Hash {
    let mut hash = blake3::Hasher::new_derive_key("nexv/v1/local");
    hash.update(&generation.to_be_bytes());
    hash.update(bytes);
    hash.finalize()
}

impl Repository {
    /// # Errors
    /// Requires private storage with a writable WAL.
    pub fn open(dir: &Path) -> Result<Self> {
        let db = storage::database(&dir.join("vault.sqlite"))?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS environments (
               project TEXT NOT NULL, environment TEXT NOT NULL, device TEXT NOT NULL,
               generation INTEGER NOT NULL CHECK(generation > 0), state BLOB NOT NULL, signature TEXT NOT NULL,
               alg_suite INTEGER NOT NULL DEFAULT 1 CHECK(alg_suite IN (1, 2)),
               PRIMARY KEY(project,environment,device)
            ) STRICT;",
        )?;
        let mut stmt = db.prepare("PRAGMA table_info(environments)")?;
        let mut has_alg_suite = false;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            if row.get::<_, String>(1)? == "alg_suite" {
                has_alg_suite = true;
                break;
            }
        }
        drop(rows);
        drop(stmt);
        if !has_alg_suite {
            db.execute_batch(
                "ALTER TABLE environments ADD COLUMN alg_suite INTEGER NOT NULL DEFAULT 1 CHECK(alg_suite IN (1, 2));",
            )?;
        }
        Ok(Self(db))
    }

    /// # Errors
    /// Verifies local state before trusting cached metadata or wrapped keys.
    pub fn load(&self, scope: &Scope, identity: &Identity) -> Result<Option<Cache>> {
        let public = identity.public();
        let row=self.0.query_row(
            "SELECT generation,state,signature,alg_suite FROM environments WHERE project=?1 AND environment=?2 AND device=?3",
            params![scope.project_id,scope.environment,public.fingerprint()],
            |r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?))
        ).optional()?;
        let Some((generation, bytes, sig, suite_raw)) = row else {
            return Ok(None);
        };
        public.verify(message(generation, &bytes).as_bytes(), &sig)?;
        let mut cache: Cache = serde_json::from_slice(&bytes)?;
        let col_suite = AlgSuite::from_u8(u8::try_from(suite_raw)?)?;
        ensure!(
            col_suite == cache.state.alg_suite,
            "vault column suite mismatch"
        );
        cache.validate(scope)?;
        cache.generation = generation;
        Ok(Some(cache))
    }

    /// # Errors
    /// Compare-and-swap rejects concurrent writes, including duplicate initialization.
    pub fn save(&self, cache: &mut Cache, identity: &Identity) -> Result<()> {
        let scope = &cache.state.scope;
        cache.validate(scope)?;
        let generation = cache
            .generation
            .checked_add(1)
            .ok_or_else(|| anyhow::anyhow!("generation overflow"))?;
        let bytes = serde_json::to_vec(&cache)?;
        let signature = identity.sign(message(generation, &bytes).as_bytes())?;
        let alg_suite = i64::from(cache.state.alg_suite.as_u8());
        let args = params![
            scope.project_id,
            scope.environment,
            identity.public().fingerprint(),
            generation,
            bytes,
            signature,
            alg_suite
        ];
        let changed = if cache.generation == 0 {
            self.0.execute(
                "INSERT OR IGNORE INTO environments (project,environment,device,generation,state,signature,alg_suite) VALUES (?1,?2,?3,?4,?5,?6,?7)",
                args,
            )?
        } else {
            self.0.execute(
                "UPDATE environments SET generation=?4, state=?5, signature=?6, alg_suite=?7
                          WHERE project=?1 AND environment=?2 AND device=?3 AND generation=?4-1",
                args,
            )?
        };
        ensure!(
            changed == 1,
            "local environment changed, reload before saving"
        );
        cache.generation = generation;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexv_crypto::generate_key;

    #[test]
    fn cas_generation_conflict_and_signature_tamper_detection() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("private");
        storage::private_dir(&dir)?;
        let repo = Repository::open(&dir)?;
        let id = Identity::from_seed(&generate_key()?)?;
        let scope = Scope {
            project_id: "b".repeat(64),
            environment: "dev".into(),
        };
        let state = Snapshot::create(scope.clone(), id.public())?;
        let mut first = Cache::new(state, &dir);
        repo.save(&mut first, &id)?;
        let mut outdated = first.clone();
        outdated.generation = 1;

        let dek = first.state.unlock(&id, 100)?;
        first.state.put(&dek, "TOKEN", b"fresh-secret")?;
        repo.save(&mut first, &id)?;
        assert!(repo.save(&mut outdated, &id).is_err());

        let loaded = repo.load(&scope, &id)?.expect("saved cache");
        assert_eq!(loaded.state, first.state);

        let wrong_scope = Scope {
            project_id: "c".repeat(64),
            environment: "dev".into(),
        };
        assert!(repo.load(&wrong_scope, &id)?.is_none());

        let db = storage::database(&dir.join("vault.sqlite"))?;
        db.execute(
            "UPDATE environments SET signature = '00' || substr(signature, 3)",
            [],
        )?;
        assert!(repo.load(&scope, &id).is_err());
        Ok(())
    }

    #[test]
    fn migrates_v1_sqlite_table_idempotently_and_preserves_data() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("private");
        storage::private_dir(&dir)?;

        let id = Identity::from_seed(&generate_key()?)?;
        let scope = Scope {
            project_id: "d".repeat(64),
            environment: "prod".into(),
        };
        let mut v1_state = Snapshot::create_with_suite(
            scope.clone(),
            id.public_v1(),
            AlgSuite::V1X25519Aes256Gcm,
        )?;
        let dek = v1_state.unlock(&id, 100)?;
        v1_state.put(&dek, "LEGACY_SECRET", b"migrated-ok")?;
        let cache = Cache::new(v1_state, &dir);
        let bytes = serde_json::to_vec(&cache)?;
        let sig = id.sign(message(1, &bytes).as_bytes())?;

        // Create authentic 6-column v1 vault.sqlite without alg_suite column.
        let legacy_db = storage::database(&dir.join("vault.sqlite"))?;
        legacy_db.execute_batch(
            "CREATE TABLE environments (
               project TEXT NOT NULL, environment TEXT NOT NULL, device TEXT NOT NULL,
               generation INTEGER NOT NULL CHECK(generation > 0), state BLOB NOT NULL, signature TEXT NOT NULL,
               PRIMARY KEY(project,environment,device)
            ) STRICT;",
        )?;
        legacy_db.execute(
            "INSERT INTO environments VALUES (?1,?2,?3,1,?4,?5)",
            params![
                scope.project_id,
                scope.environment,
                id.public_v1().fingerprint(),
                bytes,
                sig
            ],
        )?;
        drop(legacy_db);

        // Opening twice runs idempotent ALTER TABLE migration and preserves the v1 row.
        let repo = Repository::open(&dir)?;
        let repo_again = Repository::open(&dir)?;
        let mut loaded = repo_again.load(&scope, &id)?.expect("migrated v1 row");
        assert_eq!(loaded.state.alg_suite, AlgSuite::V1X25519Aes256Gcm);
        assert_eq!(
            loaded
                .state
                .read(&loaded.state.unlock(&id, 100)?, "LEGACY_SECRET")?
                .expose(),
            b"migrated-ok"
        );

        // Upgrading in-place updates both Snapshot and SQLite alg_suite column to 2.
        loaded.state = loaded.state.upgrade_pq(&id, 100, false)?;
        repo.save(&mut loaded, &id)?;
        let reloaded = repo.load(&scope, &id)?.expect("upgraded v2 row");
        assert_eq!(
            reloaded.state.alg_suite,
            AlgSuite::V2X25519MlKem768Aes256Gcm
        );
        Ok(())
    }
}
