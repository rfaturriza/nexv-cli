use crate::{Scope, Snapshot, storage};
use anyhow::{Result, ensure};
use nexv_crypto::Identity;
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
        db.execute_batch("CREATE TABLE IF NOT EXISTS environments (
           project TEXT NOT NULL, environment TEXT NOT NULL, device TEXT NOT NULL,
           generation INTEGER NOT NULL CHECK(generation > 0), state BLOB NOT NULL, signature TEXT NOT NULL,
           PRIMARY KEY(project,environment,device)
        ) STRICT;")?;
        Ok(Self(db))
    }

    /// # Errors
    /// Verifies local state before trusting cached metadata or wrapped keys.
    pub fn load(&self, scope: &Scope, identity: &Identity) -> Result<Option<Cache>> {
        let public = identity.public();
        let row=self.0.query_row(
            "SELECT generation,state,signature FROM environments WHERE project=?1 AND environment=?2 AND device=?3",
            params![scope.project_id,scope.environment,public.fingerprint()],
            |r|Ok((r.get::<_,i64>(0)?,r.get::<_,Vec<u8>>(1)?,r.get::<_,String>(2)?))
        ).optional()?;
        let Some((generation, bytes, sig)) = row else {
            return Ok(None);
        };
        public.verify(message(generation, &bytes).as_bytes(), &sig)?;
        let mut cache: Cache = serde_json::from_slice(&bytes)?;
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
        let args = params![
            scope.project_id,
            scope.environment,
            identity.public().fingerprint(),
            generation,
            bytes,
            signature
        ];
        let changed = if cache.generation == 0 {
            self.0.execute(
                "INSERT OR IGNORE INTO environments VALUES (?1,?2,?3,?4,?5,?6)",
                args,
            )?
        } else {
            self.0.execute(
                "UPDATE environments SET generation=?4, state=?5, signature=?6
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
}
