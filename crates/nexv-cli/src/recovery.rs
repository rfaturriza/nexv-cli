//! A self-contained snapshot encrypted for offline recovery. Only one
//! environment's key is backed up. The device identity stays on the device.
use anyhow::{Result, ensure};
use nexv_crypto::{LockedBuffer, Sealed, derive_recovery_key, random};
use nexv_vault::{Config, Snapshot, storage};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Kit {
    format: u8,
    salt: [u8; 16],
    pub snapshot: Snapshot,
    wrapped: Sealed,
}

fn context(snapshot: &Snapshot, salt: &[u8; 16]) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&("nexv/v1/recovery", salt, snapshot))?)
}

const MAX_KIT: usize = 4_194_304;

impl Kit {
    pub fn generate(
        snapshot: &Snapshot,
        dek: &LockedBuffer,
        passphrase: &LockedBuffer,
        path: &Path,
    ) -> Result<()> {
        let salt = random()?;
        let key = derive_recovery_key(passphrase, &salt)?;
        let wrapped = Sealed::seal(&key, &context(snapshot, &salt)?, dek.expose())?;
        let kit = Self {
            format: 1,
            snapshot: snapshot.clone(),
            salt,
            wrapped,
        };
        let bytes = serde_json::to_vec(&kit)?;
        ensure!(bytes.len() <= MAX_KIT, "oversized recovery kit");
        storage::write_atomic(path, &bytes, true)
    }

    pub fn read(path: &Path) -> Result<Self> {
        let bytes = storage::read_limited(path, u64::try_from(MAX_KIT)?)?;
        let kit: Self = serde_json::from_slice(&bytes)?;
        ensure!(kit.format == 1, "unsupported recovery kit");
        kit.snapshot.validate()?;
        Ok(kit)
    }

    pub fn restore(
        &self,
        passphrase: &LockedBuffer,
        identity: &nexv_crypto::Identity,
    ) -> Result<(Config, Snapshot)> {
        let key = derive_recovery_key(passphrase, &self.salt)?;
        let original = self
            .wrapped
            .open(&key, &context(&self.snapshot, &self.salt)?)?;
        let owner = identity.public();
        let config = Config::new(owner.clone())?;
        let mut restored =
            Snapshot::create(config.scope(&self.snapshot.scope.environment)?, owner)?;
        // Generate a new project, new DEK and fresh ACL. Never resurrect
        // potentially revoked grants or approved commands from a backup.
        let fresh = restored.unlock(identity, nexv_sync::now()?)?;
        for name in self.snapshot.items.keys() {
            let value = self.snapshot.read(&original, name)?;
            restored.put(&fresh, name, value.expose())?;
        }
        restored.validate()?;
        Ok((config, restored))
    }
}
