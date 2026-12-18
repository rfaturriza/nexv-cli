use super::{DEVICE_AAD, passphrase, read_file, verified};
use anyhow::{Context, Result, ensure};
use linux_keyutils::{KeyPermissionsBuilder, KeyRing, KeyRingIdentifier, Permission};
use nexv_crypto::{
    KEY_SIZE, LockedBuffer, PublicDevice, Sealed, derive_recovery_key, generate_key,
};
use nexv_vault::storage;
use std::path::Path;

fn name(public: &PublicDevice) -> String {
    format!("nexv-v1-{}", public.fingerprint())
}

fn ring() -> Result<KeyRing> {
    Ok(KeyRing::from_special_id(KeyRingIdentifier::Session, false)?)
}

/// # Errors
/// Requires an isolated Linux session keyring and a valid headless passphrase.
pub fn unlock(dir: &Path, stdin: bool, ttl: usize) -> Result<()> {
    ensure!(
        (1..=3600).contains(&ttl),
        "TTL must be between 1 and 3600 seconds"
    );
    let _guard = storage::exclusive_lock(&dir.join("device.lock"))?;
    let record = read_file(dir)?;
    let protected = record.protected.context("requires a headless device")?;
    let password = passphrase("Device passphrase: ", stdin, false)?;
    let key = derive_recovery_key(&password, &protected.salt)?;
    let seed = protected.seed.open(&key, DEVICE_AAD)?;
    verified(&seed, &record.public)?;
    let session = generate_key()?;
    let label = name(&record.public);
    let entry = ring()?.add_key(&label, session.expose())?;
    // Only store a usable encrypted session after the kernel accepted the TTL.
    let result = (|| -> Result<()> {
        entry.set_timeout(ttl)?;
        entry.set_perms(
            KeyPermissionsBuilder::builder()
                .posessor(Permission::ALL)
                .build(),
        )?;
        let wrapped = Sealed::seal(&session, label.as_bytes(), seed.expose())?;
        storage::write_atomic(
            &dir.join("session.json"),
            &serde_json::to_vec(&wrapped)?,
            false,
        )
    })();
    if result.is_err() {
        let _ = entry.revoke();
    }
    result
}

pub(super) fn load(dir: &Path, public: &PublicDevice) -> Result<Option<LockedBuffer>> {
    let path = dir.join("session.json");
    if !path.try_exists()? {
        return Ok(None);
    }
    let label = name(public);
    let Ok(ring) = ring() else { return Ok(None) };
    let Ok(entry) = ring.search(&label) else {
        return Ok(None);
    };
    let mut key = LockedBuffer::new(KEY_SIZE)?;
    ensure!(
        entry.read(key.expose_mut())? == KEY_SIZE,
        "invalid session key"
    );
    let wrapped: Sealed = serde_json::from_slice(&storage::read_limited(&path, 16384)?)?;
    Ok(Some(wrapped.open(&key, label.as_bytes())?))
}

/// # Errors
/// Returns filesystem or kernel errors during explicit session revocation.
pub fn lock(dir: &Path) -> Result<()> {
    let _guard = storage::exclusive_lock(&dir.join("device.lock"))?;
    let record = read_file(dir)?;
    let path = dir.join("session.json");
    if path.try_exists()? {
        std::fs::remove_file(path)?;
    }
    if let Ok(entry) = ring()?.search(&name(&record.public)) {
        entry.revoke()?;
    }
    Ok(())
}
