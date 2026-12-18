//! Device credentials. Native storage is the default and never silently
//! falls back to a file after an operating system error.
use anyhow::{Context, Result, anyhow, ensure};
use nexv_crypto::{
    Identity, LockedBuffer, PublicDevice, Sealed, derive_recovery_key, generate_key, random,
};
use nexv_vault::storage;
use serde::{Deserialize, Serialize};
use std::{
    io::{self, Read},
    path::Path,
};
use zeroize::Zeroizing;

#[cfg(target_os = "linux")]
mod session;

const DEVICE_AAD: &[u8] = b"nexv/v1/headless-device";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceFile {
    public: PublicDevice,
    protected: Option<Protected>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Protected {
    salt: [u8; 16],
    seed: Sealed,
}

#[derive(Clone, Copy, Default)]
pub struct Options {
    pub headless: bool,
    pub passphrase_stdin: bool,
}

fn read_line_locked(mut reader: impl Read, limit: usize) -> Result<LockedBuffer> {
    let mut data = LockedBuffer::new(limit + 2)?;
    let mut count = 0;
    loop {
        ensure!(count < data.expose().len(), "input exceeds size limit");
        if reader.read(&mut data.expose_mut()[count..=count])? == 0 {
            ensure!(count > 0, "expected a line on stdin");
            break;
        }
        if data.expose()[count] == b'\n' {
            if count > 0 && data.expose()[count - 1] == b'\r' {
                count -= 1;
            }
            break;
        }
        count += 1;
    }
    ensure!(count <= limit, "input exceeds size limit");
    data.truncate(count)?;
    Ok(data)
}

/// # Errors
/// Reads one line into locked memory or prompts on the controlling terminal.
/// Empty input at EOF is an error. A blank line denotes an empty value.
pub fn input(prompt: &str, stdin: bool, limit: usize) -> Result<LockedBuffer> {
    if !stdin {
        let value = Zeroizing::new(rpassword::prompt_password(prompt)?);
        ensure!(value.len() <= limit, "input exceeds size limit");
        return LockedBuffer::copy(value.as_bytes());
    }
    read_line_locked(io::stdin().lock(), limit)
}

fn check_passphrase(value: &LockedBuffer) -> Result<()> {
    ensure!(
        value.expose().len() >= 12,
        "use a passphrase of at least 12 bytes"
    );
    Ok(())
}

/// # Errors
/// Requires a non-trivial passphrase and interactive confirmation for new credentials.
pub fn passphrase(prompt: &str, stdin: bool, creating: bool) -> Result<LockedBuffer> {
    let value = input(prompt, stdin, 4096)?;
    check_passphrase(&value)?;
    if creating && !stdin {
        let check = input("Repeat passphrase: ", false, 4096)?;
        ensure!(value.expose() == check.expose(), "passphrases differ");
    }
    Ok(value)
}

fn native(public: &PublicDevice) -> Result<keyring::Entry> {
    keyring::Entry::new("dev.nexv.cli.v1", &public.fingerprint())
        .map_err(|_| anyhow!("cannot open OS keyring"))
}

fn store_native(entry: &keyring::Entry, seed: &LockedBuffer) -> Result<()> {
    entry
        .set_secret(seed.expose())
        .map_err(|_| anyhow!("OS keyring refused device creation"))?;
    ensure!(
        read_native(entry)?.expose() == seed.expose(),
        "OS keyring read-back failed"
    );
    Ok(())
}

fn read_native(entry: &keyring::Entry) -> Result<LockedBuffer> {
    let bytes = Zeroizing::new(entry.get_secret().map_err(|_| {
        anyhow!("device unavailable, unlock the OS keyring or restore a recovery kit")
    })?);
    LockedBuffer::copy(&bytes)
}

fn create_headless(dir: &Path, password: &LockedBuffer) -> Result<Identity> {
    check_passphrase(password)?;
    let seed = generate_key()?;
    let id = Identity::from_seed(&seed)?;
    let public = id.public();
    let salt = random()?;
    let key = derive_recovery_key(password, &salt)?;
    let record = DeviceFile {
        public,
        protected: Some(Protected {
            salt,
            seed: Sealed::seal(&key, DEVICE_AAD, seed.expose())?,
        }),
    };
    storage::write_atomic(
        &dir.join("device.json"),
        &serde_json::to_vec(&record)?,
        true,
    )?;
    Ok(id)
}

fn unlock_protected(protected: &Protected, password: &LockedBuffer) -> Result<LockedBuffer> {
    let key = derive_recovery_key(password, &protected.salt)?;
    protected.seed.open(&key, DEVICE_AAD)
}

#[cfg(test)]
fn open_headless(dir: &Path, password: &LockedBuffer) -> Result<Identity> {
    let record = read_file(dir)?;
    let protected = record
        .protected
        .context("this device requires the OS keyring")?;
    let seed = unlock_protected(&protected, password)?;
    verified(&seed, &record.public)
}

fn create(dir: &Path, options: Options) -> Result<Identity> {
    ensure!(
        options.headless || !options.passphrase_stdin,
        "use --headless to initialize an encrypted passphrase device"
    );
    if options.headless {
        let password = passphrase("New device passphrase: ", options.passphrase_stdin, true)?;
        return create_headless(dir, &password);
    }
    let seed = generate_key()?;
    let id = Identity::from_seed(&seed)?;
    let public = id.public();
    store_native(&native(&public)?, &seed)?;
    let record = DeviceFile {
        public,
        protected: None,
    };
    storage::write_atomic(
        &dir.join("device.json"),
        &serde_json::to_vec(&record)?,
        true,
    )?;
    Ok(id)
}

fn read_file(dir: &Path) -> Result<DeviceFile> {
    let bytes = storage::read_limited(&dir.join("device.json"), 32768)
        .context("no device, run nexv init or nexv device pair")?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// # Errors
/// Refuses to create replacement credentials or change the original backend.
pub fn open(dir: &Path, options: Options, create_if_missing: bool) -> Result<Identity> {
    let _guard = storage::exclusive_lock(&dir.join("device.lock"))?;
    if create_if_missing && !dir.join("device.json").try_exists()? {
        ensure!(
            !dir.join("vault.sqlite").try_exists()?,
            "missing identity for existing vault"
        );
        return create(dir, options);
    }
    let record = read_file(dir)?;
    let seed = if let Some(protected) = record.protected {
        #[cfg(target_os = "linux")]
        if !options.passphrase_stdin
            && let Some(seed) = session::load(dir, &record.public)?
        {
            return verified(&seed, &record.public);
        }
        let pass = passphrase("Device passphrase: ", options.passphrase_stdin, false)?;
        unlock_protected(&protected, &pass)?
    } else {
        ensure!(
            !options.headless && !options.passphrase_stdin,
            "this device requires the OS keyring"
        );
        read_native(&native(&record.public)?)?
    };
    verified(&seed, &record.public)
}

fn verified(seed: &LockedBuffer, public: &PublicDevice) -> Result<Identity> {
    public.validate()?;
    let identity = Identity::from_seed(seed)?;
    ensure!(
        public.matches_identity(&identity.public()),
        "device identity mismatch"
    );
    Ok(identity)
}

#[cfg(target_os = "linux")]
pub use session::{lock, unlock};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_reader_and_passphrase_length_enforced() -> Result<()> {
        let parsed = read_line_locked(b"secret-value\r\nsecond".as_slice(), 64)?;
        assert_eq!(parsed.expose(), b"secret-value");
        assert_eq!(read_line_locked(b"\n".as_slice(), 64)?.expose(), b"");
        assert!(read_line_locked(b"".as_slice(), 64).is_err());
        assert!(read_line_locked(b"123456\n".as_slice(), 4).is_err());

        let short = LockedBuffer::copy(b"too-short")?;
        assert!(check_passphrase(&short).is_err());
        let ok = LockedBuffer::copy(b"valid-passphrase")?;
        assert!(check_passphrase(&ok).is_ok());
        Ok(())
    }

    #[test]
    fn headless_device_lifecycle_and_fail_closed_guards() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path().join("private");
        storage::private_dir(&dir)?;
        let pass = LockedBuffer::copy(b"strong-headless-passphrase")?;
        let created = create_headless(&dir, &pass)?;
        let reopened = open_headless(&dir, &pass)?;
        assert_eq!(created.public(), reopened.public());

        let wrong = LockedBuffer::copy(b"wrong-headless-passphrase")?;
        assert!(open_headless(&dir, &wrong).is_err());

        // Switching native device metadata refuses --headless
        let native_dir = temp.path().join("native");
        storage::private_dir(&native_dir)?;
        let pub_dev = created.public();
        storage::write_atomic(
            &native_dir.join("device.json"),
            &serde_json::to_vec(&DeviceFile {
                public: pub_dev,
                protected: None,
            })?,
            true,
        )?;
        assert!(
            open(
                &native_dir,
                Options {
                    headless: true,
                    passphrase_stdin: false,
                },
                false,
            )
            .is_err()
        );

        // Missing device.json with existing vault.sqlite is refused
        let orphan = temp.path().join("orphan");
        storage::private_dir(&orphan)?;
        std::fs::write(orphan.join("vault.sqlite"), b"stub")?;
        assert!(open(&orphan, Options::default(), true).is_err());

        // Legacy v1 device.json (without pq_wrapping/pq_signing) opens into full hybrid Identity
        let mut legacy_record = read_file(&dir)?;
        legacy_record.public = created.public_v1();
        let legacy_json = serde_json::to_vec(&legacy_record)?;
        assert!(
            !std::str::from_utf8(&legacy_json)?.contains("pq_wrapping")
                && !std::str::from_utf8(&legacy_json)?.contains("pq_signing")
        );
        storage::write_atomic(&dir.join("device.json"), &legacy_json, false)?;
        let upgraded = open_headless(&dir, &pass)?;
        assert_eq!(upgraded.public(), created.public());
        assert_eq!(
            upgraded.public().fingerprint(),
            created.public_v1().fingerprint()
        );
        assert!(upgraded.public().has_pq());

        // Partial/corrupted PQ keys in device.json are rejected fail-closed
        let mut partial = legacy_record;
        partial.public.pq_wrapping = created.public().pq_wrapping;
        storage::write_atomic(
            &dir.join("device.json"),
            &serde_json::to_vec(&partial)?,
            false,
        )?;
        assert!(open_headless(&dir, &pass).is_err());
        Ok(())
    }
}
