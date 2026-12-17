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

/// # Errors
/// Reads one line into locked memory or prompts on the controlling terminal.
/// Empty input at EOF is an error. A blank line denotes an empty value.
pub fn input(prompt: &str, stdin: bool, limit: usize) -> Result<LockedBuffer> {
    if !stdin {
        let value = Zeroizing::new(rpassword::prompt_password(prompt)?);
        ensure!(value.len() <= limit, "input exceeds size limit");
        return LockedBuffer::copy(value.as_bytes());
    }
    let mut data = LockedBuffer::new(limit + 2)?;
    let mut reader = io::stdin().lock();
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
/// Requires a non-trivial passphrase and interactive confirmation for new credentials.
pub fn passphrase(prompt: &str, stdin: bool, creating: bool) -> Result<LockedBuffer> {
    let value = input(prompt, stdin, 4096)?;
    ensure!(
        value.expose().len() >= 12,
        "use a passphrase of at least 12 bytes"
    );
    if creating && !stdin {
        let check = input("Repeat passphrase: ", false, 4096)?;
        ensure!(value.expose() == check.expose(), "passphrases differ");
    }
    Ok(value)
}

fn native(public: PublicDevice) -> Result<keyring::Entry> {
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

fn create(dir: &Path, options: Options) -> Result<Identity> {
    ensure!(
        options.headless || !options.passphrase_stdin,
        "use --headless to initialize an encrypted passphrase device"
    );
    let seed = generate_key()?;
    let id = Identity::from_seed(&seed)?;
    let public = id.public();
    let protected = if options.headless {
        let password = passphrase("New device passphrase: ", options.passphrase_stdin, true)?;
        let salt = random()?;
        let key = derive_recovery_key(&password, &salt)?;
        Some(Protected {
            salt,
            seed: Sealed::seal(&key, DEVICE_AAD, seed.expose())?,
        })
    } else {
        store_native(&native(public)?, &seed)?;
        None
    };
    let record = DeviceFile { public, protected };
    storage::write_atomic(
        &dir.join("device.json"),
        &serde_json::to_vec(&record)?,
        true,
    )?;
    Ok(id)
}

fn read_file(dir: &Path) -> Result<DeviceFile> {
    let bytes = storage::read_limited(&dir.join("device.json"), 16384)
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
        if !options.passphrase_stdin {
            if let Some(seed) = session::load(dir, record.public)? {
                return verified(&seed, record.public);
            }
        }
        let pass = passphrase("Device passphrase: ", options.passphrase_stdin, false)?;
        let key = derive_recovery_key(&pass, &protected.salt)?;
        protected.seed.open(&key, DEVICE_AAD)?
    } else {
        ensure!(
            !options.headless && !options.passphrase_stdin,
            "this device requires the OS keyring"
        );
        read_native(&native(record.public)?)?
    };
    verified(&seed, record.public)
}

fn verified(seed: &LockedBuffer, public: PublicDevice) -> Result<Identity> {
    let identity = Identity::from_seed(seed)?;
    ensure!(identity.public() == public, "device identity mismatch");
    Ok(identity)
}

#[cfg(target_os = "linux")]
pub use session::{lock, unlock};
