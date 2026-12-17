//! Private paths and durable I/O shared by the vault, audit and relay.
use anyhow::{Context, Result, anyhow, ensure};
use rusqlite::{Connection, OpenFlags};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
use tempfile::NamedTempFile;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

/// # Errors
/// Requires a private, writable storage directory outside the project.
pub fn data_dir() -> Result<PathBuf> {
    let dir = if let Some(path) = std::env::var_os("NEXV_HOME") {
        PathBuf::from(path)
    } else {
        directories::ProjectDirs::from("dev", "NEXV", "nexv")
            .context("cannot locate the user data directory")?
            .data_local_dir()
            .to_owned()
    };
    ensure!(dir.is_absolute(), "NEXV_HOME must be absolute");
    private_dir(&dir)?;
    Ok(dir.canonicalize()?)
}

/// # Errors
/// Rejects symlinks and directories accessible by other users.
#[allow(
    clippy::verbose_bit_mask,
    reason = "Use octal notation for POSIX file permissions"
)]
pub fn private_dir(dir: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(dir)?;
    let meta = dir.symlink_metadata()?;
    ensure!(meta.is_dir(), "expected private directory");
    #[cfg(unix)]
    ensure!(
        meta.mode() & 0o077 == 0,
        "NEXV directory must have mode 0700"
    );
    #[cfg(windows)]
    windows_acl(dir)?;
    Ok(())
}

#[cfg(windows)]
fn windows_acl(dir: &Path) -> Result<()> {
    use std::process::Command;
    let system = PathBuf::from(std::env::var_os("SystemRoot").context("missing SystemRoot")?)
        .join("System32");
    let output = Command::new(system.join("whoami.exe"))
        .args(["/user", "/fo", "csv", "/nh"])
        .output()?;
    ensure!(output.status.success(), "cannot resolve current user");
    let sid = std::str::from_utf8(&output.stdout)?
        .trim()
        .rsplit(',')
        .next()
        .unwrap_or_default()
        .trim_matches('"');
    ensure!(
        sid.starts_with("S-1-") && sid[2..].bytes().all(|c| c == b'-' || c.is_ascii_digit()),
        "invalid user SID"
    );
    let result = Command::new(system.join("icacls.exe"))
        .arg(dir)
        .args(["/inheritance:r", "/grant:r"])
        .arg(format!("*{sid}:(OI)(CI)F"))
        .output()?;
    ensure!(
        result.status.success(),
        "failed to restrict NEXV directory ACL"
    );
    Ok(())
}

/// # Errors
/// Opens a regular file without accepting symbolic links.
pub fn open_regular(path: &Path, write: bool) -> Result<File> {
    ensure!(
        path.symlink_metadata()?.is_file(),
        "expected a regular file"
    );
    let mut opts = OpenOptions::new();
    opts.read(true).write(write);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path)?;
    ensure!(file.metadata()?.is_file(), "expected a regular file");
    Ok(file)
}

/// # Errors
/// Fails if a file exceeds the given limit.
pub fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let file = open_regular(path, false)?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    ensure!(
        (bytes.len() as u64) <= limit,
        "input exceeds file size limit"
    );
    Ok(bytes)
}

/// # Errors
/// Creates private files with no write window for other users.
pub fn private_file(path: &Path) -> Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    if let Ok(meta) = path.symlink_metadata() {
        ensure!(meta.is_file(), "private file must be a regular file");
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "private file must be regular");
    #[cfg(unix)]
    {
        ensure!(meta.nlink() == 1, "private file cannot have hard links");
        if meta.mode() & 0o777 != 0o600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(file)
}

/// # Errors
/// Fails without silently replacing an existing file in create mode.
pub fn write_atomic(path: &Path, data: &[u8], create: bool) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temp = NamedTempFile::new_in(dir)?;
    temp.write_all(data)?;
    temp.as_file().sync_all()?;
    if create {
        temp.persist_noclobber(path)?;
    } else {
        if let Ok(meta) = path.symlink_metadata() {
            ensure!(meta.is_file(), "refusing to replace non-regular file");
        }
        temp.persist(path)?;
    }
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// # Errors
/// Requires private file permissions and a working WAL journal.
pub fn database(path: &Path) -> Result<Connection> {
    // macOS resolves /var to /private/var. Resolve the parent before
    // SQLITE_OPEN_NOFOLLOW while still refusing a linked database file.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let absolute = parent
        .canonicalize()?
        .join(path.file_name().context("missing database name")?);
    private_file(&absolute)?;
    let conn = Connection::open_with_flags(
        absolute,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    conn.busy_timeout(Duration::from_secs(5))?;
    let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
    ensure!(mode.eq_ignore_ascii_case("wal"), "WAL mode required");
    conn.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;
        PRAGMA foreign_keys=ON; PRAGMA temp_store=MEMORY;",
    )?;
    Ok(conn)
}

pub struct LockGuard(File);

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// # Errors
/// A lock serializes read-modify-write sequences across processes.
pub fn exclusive_lock(path: &Path) -> Result<LockGuard> {
    let file = private_file(path)?;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(LockGuard(file)),
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(anyhow!(
                    "NEXV is busy, retry when the other command completes"
                ));
            }
            Err(std::fs::TryLockError::Error(err))
                if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(std::fs::TryLockError::Error(err)) => return Err(err.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regular_file_and_exclusive_lock_enforce_constraints() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let priv_dir = dir.path().join("priv");
        private_dir(&priv_dir)?;
        let target = priv_dir.join("data.bin");
        write_atomic(&target, b"hello", true)?;
        assert_eq!(read_limited(&target, 10)?, b"hello");
        assert!(read_limited(&target, 4).is_err());

        #[cfg(unix)]
        {
            let link = priv_dir.join("link.bin");
            std::os::unix::fs::symlink(&target, &link)?;
            assert!(open_regular(&link, false).is_err());
            assert!(private_file(&link).is_err());
        }

        let lock_path = priv_dir.join("op.lock");
        let _guard = exclusive_lock(&lock_path)?;
        assert!(exclusive_lock(&lock_path).is_err());
        Ok(())
    }
}
