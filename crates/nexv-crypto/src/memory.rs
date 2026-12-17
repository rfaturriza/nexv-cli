//! Page ownership and process-wide core dump policy. Each mapping owns whole
//! pages so freeing one buffer cannot unlock an adjacent live secret.
use anyhow::{Context, Result, ensure};
use memmap2::MmapMut;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use zeroize::{Zeroize, Zeroizing};

struct Pages(MmapMut);

impl Zeroize for Pages {
    fn zeroize(&mut self) {
        self.0[..].zeroize();
    }
}

/// A fixed-capacity, non-printable allocation wiped before it is unmapped.
///
/// ```compile_fail
/// let value = nexv_crypto::LockedBuffer::new(16).unwrap();
/// let text = value.to_string();
/// ```
/// ```compile_fail
/// let value = nexv_crypto::LockedBuffer::new(16).unwrap();
/// let text: String = value.into();
/// ```
pub struct LockedBuffer {
    pages: SecretBox<Zeroizing<Pages>>,
    len: usize,
}

impl LockedBuffer {
    /// # Errors
    /// Fails before receiving any plaintext if the OS cannot lock the mapping.
    pub fn new(len: usize) -> Result<Self> {
        let map = MmapMut::map_anon(len.max(1))?;
        lock(&map).context("cannot lock secret memory, check the locked-memory limit")?;
        Ok(Self {
            pages: SecretBox::new(Box::new(Zeroizing::new(Pages(map)))),
            len,
        })
    }

    /// # Errors
    /// Returns the memory lock error if allocation fails.
    pub fn copy(bytes: &[u8]) -> Result<Self> {
        let mut buf = Self::new(bytes.len())?;
        buf.expose_mut().copy_from_slice(bytes);
        Ok(buf)
    }

    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.pages.expose_secret().0[..self.len]
    }

    pub fn expose_mut(&mut self) -> &mut [u8] {
        &mut self.pages.expose_secret_mut().0[..self.len]
    }

    /// # Errors
    /// Extending the allocation would risk copying its contents.
    pub fn truncate(&mut self, len: usize) -> Result<()> {
        ensure!(len <= self.len, "invalid buffer length");
        self.expose_mut()[len..].zeroize();
        self.len = len;
        Ok(())
    }
}

#[cfg(unix)]
fn lock(map: &MmapMut) -> std::io::Result<()> {
    map.lock()
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn lock(map: &MmapMut) -> std::io::Result<()> {
    use windows_sys::Win32::Foundation::ERROR_WORKING_SET_QUOTA;
    use windows_sys::Win32::System::Memory::VirtualLock;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessWorkingSetSize, SetProcessWorkingSetSize,
    };

    static QUOTA_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    const MAX_AUTO_WORKING_SET: usize = 64 * 1024 * 1024;

    // SAFETY: the anonymous mapping is live, committed and owned exclusively
    // by this buffer. Unmapping releases the lock after Zeroize runs.
    let result = unsafe { VirtualLock(map.as_ptr().cast(), map.len()) };
    if result != 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() != Some(ERROR_WORKING_SET_QUOTA.cast_signed()) {
        return Err(err);
    }

    // Parallel tests or large vaults can exceed Windows' ~200 KiB default
    // minimum working set; grow the process soft working-set floor once under
    // serialization and retry VirtualLock.
    let _guard = QUOTA_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if unsafe { VirtualLock(map.as_ptr().cast(), map.len()) } != 0 {
        return Ok(());
    }

    let process = unsafe { GetCurrentProcess() };
    let mut min = 0usize;
    let mut max = 0usize;
    if unsafe { GetProcessWorkingSetSize(process, &mut min, &mut max) } != 0 {
        let grow = map.len().saturating_add(1024 * 1024);
        let new_min = min.saturating_add(grow);
        if new_min <= MAX_AUTO_WORKING_SET {
            let new_max = max.max(new_min.saturating_add(4 * 1024 * 1024));
            let _ = unsafe { SetProcessWorkingSetSize(process, new_min, new_max) };
        }
    }

    if unsafe { VirtualLock(map.as_ptr().cast(), map.len()) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Disable Unix core files before opening the device identity.
///
/// # Errors
/// Returns an OS error if the process cannot enforce its dump policy.
#[allow(unsafe_code)]
pub fn harden_process() -> Result<()> {
    #[cfg(unix)]
    {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: limit is initialized and borrowed only for the syscall.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const limit) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: PR_SET_DUMPABLE takes a scalar and no pointers.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    #[cfg(all(target_os = "macos", not(debug_assertions)))]
    {
        // SAFETY: PT_DENY_ATTACH takes scalar zeros and no pointers.
        if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipe_before_release() -> Result<()> {
        let mut buf = LockedBuffer::copy(b"synthetic-sensitive-data")?;
        buf.truncate(0)?;
        assert!(buf.pages.expose_secret().0.iter().all(|&x| x == 0));
        Ok(())
    }
}
