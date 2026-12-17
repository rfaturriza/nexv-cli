use crate::{MAX_ITEMS, MAX_TOTAL, MAX_VALUE, storage, validate_name};
use anyhow::{Context, Result, bail, ensure};
use nexv_crypto::LockedBuffer;
use same_file::Handle;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
};

fn parse_value(raw: &str) -> Result<LockedBuffer> {
    let raw = raw.trim();
    ensure!(!raw.contains('\0'), "NUL in value");
    let Some(quote @ (b'"' | b'\'')) = raw.as_bytes().first().copied() else {
        let unquoted = raw
            .char_indices()
            .find(|&(i, c)| c == '#' && (i == 0 || raw[..i].ends_with(char::is_whitespace)))
            .map_or(raw, |(i, _)| raw[..i].trim_end());
        return LockedBuffer::copy(unquoted.as_bytes());
    };
    let mut output = LockedBuffer::new(raw.len())?;
    let mut n = 0;
    let mut bytes = raw.bytes().enumerate().skip(1);
    while let Some((i, mut byte)) = bytes.next() {
        if byte == quote {
            let rest = raw[i + 1..].trim_start();
            ensure!(
                rest.is_empty() || rest.starts_with('#'),
                "unexpected text after quote"
            );
            output.truncate(n)?;
            return Ok(output);
        }
        if byte == b'\\' && quote == b'"' {
            byte = match bytes.next().context("missing escape")?.1 {
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                c @ (b'"' | b'\\' | b'$') => c,
                _ => bail!("unsupported escape in quoted value"),
            };
        }
        output.expose_mut()[n] = byte;
        n += 1;
    }
    bail!("unterminated quote")
}

/// Parse literal UTF-8 assignments without shell evaluation or interpolation.
///
/// # Errors
/// Rejects ambiguous input before any vault change or file removal.
pub fn parse_dotenv(input: &[u8]) -> Result<BTreeMap<String, LockedBuffer>> {
    ensure!(input.len() <= MAX_TOTAL, "dotenv input too large");
    let text = std::str::from_utf8(input)?.trim_start_matches('\u{feff}');
    let mut values = BTreeMap::new();
    let mut upper_names = BTreeSet::new();
    for (index, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let context = || format!("invalid dotenv assignment on line {}", index + 1);
        let line = line.strip_prefix("export ").unwrap_or(line);
        let (name, raw_value) = line.split_once('=').with_context(context)?;
        let name = name.trim();
        validate_name(name).with_context(context)?;
        ensure!(
            upper_names.insert(name.to_ascii_uppercase()),
            "duplicate key on line {}",
            index + 1
        );
        ensure!(values.len() < MAX_ITEMS, "too many variables");
        let value = parse_value(raw_value).with_context(context)?;
        ensure!(value.expose().len() <= MAX_VALUE, "dotenv value too large");
        values.insert(name.to_owned(), value);
    }
    ensure!(!values.is_empty(), "no assignments to import");
    Ok(values)
}

pub struct ImportFile {
    path: PathBuf,
    file: File,
    digest: blake3::Hash,
    pub values: BTreeMap<String, LockedBuffer>,
}

fn read_locked(file: &mut File) -> Result<LockedBuffer> {
    file.rewind()?;
    let size = usize::try_from(file.metadata()?.len())?;
    ensure!(size <= MAX_TOTAL, "file too large");
    let mut data = LockedBuffer::new(size)?;
    file.read_exact(data.expose_mut())?;
    ensure!(
        file.metadata()?.len() == size as u64,
        "file changed during import"
    );
    Ok(data)
}

impl ImportFile {
    /// # Errors
    /// Requires a bounded, regular source and an exclusive lock for shredding.
    pub fn open(path: &Path, shred: bool) -> Result<Self> {
        let mut file = storage::open_regular(path, shred)?;
        if shred {
            file.try_lock()?;
            check_links(&file)?;
        }
        let data = read_locked(&mut file)?;
        Ok(Self {
            path: path.into(),
            file,
            digest: blake3::hash(data.expose()),
            values: parse_dotenv(data.expose())?,
        })
    }

    /// Best-effort overwrite of the handle used for import. Only call after commit.
    ///
    /// # Errors
    /// Refuses a replaced or modified source and propagates write and unlink failures.
    pub fn shred(mut self) -> Result<()> {
        let source = Handle::from_file(self.file.try_clone()?)?;
        ensure!(
            source == Handle::from_path(&self.path)?,
            "source was replaced"
        );
        check_links(&self.file)?;
        let data = read_locked(&mut self.file)?;
        ensure!(
            self.digest == blake3::hash(data.expose()),
            "source changed after import"
        );
        self.file.rewind()?;
        let zeros = [0_u8; 8192];
        for part in data.expose().chunks(zeros.len()) {
            self.file.write_all(&zeros[..part.len()])?;
        }
        self.file.sync_all()?;
        ensure!(
            source == Handle::from_path(&self.path)?,
            "source changed before removal"
        );
        ensure!(self.path.symlink_metadata()?.is_file(), "invalid source");
        fs::remove_file(&self.path)?;
        Ok(())
    }
}

#[cfg(unix)]
fn check_links(file: &File) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    ensure!(
        file.metadata()?.nlink() == 1,
        "refusing to overwrite hard-linked file"
    );
    Ok(())
}

#[cfg(windows)]
fn check_links(file: &File) -> Result<()> {
    use std::os::windows::fs::MetadataExt;
    ensure!(
        file.metadata()?.file_attributes() & 0x400 == 0,
        "refusing reparse point"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_quotes_escapes_comments_and_bom() -> Result<()> {
        let input = "\u{feff}# comment\nexport A = plain # inline\nB='single # kept'\nC=\"line1\\nline2\\t\\\\\\$x\"\nEMPTY=\n";
        let values = parse_dotenv(input.as_bytes())?;
        assert_eq!(values["A"].expose(), b"plain");
        assert_eq!(values["B"].expose(), b"single # kept");
        assert_eq!(values["C"].expose(), b"line1\nline2\t\\$x");
        assert_eq!(values["EMPTY"].expose(), b"");
        Ok(())
    }

    #[test]
    fn parse_rejects_ambiguous_or_malformed_inputs() {
        for bad in [
            b"A=1\nA=2\n".as_slice(),
            b"API_KEY=1\napi_key=2\n".as_slice(),
            b"A=\"\\q\"\n".as_slice(),
            b"A=\"unterminated\n".as_slice(),
            b"A='x' trailing\n".as_slice(),
            b"A=foo\0bar\n".as_slice(),
            b"# only comments\n".as_slice(),
            b"1BAD=val\n".as_slice(),
        ] {
            assert!(parse_dotenv(bad).is_err());
        }
    }

    #[test]
    fn shred_overwrites_and_removes_regular_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(".env");
        fs::write(&path, b"SECRET_TOKEN=synthetic-shred-test\n")?;
        let import = ImportFile::open(&path, true)?;
        assert_eq!(
            import.values["SECRET_TOKEN"].expose(),
            b"synthetic-shred-test"
        );
        import.shred()?;
        assert!(!path.exists());
        Ok(())
    }

    #[test]
    fn shred_rejects_replaced_or_hard_linked_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(".env");
        fs::write(&path, b"KEY=value123\n")?;
        let import = ImportFile::open(&path, true)?;

        #[cfg(unix)]
        {
            fs::write(&path, b"KEY=tampered\n")?;
            assert!(import.shred().is_err());

            let linked = dir.path().join(".env.hardlink");
            fs::hard_link(&path, &linked)?;
            assert!(ImportFile::open(&path, true).is_err());
        }

        #[cfg(windows)]
        {
            // Windows File::try_lock() enforces mandatory locking against concurrent writes.
            let mut other = fs::OpenOptions::new().write(true).open(&path)?;
            assert!(other.write_all(b"KEY=tampered\n").is_err());
            drop(other);
            drop(import);

            let unlocked = ImportFile::open(&path, false)?;
            fs::write(&path, b"KEY=tampered\n")?;
            assert!(unlocked.shred().is_err());
        }
        Ok(())
    }
}
