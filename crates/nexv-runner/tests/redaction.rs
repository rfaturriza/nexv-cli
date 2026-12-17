use anyhow::Result;
use nexv_crypto::LockedBuffer;
use nexv_runner::Redactor;
use std::{
    collections::BTreeMap,
    io::{Read, Result as IoResult},
};

struct Chunks<'a>(&'a [u8], usize);
impl Read for Chunks<'_> {
    fn read(&mut self, out: &mut [u8]) -> IoResult<usize> {
        let n = out.len().min(self.1);
        self.0.read(&mut out[..n])
    }
}

#[test]
fn one_byte_boundaries_and_overlapping_secrets() -> Result<()> {
    let values = BTreeMap::from([
        ("KEY".into(), LockedBuffer::copy(b"token +/")?),
        ("A".into(), LockedBuffer::copy(b"abcdefgh")?),
        ("B".into(), LockedBuffer::copy(b"efghijkl")?),
        ("C".into(), LockedBuffer::copy(b"abcdef")?),
    ]);
    let redactor = Redactor::new(&values)?;
    for encoded in [
        "token +/",
        "dG9rZW4gKy8=",
        "dG9rZW4gKy8",
        "token%20%2B%2F",
        "token+%2b%2f",
    ] {
        let message = format!("before {encoded} abcdefghijkl {encoded} end");
        for width in 1..=message.len() {
            let mut output = Vec::new();
            redactor.copy(Chunks(message.as_bytes(), width), &mut output)?;
            assert_eq!(
                output,
                b"before <redacted:KEY> <redacted:A> <redacted:KEY> end"
            );
        }
    }
    Ok(())
}

#[test]
fn binary_output_and_window_compaction() -> Result<()> {
    let mut input = vec![0xff; 196_605];
    input.extend_from_slice(b"across-boundary!\n");
    let mut output = Vec::new();
    let redactor = Redactor::new(&BTreeMap::from([(
        "KEY".into(),
        LockedBuffer::copy(b"across-boundary!")?,
    )]))?;
    redactor.copy(&input[..], &mut output)?;
    assert_eq!(&output[..196_605], &input[..196_605]);
    assert_eq!(&output[196_605..], b"<redacted:KEY>\n");
    let mut copy = Vec::new();
    Redactor::new(&BTreeMap::new())?.copy(&input[..], &mut copy)?;
    assert_eq!(copy, input);
    Ok(())
}

#[test]
fn short_secrets_below_min_length_pass_through_while_six_bytes_redact() -> Result<()> {
    let values = BTreeMap::from([
        ("FLAG".into(), LockedBuffer::copy(b"true")?),
        ("PORT".into(), LockedBuffer::copy(b"8080")?),
        ("FIVE".into(), LockedBuffer::copy(b"12345")?),
        ("SIX".into(), LockedBuffer::copy(b"123456")?),
    ]);
    let redactor = Redactor::new(&values)?;
    for encoded in ["123456", "MTIzNDU2", "123456"] {
        let message = format!("flag=true port=8080 five=12345 secret={encoded} done");
        for width in 1..=message.len() {
            let mut output = Vec::new();
            redactor.copy(Chunks(message.as_bytes(), width), &mut output)?;
            assert_eq!(
                output,
                b"flag=true port=8080 five=12345 secret=<redacted:SIX> done"
            );
        }
    }
    Ok(())
}
