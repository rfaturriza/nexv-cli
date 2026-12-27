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

#[test]
fn throughput_sla_meets_500_mb_per_sec_with_20_secrets() -> Result<()> {
    let mut values = BTreeMap::new();
    for i in 0..20 {
        let secret = format!("sk_test_synthetic_{i:02}_abcdef0123456789");
        values.insert(
            format!("SECRET_{i:02}"),
            LockedBuffer::copy(secret.as_bytes())?,
        );
    }
    let redactor = Redactor::new(&values)?;
    drop(values);

    // 32 MiB clean payload containing realistic log lines plus embedded secrets.
    let line = b"2026-12-18T00:00:00Z INFO request completed status=200 latency_ms=1.42 path=/api/v1/health\n";
    let mut payload = Vec::with_capacity(32 * 1024 * 1024 + 256);
    while payload.len() < 32 * 1024 * 1024 {
        payload.extend_from_slice(line);
    }
    payload.extend_from_slice(b"leaked=sk_test_synthetic_07_abcdef0123456789\n");

    let mut sink = vec![0u8; payload.len()];
    sink.clear();
    redactor.copy(payload.as_slice(), &mut sink)?;

    let iterations = if cfg!(debug_assertions) { 1 } else { 3 };
    let mut best_elapsed = f64::INFINITY;
    for _ in 0..iterations {
        sink.clear();
        let start = std::time::Instant::now();
        redactor.copy(payload.as_slice(), &mut sink)?;
        best_elapsed = best_elapsed.min(start.elapsed().as_secs_f64());
    }
    #[allow(clippy::cast_precision_loss)]
    let mb_per_sec = (payload.len() as f64 / (1024.0 * 1024.0)) / best_elapsed.max(1e-9);
    eprintln!(
        "redactor throughput (20 secrets, 32 MiB): {mb_per_sec:.2} MB/s ({best_elapsed:.4}s)"
    );

    let tail = &sink[sink.len() - b"leaked=<redacted:SECRET_07>\n".len()..];
    assert_eq!(tail, b"leaked=<redacted:SECRET_07>\n");
    #[cfg(not(debug_assertions))]
    assert!(
        mb_per_sec >= 500.0,
        "redactor throughput {mb_per_sec:.2} MB/s fell below 500 MB/s SLA"
    );
    Ok(())
}

#[test]
fn hex_encoded_secrets_are_redacted_in_both_cases() -> Result<()> {
    let mut values = BTreeMap::new();
    values.insert("TOK".into(), LockedBuffer::copy(b"Secret?")?);
    let redactor = Redactor::new(&values)?;
    let mut out = Vec::new();
    // "Secret?" in hex: 5365637265743f / 5365637265743F
    redactor.copy(
        b"lower=5365637265743f upper=5365637265743F raw=Secret?".as_slice(),
        &mut out,
    )?;
    assert_eq!(
        out,
        b"lower=<redacted:TOK> upper=<redacted:TOK> raw=<redacted:TOK>"
    );
    Ok(())
}
