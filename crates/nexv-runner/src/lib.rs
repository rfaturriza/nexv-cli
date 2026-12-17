//! Command execution and bounded redaction of both output streams.
mod redactor;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
pub use redactor::{MIN_REDACT_LEN, Redactor};

use anyhow::{Result, anyhow, ensure};
use nexv_crypto::LockedBuffer;
use std::{
    collections::BTreeMap,
    io::{self, Read},
    thread,
};

type Values = BTreeMap<String, LockedBuffer>;

fn private_variable(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    name.starts_with("NEXV_")
        || matches!(
            name.as_str(),
            "ACTIONS_ID_TOKEN_REQUEST_TOKEN"
                | "ACTIONS_ID_TOKEN_REQUEST_URL"
                | "CI_JOB_JWT"
                | "CI_JOB_JWT_V2"
                | "VAULT_TOKEN"
        )
}

fn supervise(
    redactor: &Redactor,
    stdout: impl Read + Send,
    stderr: impl Read + Send,
    wait: impl FnOnce() -> Result<i32>,
) -> Result<i32> {
    thread::scope(|scope| {
        let out = scope.spawn(move || redactor.copy(stdout, io::stdout().lock()));
        let err = scope.spawn(move || redactor.copy(stderr, io::stderr().lock()));
        let status = wait();
        out.join().map_err(|_| anyhow!("stdout filter failed"))??;
        err.join().map_err(|_| anyhow!("stderr filter failed"))??;
        status
    })
}

/// Spawn without a shell and drop the injection buffers before waiting.
///
/// # Errors
/// Fails on invalid environment, launch, stream, or process errors.
pub fn run(argv: &[String], values: Values) -> Result<i32> {
    ensure!(
        argv.first().is_some_and(|arg| !arg.is_empty()),
        "missing command"
    );
    for (name, value) in &values {
        ensure!(
            !name.is_empty()
                && !name.contains(['=', '\0'])
                && !private_variable(name)
                && !value.expose().contains(&0),
            "invalid child environment"
        );
    }
    let redactor = Redactor::new(&values)?;
    #[cfg(unix)]
    return unix::start(argv, values, &redactor);
    #[cfg(windows)]
    return windows::start(argv, values, &redactor);
}
