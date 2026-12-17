use super::{Redactor, Values, private_variable, supervise};
use anyhow::{Context, Result};
use std::process::{Command, Stdio};

pub(super) fn start(argv: &[String], values: Values, redactor: &Redactor) -> Result<i32> {
    // The child shares the console and receives Ctrl+C directly. Keep the
    // supervisor alive long enough to drain the redacted output and exit code.
    match ctrlc::set_handler(|| {}) {
        Ok(()) | Err(ctrlc::Error::MultipleHandlers) => {}
        Err(err) => return Err(err.into()),
    }
    let mut command = Command::new(&argv[0]);
    command
        .args(&argv[1..])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (name, _) in std::env::vars_os() {
        if name.to_str().is_some_and(private_variable) {
            command.env_remove(name);
        }
    }
    for (key, value) in &values {
        command.env(key, std::str::from_utf8(value.expose())?);
    }
    let mut child = command.spawn()?;
    drop(command);
    drop(values);
    let stdout = child.stdout.take().context("missing child stdout")?;
    let stderr = child.stderr.take().context("missing child stderr")?;
    supervise(redactor, stdout, stderr, || {
        Ok(child.wait()?.code().unwrap_or(1))
    })
}
