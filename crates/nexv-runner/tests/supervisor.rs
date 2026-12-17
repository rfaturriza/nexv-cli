use anyhow::Result;
use nexv_crypto::LockedBuffer;
use std::{collections::BTreeMap, env, process::Command};

#[test]
fn exit_code_and_injected_environment_propagation() -> Result<()> {
    let sh = if cfg!(windows) { "cmd" } else { "/bin/sh" };
    let exit_flags: &[&str] = if cfg!(windows) {
        &["/C", "exit 42"]
    } else {
        &["-c", "exit 42"]
    };
    let command: Vec<String> = std::iter::once(sh)
        .chain(exit_flags.iter().copied())
        .map(str::to_owned)
        .collect();
    assert_eq!(nexv_runner::run(&command, BTreeMap::new())?, 42);

    let values = BTreeMap::from([(
        "NEXV_TEST_PLAIN_VAR".to_owned(),
        LockedBuffer::copy(b"valid-token-value")?,
    )]);
    assert!(nexv_runner::run(&command, values).is_err());

    let injected = BTreeMap::from([(
        "APP_TOKEN".to_owned(),
        LockedBuffer::copy(b"synthetic-injected-token")?,
    )]);
    let check_cmd: Vec<String> = if cfg!(windows) {
        vec![
            "cmd".into(),
            "/C".into(),
            "if \"%APP_TOKEN%\"==\"synthetic-injected-token\" (exit 0) else (exit 1)".into(),
        ]
    } else {
        vec![
            "/bin/sh".into(),
            "-c".into(),
            "test \"$APP_TOKEN\" = \"synthetic-injected-token\"".into(),
        ]
    };
    assert_eq!(nexv_runner::run(&check_cmd, injected)?, 0);
    Ok(())
}

#[test]
fn private_variables_are_stripped_from_child_environment() -> Result<()> {
    if env::var_os("NEXV_SUPERVISOR_CHILD").is_some() {
        let check: Vec<String> = if cfg!(windows) {
            vec!["cmd".into(), "/C".into(), "if defined NEXV_SECRET (exit 1) else if defined VAULT_TOKEN (exit 1) else (exit 0)".into()]
        } else {
            vec![
                "/bin/sh".into(),
                "-c".into(),
                "test -z \"${NEXV_SECRET:-}\" && test -z \"${VAULT_TOKEN:-}\"".into(),
            ]
        };
        let code = nexv_runner::run(&check, BTreeMap::new())?;
        assert_eq!(code, 0);
        return Ok(());
    }

    let status = Command::new(env::current_exe()?)
        .arg("--exact")
        .arg("private_variables_are_stripped_from_child_environment")
        .env("NEXV_SUPERVISOR_CHILD", "1")
        .env("NEXV_SECRET", "must-be-stripped")
        .env("VAULT_TOKEN", "must-be-stripped")
        .status()?;
    assert!(status.success());
    Ok(())
}

#[cfg(unix)]
#[test]
fn sigterm_forwarded_to_child_process_returns_143() -> Result<()> {
    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;
    use std::time::Duration;

    if env::var_os("NEXV_SIGTERM_CHILD").is_some() {
        let cmd = vec!["/bin/sleep".to_owned(), "10".to_owned()];
        let code = nexv_runner::run(&cmd, BTreeMap::new())?;
        std::process::exit(code);
    }

    let mut child = Command::new(env::current_exe()?)
        .arg("--exact")
        .arg("sigterm_forwarded_to_child_process_returns_143")
        .env("NEXV_SIGTERM_CHILD", "1")
        .spawn()?;
    std::thread::sleep(Duration::from_millis(150));
    #[allow(clippy::cast_possible_wrap)]
    let pid = Pid::from_raw(child.id() as i32);
    kill(pid, Signal::SIGTERM)?;
    let status = child.wait()?;
    assert_eq!(status.code(), Some(128 + Signal::SIGTERM as i32));
    Ok(())
}
