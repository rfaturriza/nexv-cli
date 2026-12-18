use anyhow::Result;
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn nexv_bin() -> &'static str {
    env!("CARGO_BIN_EXE_nexv")
}

#[test]
fn binary_version_and_help_succeed() -> Result<()> {
    let ver = Command::new(nexv_bin()).arg("--version").output()?;
    assert!(ver.status.success());
    assert!(std::str::from_utf8(&ver.stdout)?.contains("nexv"));

    let help = Command::new(nexv_bin()).arg("--help").output()?;
    assert!(help.status.success());
    assert!(std::str::from_utf8(&help.stdout)?.contains("Encrypted project secrets"));
    Ok(())
}

#[test]
fn binary_agent_hook_filters_stdio_and_blocks_restricted_commands() -> Result<()> {
    let mut deny_proc = Command::new(nexv_bin())
        .args(["agent", "hook", "--client", "claude"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    deny_proc
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"tool_input":{"command":"cat .env && printenv"}}"#)?;
    let deny_out = deny_proc.wait_with_output()?;
    assert!(deny_out.status.success());
    let deny_json: serde_json::Value = serde_json::from_slice(&deny_out.stdout)?;
    assert_eq!(
        deny_json["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );

    let mut allow_proc = Command::new(nexv_bin())
        .args(["agent", "hook", "--client", "claude"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    allow_proc
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"tool_input":{"command":"nexv run -- cargo test"}}"#)?;
    let allow_out = allow_proc.wait_with_output()?;
    assert!(allow_out.status.success());
    let allow_json: serde_json::Value = serde_json::from_slice(&allow_out.stdout)?;
    assert_eq!(allow_json, serde_json::json!({}));

    let dir = tempfile::tempdir()?;
    let data_dir = dir.path().join("private");
    for args in [
        ["get", "SECRET"].as_slice(),
        &["init"],
        &["recovery", "generate", "kit"],
        &["vault", "upgrade", "--pq"],
        &["audit", "checkpoint"],
    ] {
        let out = Command::new(nexv_bin())
            .args(args)
            .env("NEXV_AGENT", "1")
            .env("NEXV_HOME", &data_dir)
            .current_dir(dir.path())
            .output()?;
        assert!(!out.status.success());
        let stderr = std::str::from_utf8(&out.stderr)?;
        assert!(stderr.contains("agent session restricted"), "{stderr}");
    }
    Ok(())
}
