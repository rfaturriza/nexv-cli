//! Conservative caller attribution and opt-in project hooks.
mod hooks;
pub use hooks::{HOOK_FILES, install, install_clients, respond};

use std::path::Path;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

#[derive(Default, Debug)]
pub struct Caller {
    pub parents: Vec<(u32, String)>,
    pub restricted: bool,
}

fn agent(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "codex",
        "claude",
        "cursor",
        "windsurf",
        "antigravity",
        "mcp",
        "gemini-cli",
        "aider",
        "cline",
        "opencode",
        "grok",
        "agent-host",
        "copilot",
    ]
    .iter()
    .any(|tag| lower.contains(tag))
}

impl Caller {
    /// Detection is additive. Missing process information cannot clear a marker.
    #[must_use]
    pub fn inspect() -> Self {
        let mut caller = Self {
            parents: vec![],
            restricted: [
                "NEXV_AGENT",
                "CODEX_THREAD_ID",
                "CODEX_SANDBOX",
                "CLAUDECODE",
                "CLAUDE_CODE_ENTRYPOINT",
                "CURSOR_AGENT",
                "CURSOR_TRACE_ID",
                "WINDSURF_AGENT",
                "ANTIGRAVITY_AGENT",
                "MCP_SESSION_ID",
                "GEMINI_CLI",
                "COPILOT_CLI",
                "GROK_SESSION_ID",
                "OPENCODE",
            ]
            .iter()
            .any(|key| std::env::var_os(key).is_some()),
        };
        let mut system = System::new();
        let own = Pid::from_u32(std::process::id());
        let mut pid = own;
        for _ in 0..48 {
            system.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[pid]),
                true,
                ProcessRefreshKind::nothing(),
            );
            let Some(process) = system.process(pid) else {
                caller.restricted = true;
                return caller;
            };
            if pid != own {
                let name = process.name().to_string_lossy();
                caller.restricted |= agent(&name) || name.is_empty();
                caller.parents.push((pid.as_u32(), name.into_owned()));
            }
            if pid.as_u32() <= 1 {
                return caller;
            }
            let Some(parent) = process.parent() else {
                caller.restricted = true;
                return caller;
            };
            if parent.as_u32() == 0 {
                return caller;
            }
            pid = parent;
        }
        caller.restricted = true;
        caller
    }
}

/// A second check for commands which should never be approved for injection
/// by an agent. The exact positive allowlist is held in the signed vault.
#[must_use]
pub fn unsafe_command(argv: &[String]) -> bool {
    let Some(first) = argv.first() else {
        return true;
    };
    let name = Path::new(first)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let interpreter = name == "python"
        || name.starts_with("python3")
        || name.starts_with("python2")
        || matches!(name.as_str(), "node" | "nodejs" | "ruby" | "perl");
    matches!(
        name.as_str(),
        "" | "env"
            | "printenv"
            | "set"
            | "export"
            | "echo"
            | "nexv"
            | "powershell"
            | "pwsh"
            | "cmd"
            | "sh"
            | "bash"
            | "zsh"
            | "fish"
            | "dash"
            | "csh"
            | "setsid"
            | "nohup"
            | "disown"
            | "script"
            | "unshare"
    ) || argv.iter().skip(1).any(|arg| {
        let lower = arg.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "-c" | "-e" | "-p" | "--eval" | "--print" | "-command" | "-enc" | "-encodedcommand"
        ) || [
            "-c=",
            "-e=",
            "-p=",
            "--eval=",
            "--print=",
            "-command=",
            "-command:",
            "-enc=",
            "-enc:",
            "-encodedcommand=",
            "-encodedcommand:",
        ]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
            || (interpreter
                && (lower.starts_with("-c") || lower.starts_with("-e") || lower.starts_with("-p")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsafe_command_blocks_shells_dumpers_and_eval_flags() {
        for blocked in [
            vec![],
            vec![""],
            vec!["sh", "-c", "echo hi"],
            vec!["/bin/bash", "script.sh"],
            vec!["pwsh"],
            vec!["printenv"],
            vec!["env"],
            vec!["echo", "$SECRET"],
            vec!["nexv", "get", "SECRET"],
            vec!["python3", "-C", "import os; print(os.environ)"],
            vec!["python3", "-c=import os"],
            vec!["python3", "-cimport os"],
            vec!["node", "-e", "console.log(process.env)"],
            vec!["node", "-econsole.log(process.env)"],
            vec!["node", "--eval=console.log(process.env)"],
            vec!["node", "--print=process.env"],
            vec!["pwsh", "-command", "Get-ChildItem Env:"],
            vec!["pwsh", "-Command:Get-ChildItem Env:"],
            vec!["powershell", "-EncodedCommand", "ZQBjAGgAbwA="],
            vec!["powershell", "-enc", "ZQBjAGgAbwA="],
            vec!["powershell", "-enc:ZQBjAGgAbwA="],
            vec!["ruby", "--eval", "puts ENV"],
            vec!["setsid", "true"],
            vec!["nohup", "true"],
            vec!["disown"],
            vec!["/usr/bin/script", "-q", "/dev/null"],
            vec!["unshare", "-r", "true"],
        ] {
            let argv: Vec<String> = blocked.into_iter().map(str::to_owned).collect();
            assert!(unsafe_command(&argv), "expected blocked: {argv:?}");
        }

        for expected_agent in [
            "aider",
            "cline",
            "opencode",
            "grok",
            "agent-host",
            "copilot",
            "claude-code",
            "gemini-cli",
        ] {
            assert!(agent(expected_agent), "expected agent: {expected_agent}");
        }

        for allowed in [
            vec!["cargo", "test"],
            vec!["go", "test", "-cover"],
            vec!["python3", "manage.py", "migrate"],
            vec!["python3", "script.py"],
            vec!["/usr/bin/true"],
        ] {
            let argv: Vec<String> = allowed.into_iter().map(str::to_owned).collect();
            assert!(!unsafe_command(&argv), "expected allowed: {argv:?}");
        }
    }
}
