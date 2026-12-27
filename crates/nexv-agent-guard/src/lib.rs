//! Conservative caller attribution and opt-in project hooks.
mod hooks;
pub use hooks::{install, respond};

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
    ]
    .iter()
    .any(|tag| lower.contains(tag))
}

/// Interactive shells are the only ancestor that proves a live human session.
/// `sh`/`dash` wrappers are deliberately excluded: they are exactly how a
/// scripted caller wraps the invocations it does not want attributed.
fn human_shell(name: &str) -> bool {
    let trimmed = name.trim_start_matches('-');
    let lower = trimmed
        .strip_suffix(".exe")
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "bash" | "zsh" | "fish" | "nu" | "nushell" | "pwsh" | "powershell"
    )
}

/// A walked ancestry that shows neither an agent nor an interactive shell is
/// inconclusive. `setsid` plus parent exit reparents `nexv` to PID 1
/// (init/systemd/launchd) and `env -i` strips every marker variable, erasing
/// the launching agent from both attribution inputs; trusting the severed
/// chain would let any scripted caller launder its invocation past the
/// restricted-subcommand gate and the `nexv run` allowlist. Fail closed
/// instead: keep whatever restriction already accumulated, and require a
/// recognized live shell before a truncated chain may run unrestricted.
fn unattributed_ancestry(restricted: bool, parents: &[(u32, String)]) -> bool {
    restricted || !parents.iter().any(|(_, name)| human_shell(name))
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
                // Orphan-reparent truncation: fail closed unless the walked
                // chain proves an agent (already restricted) or a live shell.
                caller.restricted = unattributed_ancestry(caller.restricted, &caller.parents);
                return caller;
            }
            let Some(parent) = process.parent() else {
                caller.restricted = true;
                return caller;
            };
            if parent.as_u32() == 0 {
                caller.restricted = unattributed_ancestry(caller.restricted, &caller.parents);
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
        ] {
            let argv: Vec<String> = blocked.into_iter().map(str::to_owned).collect();
            assert!(unsafe_command(&argv), "expected blocked: {argv:?}");
        }

        for expected_agent in ["aider", "cline", "opencode", "claude-code", "gemini-cli"] {
            assert!(agent(expected_agent), "expected agent: {expected_agent}");
        }

        for allowed in [
            vec!["cargo", "test"],
            vec!["go", "test", "-cover"],
            vec!["python3", "manage.py", "migrate"],
            vec!["/usr/bin/true"],
        ] {
            let argv: Vec<String> = allowed.into_iter().map(str::to_owned).collect();
            assert!(!unsafe_command(&argv), "expected allowed: {argv:?}");
        }
    }

    #[test]
    fn human_shell_matches_interactive_shells_only() {
        for name in [
            "bash",
            "-bash",
            "zsh",
            "fish",
            "nu",
            "nushell",
            "pwsh",
            "powershell",
            "powershell.exe",
        ] {
            assert!(human_shell(name), "expected shell: {name}");
        }
        for name in [
            "sh",
            "dash",
            "csh",
            "init",
            "systemd",
            "launchd",
            "claude",
            "codex",
            "",
        ] {
            assert!(!human_shell(name), "expected non-shell: {name}");
        }
    }

    #[test]
    fn severed_ancestry_fails_closed() {
        // setsid + parent exit reparents nexv to PID 1; env -i scrubbed the
        // markers. No agent name and no interactive shell is left to see.
        for chain in [
            vec![(1, "init".to_owned())],
            vec![(1, "systemd".to_owned())],
            vec![(1, "launchd".to_owned())],
            // a surviving wrapper shell is not a live interactive session
            vec![(4100, "sh".to_owned()), (1, "init".to_owned())],
        ] {
            assert!(
                unattributed_ancestry(false, &chain),
                "expected restricted: {chain:?}"
            );
        }
    }

    #[test]
    fn recognized_ancestry_keeps_prior_verdict() {
        // live human session: interactive shell in the walked chain
        let human = vec![
            (4100, "bash".to_owned()),
            (4000, "sshd".to_owned()),
            (1, "init".to_owned()),
        ];
        assert!(!unattributed_ancestry(false, &human));
        // agent session: already restricted, stays restricted
        let agent_chain = vec![(910, "node (claude)".to_owned()), (1, "init".to_owned())];
        assert!(unattributed_ancestry(true, &agent_chain));
        // markers alone also stay restricted
        assert!(unattributed_ancestry(true, &[(1, "init".to_owned())]));
    }
}
