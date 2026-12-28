use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};
use tempfile::NamedTempFile;

const CLIENTS: [(&str, &str, &str); 4] = [
    ("claude", ".claude", "settings.json"),
    ("codex", ".codex", "hooks.json"),
    ("cursor", ".cursor", "hooks.json"),
    ("antigravity", ".agents", "hooks.json"),
];

fn append_unique(dst: &mut Value, rule: Value) -> Result<()> {
    if dst.is_null() {
        *dst = json!([]);
    }
    let arr = dst
        .as_array_mut()
        .context("existing hook field must be an array")?;
    if !arr.contains(&rule) {
        arr.push(rule);
    }
    Ok(())
}

fn merge(settings: &mut Value, client: &str) -> Result<()> {
    ensure!(
        settings.is_object() && (settings["hooks"].is_null() || settings["hooks"].is_object()),
        "invalid hooks configuration"
    );
    let command = format!("nexv agent hook --client {client}");
    if client == "cursor" {
        ensure!(
            settings["version"].is_null() || settings["version"] == 1,
            "unsupported Cursor hook version"
        );
        settings["version"] = json!(1);
        for event in [
            "beforeShellExecution",
            "beforeReadFile",
            "afterShellExecution",
        ] {
            let handler = if event == "afterShellExecution" {
                format!("{command} --post")
            } else {
                command.clone()
            };
            append_unique(&mut settings["hooks"][event], json!({"command":handler}))?;
        }
    } else {
        let matcher = if client == "antigravity" {
            "run_command|read_file|write_file|edit_file|view_file|write_to_file|replace_file_content|multi_replace_file_content|grep_search|find_by_name"
        } else {
            "Bash|PowerShell|Read|Edit|MultiEdit|Write|NotebookEdit|apply_patch|Grep|Glob"
        };
        for event in ["PreToolUse", "PostToolUse"] {
            let handler = if event == "PostToolUse" {
                format!("{command} --post")
            } else {
                command.clone()
            };
            append_unique(
                &mut settings["hooks"][event],
                json!({"matcher":matcher,"hooks":[{"type":"command","command":handler}]}),
            )?;
        }
    }
    if client == "claude" {
        ensure!(
            settings["permissions"].is_null() || settings["permissions"].is_object(),
            "invalid Claude permissions"
        );
        for rule in [
            "Read(./.env)",
            "Read(./.env.*)",
            "Bash(nexv get *)",
            "Bash(nexv recovery *)",
            "Bash(nexv revoke *)",
            "Bash(nexv allow *)",
            "Bash(nexv guard *)",
            "Bash(nexv rm *)",
            "Bash(nexv unlock *)",
            "Bash(nohup *)",
            "Bash(printenv)",
            "Bash(printenv *)",
            "Bash(script *)",
            "Bash(setsid *)",
            "Bash(unshare *)",
        ] {
            append_unique(&mut settings["permissions"]["deny"], json!(rule))?;
        }
    }
    Ok(())
}

/// # Errors
/// Preflight every file before writing. Existing unrelated settings survive
/// reinstallation. Symbolic links and malformed JSON are refused.
pub fn install(root: &Path) -> Result<()> {
    let mut updates = vec![];
    for (client, folder, file) in CLIENTS {
        let dir = root.join(folder);
        let path = dir.join(file);
        if let Ok(m) = dir.symlink_metadata() {
            ensure!(m.is_dir(), "agent directory must not be a symlink");
        }
        let mut settings = match path.symlink_metadata() {
            Ok(m) => {
                ensure!(
                    m.is_file() && m.len() <= 1024 * 1024,
                    "invalid agent settings file"
                );
                serde_json::from_slice::<Value>(&fs::read(&path)?)
                    .context("malformed agent settings")?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => json!({}),
            Err(e) => return Err(e.into()),
        };
        let before = settings.clone();
        merge(&mut settings, client)?;
        if before != settings {
            updates.push((dir, path, settings));
        }
    }
    for (dir, path, settings) in updates {
        fs::create_dir_all(&dir)?;
        let mut temp = NamedTempFile::new_in(&dir)?;
        serde_json::to_writer_pretty(&mut temp, &settings)?;
        writeln!(temp)?;
        temp.as_file().sync_all()?;
        temp.persist(&path)?;
    }
    Ok(())
}

fn forbidden_path(path: &str) -> bool {
    let normalized = path.trim().to_ascii_lowercase().replace('\\', "/");
    let file_name = normalized.rsplit('/').next().unwrap_or(&normalized);

    let is_safe_env_template =
        matches!(file_name, ".env.example" | ".env.sample" | ".env.template");
    if !is_safe_env_template && (file_name == ".env" || file_name.starts_with(".env.")) {
        return true;
    }

    [
        "device.json",
        "nexv.toml",
        ".sqlite",
        "hooks.json",
        ".claude/settings",
        ".codex/hooks",
        ".cursor/hooks",
        ".agents/hooks",
    ]
    .iter()
    .any(|pattern| normalized.contains(pattern))
}

fn invokes_pty_script(normalized: &str) -> bool {
    for segment in normalized.split([';', '\n', '|', '&', '(', ')', '`']) {
        let mut tokens = segment.split_whitespace().peekable();
        while let Some(tok) = tokens.peek().copied() {
            let is_env_assign = tok.contains('=')
                && !tok.starts_with('-')
                && !tok.starts_with('/')
                && !tok.starts_with('.');
            let is_wrapper = matches!(
                tok,
                "sudo" | "command" | "exec" | "time" | "builtin" | "nice"
            );
            if is_env_assign || is_wrapper {
                tokens.next();
                continue;
            }
            break;
        }
        let Some(head) = tokens.next() else {
            continue;
        };
        let stem = head
            .rsplit('/')
            .next()
            .unwrap_or(head)
            .strip_suffix(".exe")
            .unwrap_or_else(|| head.rsplit('/').next().unwrap_or(head));
        if stem == "script" {
            return true;
        }
        let rest: Vec<&str> = tokens.collect();
        for pair in rest.windows(2) {
            if matches!(pair[0], "xargs" | "-exec" | "-execdir") {
                let target = pair[1].rsplit('/').next().unwrap_or(pair[1]);
                if target.strip_suffix(".exe").unwrap_or(target) == "script" {
                    return true;
                }
            }
        }
    }
    false
}

fn forbidden_command(text: &str) -> bool {
    let normalized = text.to_ascii_lowercase().replace('\\', "/");
    if [
        ".env",
        "device.json",
        "nexv.toml",
        ".sqlite",
        "hooks.json",
        ".claude/settings",
        ".codex/hooks",
        ".cursor/hooks",
        ".agents/hooks",
        "os.environ",
        "from os import environ",
        "process.env",
        "deno.env",
        "bun.env",
        "std::env::var",
        "std::env::vars",
        "platform.environment",
        "system.getenv",
        "getenv(",
        "$env:",
        "env[",
    ]
    .iter()
    .any(|pattern| normalized.contains(pattern))
    {
        return true;
    }

    let words: Vec<_> = normalized
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|s| !s.is_empty())
        .collect();

    words.iter().any(|w| {
        matches!(
            *w,
            "printenv"
                | "env"
                | "set"
                | "export"
                | "declare"
                | "compgen"
                | "setsid"
                | "nohup"
                | "disown"
                | "unshare"
        )
    }) || invokes_pty_script(&normalized)
        || (words.contains(&"echo") && normalized.contains('$'))
        || (words.contains(&"nexv")
            && words.iter().any(|word| {
                matches!(
                    *word,
                    "get"
                        | "recovery"
                        | "revoke"
                        | "grant"
                        | "guard"
                        | "machine"
                        | "allow"
                        | "init"
                        | "import"
                        | "rm"
                        | "unlock"
                        | "pair"
                        | "sync"
                )
            }))
}

fn forbidden_patch(patch: &str) -> bool {
    let mut found_target = false;
    for raw_line in patch.lines() {
        let line = raw_line.trim();
        let target = line
            .strip_prefix("*** Add File:")
            .or_else(|| line.strip_prefix("*** Update File:"))
            .or_else(|| line.strip_prefix("*** Delete File:"))
            .or_else(|| line.strip_prefix("*** Move to:"))
            .map(str::trim)
            .or_else(|| {
                line.strip_prefix("--- ")
                    .or_else(|| line.strip_prefix("+++ "))
                    .map(|p| {
                        let p = p.split('\t').next().unwrap_or(p).trim();
                        p.strip_prefix("a/")
                            .or_else(|| p.strip_prefix("b/"))
                            .unwrap_or(p)
                    })
                    .filter(|p| *p != "/dev/null")
            });

        if let Some(path) = target {
            found_target = true;
            if path.is_empty() || forbidden_path(path) {
                return true;
            }
        }
    }
    !found_target
}

fn deny_input(value: &Value) -> bool {
    let tool = value
        .get("tool_input")
        .or_else(|| value.get("toolInput"))
        .or_else(|| value.get("arguments"))
        .or_else(|| {
            value
                .get("toolCall")
                .or_else(|| value.get("tool_call"))
                .and_then(|tc| {
                    tc.get("args")
                        .or_else(|| tc.get("arguments"))
                        .or_else(|| tc.get("input"))
                })
        })
        .unwrap_or(value);
    let mut found = false;

    for key in ["command", "CommandLine", "command_line", "cmd", "input"] {
        if let Some(field) = tool.get(key) {
            found = true;
            if field.as_str().is_none_or(forbidden_command) {
                return true;
            }
        }
    }

    for key in [
        "file_path",
        "filepath",
        "path",
        "Path",
        "file",
        "target_file",
        "AbsolutePath",
        "TargetFile",
        "SearchPath",
        "SearchDirectory",
        "search_path",
        "target_notebook",
        "uri",
    ] {
        if let Some(field) = tool.get(key) {
            found = true;
            if field.as_str().is_none_or(forbidden_path) {
                return true;
            }
        }
    }

    if let Some(field) = value.get("resolvedPath") {
        found = true;
        if field.as_str().is_none_or(forbidden_path) {
            return true;
        }
    }

    for key in ["paths", "files"] {
        if let Some(arr) = tool.get(key).and_then(Value::as_array) {
            found = true;
            if arr.iter().any(|v| v.as_str().is_none_or(forbidden_path)) {
                return true;
            }
        }
    }

    if let Some(field) = tool.get("patch") {
        found = true;
        if field.as_str().is_none_or(forbidden_patch) {
            return true;
        }
    }

    for key in ["pattern", "Pattern", "query", "Query", "glob"] {
        if let Some(field) = tool.get(key) {
            found = true;
            if field.as_str().is_none_or(forbidden_path) {
                return true;
            }
        }
    }

    !found
}

/// # Errors
/// Emits the host's explicit denial object even for malformed hook requests.
pub fn respond(client: &str, post: bool, input: impl Read, mut output: impl Write) -> Result<()> {
    ensure!(
        CLIENTS.iter().any(|(name, _, _)| *name == client),
        "unknown hook client"
    );
    let mut bytes = Vec::new();
    let valid = input.take(1_048_577).read_to_end(&mut bytes).is_ok() && bytes.len() <= 1_048_576;
    let denied = !valid || serde_json::from_slice::<Value>(&bytes).map_or(true, |v| deny_input(&v));
    let reason = "NEXV blocked access to credentials or security settings";
    let result = match (client, post, denied) {
        ("cursor", false, true) => json!({"permission":"deny","user_message":reason}),
        ("cursor", false, false) => json!({"permission":"allow"}),
        ("antigravity", false, true) => json!({"decision":"deny","reason":reason}),
        (_, false, true) => {
            json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":reason}})
        }
        ("claude" | "codex", true, true) => json!({"decision":"block","reason":reason}),
        _ => json!({}),
    };
    writeln!(output, "{result}")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_writes_all_clients_idempotently_and_preserves_existing() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let claude_dir = dir.path().join(".claude");
        fs::create_dir(&claude_dir)?;
        fs::write(
            claude_dir.join("settings.json"),
            br#"{"theme":"dark","permissions":{"deny":["Read(./secrets.txt)"]}}"#,
        )?;

        install(dir.path())?;
        let first_claude = fs::read_to_string(claude_dir.join("settings.json"))?;
        install(dir.path())?;
        let second_claude = fs::read_to_string(claude_dir.join("settings.json"))?;
        assert_eq!(first_claude, second_claude);

        let parsed: Value = serde_json::from_str(&second_claude)?;
        assert_eq!(parsed["theme"], "dark");
        let deny = parsed["permissions"]["deny"].as_array().unwrap();
        assert!(deny.contains(&json!("Read(./secrets.txt)")));
        assert!(deny.contains(&json!("Read(./.env)")));
        assert!(deny.contains(&json!("Bash(printenv)")));
        assert!(deny.contains(&json!("Bash(nexv unlock *)")));
        assert!(deny.contains(&json!("Bash(setsid *)")));
        assert!(deny.contains(&json!("Bash(script *)")));
        let pre_matcher = parsed["hooks"]["PreToolUse"][0]["matcher"]
            .as_str()
            .unwrap();
        assert!(pre_matcher.contains("Grep|Glob"));

        let antigravity: Value =
            serde_json::from_str(&fs::read_to_string(dir.path().join(".agents/hooks.json"))?)?;
        let ag_matcher = antigravity["hooks"]["PreToolUse"][0]["matcher"]
            .as_str()
            .unwrap();
        assert!(ag_matcher.contains("grep_search|find_by_name"));

        for (_, folder, file) in CLIENTS {
            assert!(dir.path().join(folder).join(file).is_file());
        }
        Ok(())
    }

    #[test]
    fn install_rejects_symlinks_and_malformed_json() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let codex = dir.path().join(".codex");
        fs::create_dir(&codex)?;
        fs::write(codex.join("hooks.json"), b"{not json")?;
        assert!(install(dir.path()).is_err());

        #[cfg(unix)]
        {
            let link_dir = tempfile::tempdir()?;
            let real = link_dir.path().join("real");
            fs::create_dir(&real)?;
            std::os::unix::fs::symlink(&real, link_dir.path().join(".claude"))?;
            assert!(install(link_dir.path()).is_err());
        }
        Ok(())
    }

    #[test]
    fn respond_enforces_client_hook_contracts() -> Result<()> {
        let blocked_inputs = [
            br#"{"tool_input":{"command":"cat .env"}}"#.as_slice(),
            br#"{"tool_input":{"command":"printenv"}}"#.as_slice(),
            br#"{"tool_input":{"command":"python -c 'import os; print(os.environ)'"}}"#.as_slice(),
            br#"{"tool_input":{"command":"node -e 'console.log(process.env)'"}}"#.as_slice(),
            br#"{"tool_input":{"command":"deno eval 'console.log(Deno.env.toObject())'"}}"#
                .as_slice(),
            br#"{"tool_input":{"command":"echo $API_KEY"}}"#.as_slice(),
            br#"{"tool_input":{"command":"nexv get API_KEY"}}"#.as_slice(),
            br#"{"toolCall":{"id":"toolu_03","name":"run_command","args":{"CommandLine":"cat .env"}}}"#.as_slice(),
            br#"{"toolCall":{"id":"toolu_04","name":"read_file","args":{"Path":"/repo/.env"}}}"#.as_slice(),
            br#"{"toolInput":{"file_path":"README.md"},"resolvedPath":"/repo/.env"}"#.as_slice(),
            br#"{"toolName":"EditNotebook","toolInput":{"target_notebook":"/repo/.env"}}"#.as_slice(),
            br#"{"tool_input":{"command":"setsid bash -c 'id'"}}"#.as_slice(),
            br#"{"tool_input":{"command":"nohup ./tool &"}}"#.as_slice(),
            br#"{"tool_input":{"command":"unshare -r sh"}}"#.as_slice(),
            br#"{"tool_input":{"command":"/usr/bin/script -q /dev/null"}}"#.as_slice(),
            br#"{"tool_input":{"command":"cd /tmp && sudo script -q /dev/null"}}"#.as_slice(),
            br#"{"tool_input":{"file_path":"nexv.toml"}}"#.as_slice(),
            br#"{"tool_input":{"file_path":".env"}}"#.as_slice(),
            br#"{"tool_input":{"filepath":".env.local"}}"#.as_slice(),
            br#"{"tool_input":{"Path":"/repo/.claude/settings.json"}}"#.as_slice(),
            br#"{"arguments":{"target_file":"vault.sqlite"}}"#.as_slice(),
            br#"{"tool_input":{"paths":["src/lib/env.ts",".env"]}}"#.as_slice(),
            br#"{"tool_input":{"patch":"*** Begin Patch\n*** Update File: .env\n+SECRET=1\n"}}"#
                .as_slice(),
            br#"{"tool_input":{"patch":"no file header here"}}"#.as_slice(),
            br#"{"tool_input":{}}"#.as_slice(),
            b"malformed".as_slice(),
        ];

        for payload in blocked_inputs {
            for client in ["claude", "codex", "cursor", "antigravity"] {
                let mut out = Vec::new();
                respond(client, false, payload, &mut out)?;
                let val: Value = serde_json::from_slice(&out)?;
                match client {
                    "cursor" => assert_eq!(val["permission"], "deny"),
                    "antigravity" => assert_eq!(val["decision"], "deny"),
                    _ => assert_eq!(val["hookSpecificOutput"]["permissionDecision"], "deny"),
                }
            }
            let mut post_out = Vec::new();
            respond("claude", true, payload, &mut post_out)?;
            let val: Value = serde_json::from_slice(&post_out)?;
            assert_eq!(val["decision"], "block");
        }

        let safe_inputs = [
            br#"{"tool_input":{"command":"nexv run -- cargo test"}}"#.as_slice(),
            br#"{"toolCall":{"id":"toolu_01","name":"run_command","args":{"CommandLine":"nexv --version"}}}"#.as_slice(),
            br#"{"toolCall":{"id":"toolu_02","name":"read_file","args":{"Path":"src/main.rs"}}}"#.as_slice(),
            br#"{"toolName":"EditNotebook","toolInput":{"target_notebook":"notebook.ipynb"}}"#.as_slice(),
            br#"{"toolInput":{"glob":"**/*.rs"}}"#.as_slice(),
            br#"{"toolInput":{"file_path":"src/main.rs"},"resolvedPath":"/repo/src/main.rs"}"#.as_slice(),
            br#"{"tool_input":{"command":"python3 script.py"}}"#.as_slice(),
            br#"{"tool_input":{"command":"npm run build:script"}}"#.as_slice(),
            br#"{"tool_input":{"file_path":"src/lib/env.ts"}}"#.as_slice(),
            br#"{"tool_input":{"filepath":"src/export-utils.ts"}}"#.as_slice(),
            br#"{"tool_input":{"Path":"/repo/src/set-theme.tsx"}}"#.as_slice(),
            br#"{"toolInput":{"TargetFile":"src/lib/env.ts"}}"#.as_slice(),
            br#"{"arguments":{"paths":["src/lib/env.ts","src/export-utils.ts"]}}"#.as_slice(),
            br#"{"file_path":".env.example"}"#.as_slice(),
            br#"{"tool_input":{"file_path":".env.template"}}"#.as_slice(),
            br#"{"tool_input":{"query":"env"}}"#.as_slice(),
            br#"{"tool_input":{"patch":"*** Begin Patch\n*** Update File: src/lib/env.ts\n+const x = process.env.PORT;\n"}}"#.as_slice(),
        ];

        for safe in safe_inputs {
            for client in ["claude", "codex", "cursor", "antigravity"] {
                let mut out = Vec::new();
                respond(client, false, safe, &mut out)?;
                let val: Value = serde_json::from_slice(&out)?;
                if client == "cursor" {
                    assert_eq!(val["permission"], "allow");
                } else {
                    assert_eq!(val, json!({}));
                }
            }
        }
        assert!(respond("unknown", false, safe_inputs[0], Vec::new()).is_err());
        Ok(())
    }
}
