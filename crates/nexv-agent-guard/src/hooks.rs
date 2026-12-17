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
            "run_command|view_file|write_to_file|replace_file_content"
        } else {
            "Bash|PowerShell|Read|Edit|Write|apply_patch"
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
            "Bash(printenv *)",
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

fn forbidden(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    if [
        ".env",
        "device.json",
        "nexv.toml",
        "vault.sqlite",
        "hooks.json",
        ".claude/settings",
        "os.environ",
        "process.env",
        "getenv(",
        "$env:",
    ]
    .iter()
    .any(|pattern| text.contains(pattern))
    {
        return true;
    }
    let words: Vec<_> = text
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|s| !s.is_empty())
        .collect();
    words.iter().any(|w| {
        matches!(
            *w,
            "printenv" | "env" | "set" | "export" | "declare" | "compgen"
        )
    }) || (words.contains(&"echo") && text.contains('$'))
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

fn deny_input(value: &Value) -> bool {
    let tool = value
        .get("tool_input")
        .or_else(|| value.get("toolInput"))
        .unwrap_or(value);
    let mut found = false;
    for key in [
        "command",
        "CommandLine",
        "command_line",
        "cmd",
        "file_path",
        "path",
        "AbsolutePath",
        "TargetFile",
        "input",
        "patch",
    ] {
        if let Some(field) = tool.get(key) {
            found = true;
            if field.as_str().is_none_or(forbidden) {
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
