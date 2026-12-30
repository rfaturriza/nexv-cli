use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

pub const HOOK_FILES: [(&str, &str, &str); 10] = [
    ("claude", ".claude", "settings.json"),
    ("codex", ".codex", "hooks.json"),
    ("cursor", ".cursor", "hooks.json"),
    ("antigravity", ".agents", "hooks.json"),
    ("copilot", ".github/hooks", "nexv.json"),
    ("grok", ".grok/hooks", "nexv.json"),
    ("gemini", ".gemini", "settings.json"),
    ("windsurf", ".windsurf", "hooks.json"),
    ("cline", ".clinerules/hooks", "PreToolUse"),
    ("opencode", ".opencode/plugins", "nexv.ts"),
];

const MANAGED_MARKER: &str = "nexv-managed";

const CLINE_PRE_TOOL_USE_SCRIPT: &str =
    "#!/bin/sh\n# nexv-managed\nexec nexv agent hook --client cline\n";

const OPENCODE_PLUGIN_TS: &str = r#"// nexv-managed
import { execFileSync } from "node:child_process";

type ToolInput = { tool: string };
type ToolOutput = { args?: Record<string, unknown> };

export const NexvGuardPlugin = async () => ({
  "tool.execute.before": async (input: ToolInput, output: ToolOutput) => {
    const payload = JSON.stringify({
      toolName: input.tool,
      toolArgs: output.args ?? {},
    });
    const stdout = execFileSync("nexv", ["agent", "hook", "--client", "opencode"], {
      input: payload,
      encoding: "utf8",
    });
    const decision = JSON.parse(stdout || "{}") as { decision?: string; reason?: string };
    if (decision.decision === "deny") {
      throw new Error(
        decision.reason ?? "NEXV blocked access to credentials or security settings",
      );
    }
  },
});
"#;

const EXPLICIT_ENV_PATTERNS: [&str; 12] = [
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
];

const DETACHER_WORDS: [&str; 5] = ["printenv", "setsid", "nohup", "disown", "unshare"];

const RESTRICTED_NEXV_SUBCOMMANDS: [&str; 13] = [
    "get", "recovery", "revoke", "grant", "guard", "machine", "allow", "init", "import", "rm",
    "unlock", "pair", "sync",
];

const CLAUDE_CODEX_MATCHER: &str =
    "Bash|PowerShell|Read|Edit|MultiEdit|Write|NotebookEdit|apply_patch|Grep|Glob";
const ANTIGRAVITY_MATCHER: &str = "run_command|read_file|write_file|edit_file|view_file|write_to_file|replace_file_content|multi_replace_file_content|grep_search|find_by_name";
const GEMINI_MATCHER: &str = "run_shell_command|read_file|write_file|replace|list_directory|glob|grep_search|search_file_content|read_many_files";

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

fn ensure_no_symlink_ancestors(root: &Path, folder: &str) -> Result<()> {
    let mut current = root.to_path_buf();
    for component in Path::new(folder).components() {
        current.push(component);
        if let Ok(meta) = current.symlink_metadata() {
            ensure!(meta.is_dir(), "agent directory must not be a symlink");
        }
    }
    Ok(())
}

fn merge_matcher_hooks(
    settings: &mut Value,
    events: [&str; 2],
    matcher: &str,
    command: &str,
    name: Option<&str>,
) -> Result<()> {
    for (idx, event) in events.into_iter().enumerate() {
        let handler = if idx == 1 {
            format!("{command} --post")
        } else {
            command.to_owned()
        };
        let mut entry = json!({"type":"command","command":handler});
        if let Some(label) = name {
            entry["name"] = json!(label);
        }
        let rule = json!({"matcher":matcher,"hooks":[entry]});
        let slot = &mut settings["hooks"][event];
        if slot.is_null() {
            *slot = json!([rule]);
            continue;
        }
        let arr = slot
            .as_array_mut()
            .context("existing hook field must be an array")?;
        if arr.contains(&rule) {
            continue;
        }
        // Replace older nexv-managed entries for this exact handler instead of duplicating.
        arr.retain(|existing| {
            !existing
                .get("hooks")
                .and_then(Value::as_array)
                .is_some_and(|list| {
                    list.len() == 1
                        && list[0].get("command").and_then(Value::as_str) == Some(handler.as_str())
                })
        });
        arr.push(rule);
    }
    Ok(())
}

fn merge_claude_permissions(settings: &mut Value) -> Result<()> {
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
    Ok(())
}

fn merge(settings: &mut Value, client: &str) -> Result<()> {
    ensure!(
        settings.is_object() && (settings["hooks"].is_null() || settings["hooks"].is_object()),
        "invalid hooks configuration"
    );
    let command = format!("nexv agent hook --client {client}");
    match client {
        "cursor" => {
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
        }
        "copilot" => {
            ensure!(
                settings["version"].is_null() || settings["version"] == 1,
                "unsupported Copilot hook version"
            );
            settings["version"] = json!(1);
            for (event, is_post) in [("preToolUse", false), ("postToolUse", true)] {
                let handler = if is_post {
                    format!("{command} --post")
                } else {
                    command.clone()
                };
                append_unique(
                    &mut settings["hooks"][event],
                    json!({"bash":handler,"powershell":handler,"timeoutSec":15}),
                )?;
            }
        }
        "windsurf" => {
            for event in [
                "pre_read_code",
                "pre_write_code",
                "pre_run_command",
                "pre_mcp_tool_use",
            ] {
                append_unique(
                    &mut settings["hooks"][event],
                    json!({"command":command,"show_output":true}),
                )?;
            }
            append_unique(
                &mut settings["hooks"]["post_run_command"],
                json!({"command":format!("{command} --post"),"show_output":false}),
            )?;
        }
        "gemini" => {
            ensure!(
                settings["tools"].is_null() || settings["tools"].is_object(),
                "invalid Gemini tools configuration"
            );
            settings["tools"]["enableHooks"] = json!(true);
            merge_matcher_hooks(
                settings,
                ["BeforeTool", "AfterTool"],
                GEMINI_MATCHER,
                &command,
                Some("nexv-guard"),
            )?;
        }
        "antigravity" => {
            merge_matcher_hooks(
                settings,
                ["PreToolUse", "PostToolUse"],
                ANTIGRAVITY_MATCHER,
                &command,
                None,
            )?;
        }
        "claude" | "codex" | "grok" => {
            merge_matcher_hooks(
                settings,
                ["PreToolUse", "PostToolUse"],
                CLAUDE_CODEX_MATCHER,
                &command,
                None,
            )?;
            if client == "claude" {
                merge_claude_permissions(settings)?;
            }
        }
        _ => anyhow::bail!("unsupported JSON hook client: {client}"),
    }
    Ok(())
}

enum PlannedWrite {
    Json {
        dir: PathBuf,
        path: PathBuf,
        value: Value,
    },
    Text {
        dir: PathBuf,
        path: PathBuf,
        content: &'static str,
        executable: bool,
    },
}

fn read_existing_text(path: &Path) -> Result<Option<String>> {
    match path.symlink_metadata() {
        Ok(m) => {
            ensure!(
                m.is_file() && m.len() <= 1024 * 1024,
                "invalid agent settings file"
            );
            let bytes = fs::read(path)?;
            let text =
                std::str::from_utf8(&bytes).context("agent hook file must be valid UTF-8")?;
            Ok(Some(text.to_owned()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// # Errors
/// Preflight every file before writing. Existing unrelated settings survive
/// reinstallation. Symbolic links and malformed JSON are refused.
pub fn install(root: &Path) -> Result<()> {
    install_clients(root, &[])
}

/// # Errors
/// Installs hooks for all supported clients when `selected` is empty, or only
/// for the named clients. Preflights every target before writing any file.
pub fn install_clients(root: &Path, selected: &[String]) -> Result<()> {
    for name in selected {
        ensure!(
            HOOK_FILES.iter().any(|(client, _, _)| client == name),
            "unknown hook client: {name}"
        );
    }

    let mut updates = Vec::new();
    for (client, folder, file) in HOOK_FILES {
        if !selected.is_empty() && !selected.iter().any(|s| s == client) {
            continue;
        }
        ensure_no_symlink_ancestors(root, folder)?;
        let dir = root.join(folder);
        let path = dir.join(file);

        match client {
            "cline" | "opencode" => {
                let (content, executable) = if client == "cline" {
                    (CLINE_PRE_TOOL_USE_SCRIPT, true)
                } else {
                    (OPENCODE_PLUGIN_TS, false)
                };
                if let Some(existing) = read_existing_text(&path)? {
                    ensure!(
                        existing.contains(MANAGED_MARKER),
                        "existing custom {client} hook at {}; integrate nexv manually",
                        path.display()
                    );
                    if existing == content {
                        continue;
                    }
                }
                updates.push(PlannedWrite::Text {
                    dir,
                    path,
                    content,
                    executable,
                });
            }
            _ => {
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
                    updates.push(PlannedWrite::Json {
                        dir,
                        path,
                        value: settings,
                    });
                }
            }
        }
    }

    for update in updates {
        match update {
            PlannedWrite::Json { dir, path, value } => {
                fs::create_dir_all(&dir)?;
                let mut temp = NamedTempFile::new_in(&dir)?;
                serde_json::to_writer_pretty(&mut temp, &value)?;
                writeln!(temp)?;
                temp.as_file().sync_all()?;
                temp.persist(&path)?;
            }
            PlannedWrite::Text {
                dir,
                path,
                content,
                executable,
            } => {
                fs::create_dir_all(&dir)?;
                let mut temp = NamedTempFile::new_in(&dir)?;
                temp.write_all(content.as_bytes())?;
                temp.as_file().sync_all()?;
                #[cfg(unix)]
                if executable {
                    use std::os::unix::fs::PermissionsExt;
                    let mut perms = temp.as_file().metadata()?.permissions();
                    perms.set_mode(0o755);
                    temp.as_file().set_permissions(perms)?;
                }
                #[cfg(not(unix))]
                let _ = executable;
                temp.persist(&path)?;
            }
        }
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
        ".github/hooks",
        ".grok/hooks",
        ".gemini/settings",
        ".windsurf/hooks",
        ".clinerules/hooks",
        ".opencode/plugins",
        "opencode.json",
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
        let file = head.rsplit('/').next().unwrap_or(head);
        let stem = file.strip_suffix(".exe").unwrap_or(file);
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

fn split_words(normalized: &str) -> Vec<&str> {
    normalized
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|s| !s.is_empty())
        .collect()
}

fn has_restricted_nexv_call(words: &[&str]) -> bool {
    words.contains(&"nexv")
        && words
            .iter()
            .any(|word| RESTRICTED_NEXV_SUBCOMMANDS.contains(word))
}

fn forbidden_content(text: &str) -> bool {
    let normalized = text.to_ascii_lowercase().replace('\\', "/");
    if EXPLICIT_ENV_PATTERNS
        .iter()
        .any(|pattern| normalized.contains(pattern))
    {
        return true;
    }
    let words = split_words(&normalized);
    words.iter().any(|w| DETACHER_WORDS.contains(w))
        || invokes_pty_script(&normalized)
        || has_restricted_nexv_call(&words)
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
        ".github/hooks",
        ".grok/hooks",
        ".gemini/settings",
        ".windsurf/hooks",
        ".clinerules/hooks",
        ".opencode/plugins",
        "opencode.json",
    ]
    .iter()
    .chain(EXPLICIT_ENV_PATTERNS.iter())
    .any(|pattern| normalized.contains(pattern))
    {
        return true;
    }

    let words = split_words(&normalized);
    words.iter().any(|w| {
        DETACHER_WORDS.contains(w) || matches!(*w, "env" | "set" | "export" | "declare" | "compgen")
    }) || invokes_pty_script(&normalized)
        || (words.contains(&"echo") && normalized.contains('$'))
        || has_restricted_nexv_call(&words)
}

fn looks_like_patch(text: &str) -> bool {
    let trimmed = text.trim_start();
    trimmed.starts_with("*** Begin Patch")
        || text.lines().any(|line| {
            let l = line.trim_start();
            l.starts_with("*** Add File:")
                || l.starts_with("*** Update File:")
                || l.starts_with("*** Delete File:")
                || l.starts_with("Add File:")
                || l.starts_with("Update File:")
                || l.starts_with("Delete File:")
        })
        || (text.lines().any(|l| l.trim_start().starts_with("--- "))
            && text.lines().any(|l| l.trim_start().starts_with("+++ ")))
}

fn patch_target_path(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    for prefix in [
        "*** Add File:",
        "*** Update File:",
        "*** Delete File:",
        "*** Move to:",
        "Add File:",
        "Update File:",
        "Delete File:",
        "Move to:",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return Some(rest.trim());
        }
    }
    trimmed
        .strip_prefix("--- ")
        .or_else(|| trimmed.strip_prefix("+++ "))
        .map(|p| {
            let p = p.split('\t').next().unwrap_or(p).trim();
            p.strip_prefix("a/")
                .or_else(|| p.strip_prefix("b/"))
                .unwrap_or(p)
        })
        .filter(|p| *p != "/dev/null")
}

fn forbidden_patch(patch: &str) -> bool {
    let mut found_target = false;
    for raw_line in patch.lines() {
        if let Some(path) = patch_target_path(raw_line) {
            found_target = true;
            if path.is_empty() || forbidden_path(path) {
                return true;
            }
            continue;
        }
        if let Some(added) = raw_line
            .strip_prefix('+')
            .filter(|_| !raw_line.starts_with("+++"))
            && forbidden_content(added)
        {
            return true;
        }
    }
    !found_target
}

fn extract_tool_name(value: &Value) -> Option<&str> {
    value
        .get("tool_name")
        .or_else(|| value.get("toolName"))
        .or_else(|| value.get("agent_action_name"))
        .or_else(|| value.get("preToolUse").and_then(|v| v.get("toolName")))
        .or_else(|| {
            value
                .get("toolCall")
                .or_else(|| value.get("tool_call"))
                .and_then(|tc| tc.get("name").or_else(|| tc.get("tool")))
        })
        .and_then(Value::as_str)
}

fn extract_tool_payload(value: &Value) -> Cow<'_, Value> {
    if let Some(v) = value.get("tool_input").or_else(|| value.get("toolInput")) {
        return Cow::Borrowed(v);
    }
    if let Some(v) = value.get("toolArgs") {
        if let Some(raw) = v.as_str()
            && let Ok(parsed) = serde_json::from_str::<Value>(raw)
        {
            return Cow::Owned(parsed);
        }
        return Cow::Borrowed(v);
    }
    if let Some(v) = value
        .get("arguments")
        .or_else(|| value.get("tool_info"))
        .or_else(|| value.get("preToolUse").and_then(|p| p.get("parameters")))
        .or_else(|| value.get("parameters"))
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
    {
        return Cow::Borrowed(v);
    }
    Cow::Borrowed(value)
}

fn check_content_fields(tool: &Value, found: &mut bool) -> bool {
    for key in [
        "content",
        "contents",
        "file_text",
        "new_string",
        "new_str",
        "newText",
        "Replacement",
        "ReplacementContent",
        "CodeContent",
    ] {
        if let Some(field) = tool.get(key) {
            *found = true;
            if field.as_str().is_none_or(forbidden_content) {
                return true;
            }
        }
    }

    for key in ["edits", "Edits", "ReplacementChunks"] {
        if let Some(arr) = tool.get(key).and_then(Value::as_array) {
            *found = true;
            for item in arr {
                let mut item_checked = false;
                for content_key in [
                    "new_string",
                    "new_str",
                    "newText",
                    "Replacement",
                    "ReplacementContent",
                    "content",
                ] {
                    if let Some(field) = item.get(content_key) {
                        item_checked = true;
                        if field.as_str().is_none_or(forbidden_content) {
                            return true;
                        }
                    }
                }
                if !item_checked {
                    return true;
                }
            }
        }
    }
    false
}

fn deny_input(value: &Value) -> bool {
    let tool_name = extract_tool_name(value).map(str::to_ascii_lowercase);
    let is_apply_patch = tool_name.as_deref() == Some("apply_patch");
    let tool = extract_tool_payload(value);
    if let Some(raw) = tool.as_str() {
        return !(is_apply_patch || looks_like_patch(raw)) || forbidden_patch(raw);
    }
    let mut found = false;

    for key in ["command", "CommandLine", "command_line", "cmd", "input"] {
        if let Some(field) = tool.get(key) {
            found = true;
            let denied = field.as_str().is_none_or(|s| {
                if is_apply_patch || looks_like_patch(s) {
                    forbidden_patch(s)
                } else {
                    forbidden_command(s)
                }
            });
            if denied {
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

    if check_content_fields(&tool, &mut found) {
        return true;
    }

    !found
}

/// # Errors
/// Emits the host's explicit denial object even for malformed hook requests.
/// Returns the exit code to terminate the hook process with (`2` for Windsurf denials).
pub fn respond(
    client: &str,
    post: bool,
    input: impl Read,
    mut output: impl Write,
    mut err_output: impl Write,
) -> Result<i32> {
    ensure!(
        HOOK_FILES.iter().any(|(name, _, _)| *name == client),
        "unknown hook client"
    );
    let mut bytes = Vec::new();
    let valid = input.take(1_048_577).read_to_end(&mut bytes).is_ok() && bytes.len() <= 1_048_576;
    let denied = !valid || serde_json::from_slice::<Value>(&bytes).map_or(true, |v| deny_input(&v));
    let reason = "NEXV blocked access to credentials or security settings";

    if client == "windsurf" {
        if !post && denied {
            writeln!(err_output, "{reason}")?;
            return Ok(2);
        }
        return Ok(0);
    }

    let result = match (client, post, denied) {
        ("cursor", false, true) => json!({"permission":"deny","user_message":reason}),
        ("cursor", false, false) => json!({"permission":"allow"}),
        ("cline", false, true) => json!({"cancel":true,"errorMessage":reason}),
        ("cline", _, false) | ("cline", true, true) => json!({"cancel":false}),
        ("gemini" | "antigravity" | "opencode", false, true) => {
            json!({"decision":"deny","reason":reason})
        }
        ("gemini", false, false) => json!({"decision":"allow"}),
        ("copilot", false, false) => {
            json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}})
        }
        ("copilot", true, true) => json!({"additionalContext":reason}),
        (_, false, true) => {
            json!({"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":reason}})
        }
        ("claude" | "codex" | "grok" | "gemini", true, true) => {
            json!({"decision":"block","reason":reason})
        }
        _ => json!({}),
    };
    writeln!(output, "{result}")?;
    Ok(0)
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
        let first_cline = fs::read_to_string(dir.path().join(".clinerules/hooks/PreToolUse"))?;
        let first_opencode = fs::read_to_string(dir.path().join(".opencode/plugins/nexv.ts"))?;
        install(dir.path())?;
        let second_claude = fs::read_to_string(claude_dir.join("settings.json"))?;
        assert_eq!(first_claude, second_claude);
        assert_eq!(
            first_cline,
            fs::read_to_string(dir.path().join(".clinerules/hooks/PreToolUse"))?
        );
        assert_eq!(
            first_opencode,
            fs::read_to_string(dir.path().join(".opencode/plugins/nexv.ts"))?
        );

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
        assert!(pre_matcher.contains("NotebookEdit"));

        let antigravity: Value =
            serde_json::from_str(&fs::read_to_string(dir.path().join(".agents/hooks.json"))?)?;
        let ag_matcher = antigravity["hooks"]["PreToolUse"][0]["matcher"]
            .as_str()
            .unwrap();
        assert!(ag_matcher.contains("grep_search|find_by_name"));

        let copilot: Value = serde_json::from_str(&fs::read_to_string(
            dir.path().join(".github/hooks/nexv.json"),
        )?)?;
        assert_eq!(copilot["version"], 1);
        assert!(copilot["hooks"]["preToolUse"][0]["bash"].is_string());

        let gemini: Value = serde_json::from_str(&fs::read_to_string(
            dir.path().join(".gemini/settings.json"),
        )?)?;
        assert_eq!(gemini["tools"]["enableHooks"], true);
        assert!(gemini["hooks"]["BeforeTool"].is_array());
        assert!(gemini["hooks"]["AfterTool"].is_array());

        let windsurf: Value = serde_json::from_str(&fs::read_to_string(
            dir.path().join(".windsurf/hooks.json"),
        )?)?;
        assert!(windsurf["hooks"]["pre_run_command"].is_array());
        assert!(windsurf["hooks"]["pre_write_code"].is_array());

        for (_, folder, file) in HOOK_FILES {
            assert!(dir.path().join(folder).join(file).is_file());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join(".clinerules/hooks/PreToolUse"))?
                .permissions()
                .mode();
            assert_ne!(mode & 0o111, 0, "cline hook must be executable");
        }
        Ok(())
    }

    #[test]
    fn install_selective_clients_and_protects_custom_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        install_clients(dir.path(), &["copilot".to_owned()])?;
        assert!(dir.path().join(".github/hooks/nexv.json").is_file());
        assert!(!dir.path().join(".claude/settings.json").exists());
        assert!(install_clients(dir.path(), &["unknown".to_owned()]).is_err());

        let cline_dir = dir.path().join(".clinerules/hooks");
        fs::create_dir_all(&cline_dir)?;
        fs::write(cline_dir.join("PreToolUse"), b"#!/bin/sh\necho custom\n")?;
        assert!(install_clients(dir.path(), &["cline".to_owned()]).is_err());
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
            br#"{"toolName":"bash","toolArgs":"{\"command\":\"printenv\"}"}"#.as_slice(),
            br#"{"toolName":"apply_patch","toolArgs":"{\"input\":\"*** Begin Patch\\n*** Update File: .github/hooks/nexv.json\\n+{\\\"version\\\":1}\\n*** End Patch\"}"}"#.as_slice(),
            br#"{"toolName":"apply_patch","toolArgs":"*** Begin Patch\n*** Update File: .env\n+SECRET=1\n*** End Patch"}"#.as_slice(),
            br#"{"toolName":"create","toolArgs":{"path":"src/a.ts","file_text":"export const x = process.env.KEY;"}}"#.as_slice(),
            br#"{"tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch\n*** Update File: DEPLOYMENT.md\n+Use process.env.PORT here\n*** End Patch"}}"#.as_slice(),
            br#"{"tool_input":{"patch":"*** Begin Patch\n*** Update File: src/lib/env.ts\n+const x = process.env.PORT;\n"}}"#.as_slice(),
            br#"{"tool_input":{"file_path":"src/lib/env.ts","content":"export const x = process.env.PORT;"}}"#.as_slice(),
            br#"{"tool_input":{"file_path":"README.md","edits":[{"old_string":"old","new_string":"run printenv"}]}}"#.as_slice(),
            br#"{"toolInput":{"file_path":"README.md"},"resolvedPath":"/repo/.env"}"#.as_slice(),
            br#"{"toolName":"EditNotebook","toolInput":{"target_notebook":"/repo/.env"}}"#.as_slice(),
            br#"{"agent_action_name":"pre_run_command","tool_info":{"command_line":"cat .env"}}"#.as_slice(),
            br#"{"preToolUse":{"toolName":"write_to_file","parameters":{"path":".env","content":"A=1"}}}"#.as_slice(),
            br#"{"tool_input":{"command":"setsid bash -c 'id'"}}"#.as_slice(),
            br#"{"tool_input":{"command":"nohup ./tool &"}}"#.as_slice(),
            br#"{"tool_input":{"command":"unshare -r sh"}}"#.as_slice(),
            br#"{"tool_input":{"command":"/usr/bin/script -q /dev/null"}}"#.as_slice(),
            br#"{"tool_input":{"command":"cd /tmp && sudo script -q /dev/null"}}"#.as_slice(),
            br#"{"tool_input":{"file_path":"nexv.toml"}}"#.as_slice(),
            br#"{"tool_input":{"file_path":".env"}}"#.as_slice(),
            br#"{"tool_input":{"filepath":".env.local"}}"#.as_slice(),
            br#"{"tool_input":{"Path":"/repo/.claude/settings.json"}}"#.as_slice(),
            br#"{"tool_input":{"file_path":".github/hooks/nexv.json"}}"#.as_slice(),
            br#"{"tool_input":{"file_path":".gemini/settings.json"}}"#.as_slice(),
            br#"{"tool_input":{"file_path":".windsurf/hooks.json"}}"#.as_slice(),
            br#"{"tool_input":{"file_path":".clinerules/hooks/PreToolUse"}}"#.as_slice(),
            br#"{"tool_input":{"file_path":".opencode/plugins/nexv.ts"}}"#.as_slice(),
            br#"{"tool_input":{"file_path":"opencode.json"}}"#.as_slice(),
            br#"{"arguments":{"target_file":"vault.sqlite"}}"#.as_slice(),
            br#"{"tool_input":{"paths":["src/lib/env.ts",".env"]}}"#.as_slice(),
            br#"{"tool_input":{"patch":"*** Begin Patch\n*** Update File: .env\n+SECRET=1\n"}}"#
                .as_slice(),
            br#"{"tool_input":{"patch":"no file header here"}}"#.as_slice(),
            br#"{"toolName":"bash","toolArgs":"{not json"}"#.as_slice(),
            br#"{"tool_input":{}}"#.as_slice(),
            b"malformed".as_slice(),
        ];

        for payload in blocked_inputs {
            for (client, _, _) in HOOK_FILES {
                let mut out = Vec::new();
                let mut err = Vec::new();
                let code = respond(client, false, payload, &mut out, &mut err)?;
                if client == "windsurf" {
                    assert_eq!(code, 2, "windsurf must exit 2 on deny");
                    assert_eq!(out, [] as [u8; 0]);
                    assert_ne!(err, [] as [u8; 0]);
                    continue;
                }
                assert_eq!(code, 0, "{client} pre-hook exit code");
                let val: Value = serde_json::from_slice(&out)?;
                match client {
                    "cursor" => assert_eq!(val["permission"], "deny"),
                    "cline" => assert_eq!(val["cancel"], true),
                    "antigravity" | "gemini" | "opencode" => {
                        assert_eq!(val["decision"], "deny");
                    }
                    _ => assert_eq!(val["hookSpecificOutput"]["permissionDecision"], "deny"),
                }
            }

            for client in ["claude", "codex", "grok", "gemini"] {
                let mut post_out = Vec::new();
                let mut post_err = Vec::new();
                let code = respond(client, true, payload, &mut post_out, &mut post_err)?;
                assert_eq!(code, 0);
                let val: Value = serde_json::from_slice(&post_out)?;
                assert_eq!(val["decision"], "block", "{client} post block");
            }
            let mut copilot_post = Vec::new();
            assert_eq!(
                respond("copilot", true, payload, &mut copilot_post, Vec::new())?,
                0
            );
            let cp_val: Value = serde_json::from_slice(&copilot_post)?;
            assert!(cp_val["additionalContext"].is_string());

            let mut ws_post = Vec::new();
            assert_eq!(
                respond("windsurf", true, payload, &mut ws_post, Vec::new())?,
                0
            );
            assert_eq!(ws_post, [] as [u8; 0]);
        }
        Ok(())
    }

    #[test]
    fn respond_allows_safe_inputs_across_clients() -> Result<()> {
        let safe_inputs = [
            br#"{"tool_input":{"command":"nexv run -- cargo test"}}"#.as_slice(),
            br#"{"toolCall":{"id":"toolu_01","name":"run_command","args":{"CommandLine":"nexv --version"}}}"#.as_slice(),
            br#"{"toolCall":{"id":"toolu_02","name":"read_file","args":{"Path":"src/main.rs"}}}"#.as_slice(),
            br#"{"toolName":"apply_patch","toolArgs":"{\"input\":\"*** Begin Patch\\n*** Update File: .github/filters.yml\\n+filters:\\n+  ci:\\n+    - .github/**\\n*** Update File: DEPLOYMENT.md\\n+Updated CI filter env notes and export rules.\\n*** End Patch\"}"}"#.as_slice(),
            br#"{"toolName":"apply_patch","toolArgs":"*** Begin Patch\n*** Update File: frontend/vercel.json\n@@\n+  \"ignoreCommand\": \"root=\\\"$(git rev-parse --show-toplevel)\\\"; if [ -n \\\"$VERCEL_GIT_PREVIOUS_SHA\\\" ]; then exit 0; else exit 1; fi\",\n*** Update File: docs/DEPLOYMENT.md\n@@\n 2. Set **Root Directory** to `frontend`.\n*** End Patch"}"#.as_slice(),
            br#"{"toolName":"apply_patch","toolArgs":"\"*** Begin Patch\\n*** Update File: frontend/vercel.json\\n+  \\\"ignoreCommand\\\": \\\"exit 1\\\"\\n*** End Patch\""}"#.as_slice(),
            br#"{"toolName":"apply_patch","arguments":"*** Begin Patch\n*** Update File: frontend/vercel.json\n+  \"ignoreCommand\": \"exit 1\"\n*** End Patch"}"#.as_slice(),
            br#"{"toolName":"create","toolArgs":{"path":"src/a.ts","file_text":"export const ok = 1;"}}"#.as_slice(),
            br#"{"tool_name":"apply_patch","tool_input":{"command":"*** Begin Patch\n*** Update File: .github/filters.yml\n+docs:\n+  - DEPLOYMENT.md\n*** End Patch"}}"#.as_slice(),
            br#"{"tool_input":{"file_path":"src/lib/app.ts","old_string":"process.env.PORT","new_string":"config.port"}}"#.as_slice(),
            br#"{"toolName":"EditNotebook","toolInput":{"target_notebook":"notebook.ipynb"}}"#.as_slice(),
            br#"{"toolInput":{"glob":"**/*.rs"}}"#.as_slice(),
            br#"{"toolInput":{"file_path":"src/main.rs"},"resolvedPath":"/repo/src/main.rs"}"#.as_slice(),
            br#"{"agent_action_name":"pre_read_code","tool_info":{"file_path":"/repo/src/main.rs"}}"#.as_slice(),
            br#"{"preToolUse":{"toolName":"read_file","parameters":{"path":"README.md"}}}"#.as_slice(),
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
            br#"{"tool_input":{"patch":"*** Begin Patch\n*** Update File: src/lib/env.ts\n-const x = process.env.PORT;\n+const x = config.port;\n"}}"#.as_slice(),
        ];

        for safe in safe_inputs {
            for (client, _, _) in HOOK_FILES {
                let mut out = Vec::new();
                let mut err = Vec::new();
                let code = respond(client, false, safe, &mut out, &mut err)?;
                assert_eq!(code, 0, "{client} should allow {safe:?}");
                if client == "windsurf" {
                    assert_eq!(out, [] as [u8; 0]);
                    continue;
                }
                let val: Value = serde_json::from_slice(&out)?;
                match client {
                    "cursor" => assert_eq!(val["permission"], "allow"),
                    "cline" => assert_eq!(val["cancel"], false),
                    "gemini" => assert_eq!(val["decision"], "allow"),
                    "copilot" => {
                        assert_eq!(val["hookSpecificOutput"]["permissionDecision"], "allow");
                    }
                    _ => assert_eq!(val, json!({})),
                }
            }
        }
        assert!(respond("unknown", false, safe_inputs[0], Vec::new(), Vec::new()).is_err());
        Ok(())
    }
}
