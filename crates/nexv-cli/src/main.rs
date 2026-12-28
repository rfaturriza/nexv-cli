mod journal;
mod options;
mod project;
mod recovery;
mod team;
#[cfg(test)]
mod tests;

use anyhow::{Context, Result, ensure};
use clap::Parser;
use nexv_agent_guard::Caller;
use nexv_audit::{Audit, Event};
use nexv_crypto::Identity;
use nexv_vault::{Config, Repository, Scope, storage};
use options::{Action, Agent, AuditAction, Cli, Device, Recovery, RelayAction, VaultAction};
use std::{io, path::Path};

struct Session {
    root: std::path::PathBuf,
    data: std::path::PathBuf,
    env: String,
    url: Option<String>,
    identity: Identity,
    machine: bool,
    caller: Caller,
    audit: Audit,
    repo: Repository,
}

impl Session {
    fn record(
        &mut self,
        scope: &Scope,
        action: &str,
        variables: Vec<String>,
        command: Option<&str>,
    ) -> Result<()> {
        let actor = if self.machine {
            "machine"
        } else if self.caller.restricted {
            "ai_agent"
        } else {
            "human"
        };
        let mut event = Event::new(scope, action, actor, &self.identity.public())?;
        event.parents.clone_from(&self.caller.parents);
        event.variables = variables;
        event.executable = command
            .and_then(|v| Path::new(v).file_name())
            .and_then(|v| v.to_str())
            .map(str::to_owned);
        self.audit
            .append(&self.identity, &event)
            .context("cannot commit audit event, access cancelled")
    }
}

fn execute(cli: Cli, root: &Path, dir: &Path, caller: Caller) -> Result<i32> {
    let action = cli.action;
    nexv_vault::validate_env(&cli.env)?;
    ensure!(
        !caller.restricted
            || matches!(
                action,
                Action::List
                    | Action::Run { .. }
                    | Action::Doctor
                    | Action::Relay(RelayAction::Status)
                    | Action::Vault(VaultAction::Status)
                    | Action::Audit(AuditAction::Verify | AuditAction::Log { .. })
                    | Action::Device(Device::Show)
            ),
        "agent session restricted to approved execution and metadata"
    );
    ensure!(!dir.starts_with(root), "keep NEXV data outside the project");
    #[cfg(target_os = "linux")]
    match action {
        Action::Unlock { ttl } => {
            nexv_keyring::unlock(dir, cli.passphrase_stdin, ttl)?;
            return Ok(0);
        }
        Action::Lock => {
            nexv_keyring::lock(dir)?;
            return Ok(0);
        }
        _ => {}
    }
    let bootstrap = nexv_sync::machine::identity()?;
    let machine = bootstrap.is_some();
    ensure!(
        !machine
            || matches!(
                action,
                Action::Run { .. }
                    | Action::Doctor
                    | Action::Relay(RelayAction::Status)
                    | Action::Sync {
                        accept_remote: false
                    }
                    | Action::Vault(VaultAction::Status)
                    | Action::Audit(AuditAction::Verify | AuditAction::Log { .. })
            ),
        "CI identity restricted to sync, run and audit"
    );
    let creating = matches!(
        action,
        Action::Init
            | Action::Device(Device::Pair { code: None, .. })
            | Action::Recovery(Recovery::Restore { .. })
    );
    let guard = storage::exclusive_lock(&dir.join("operation.lock"))?;
    let first = !dir.join("device.json").try_exists()?;
    if matches!(action, Action::Doctor) && first && bootstrap.is_none() {
        return pre_init_doctor(cli.url.as_deref(), root, dir, &caller);
    }
    let identity = if let Some(id) = bootstrap {
        id
    } else {
        nexv_keyring::open(
            dir,
            nexv_keyring::Options {
                headless: cli.headless,
                passphrase_stdin: cli.passphrase_stdin,
            },
            creating,
        )?
    };
    let mut audit = Audit::open(dir, &identity, (first && creating) || machine)?;
    if let Action::Audit(cmd) = action {
        if matches!(cmd, AuditAction::Checkpoint) {
            let cp = audit.checkpoint_pq(&identity)?;
            println!(
                "Anchored PQ checkpoint #{} at event {} ({})",
                cp.id,
                cp.position,
                &cp.digest[..16]
            );
        } else {
            journal::show(&mut audit, cmd)?;
        }
        return Ok(0);
    }
    if matches!(action, Action::Device(Device::Show)) {
        println!("{}", identity.public().pairing_fingerprint()?);
        return Ok(0);
    }
    let session = Session {
        root: root.to_owned(),
        data: dir.to_owned(),
        env: cli.env,
        url: cli.url.or_else(|| std::env::var("NEXV_SYNC_URL").ok()),
        caller,
        identity,
        machine,
        audit,
        repo: Repository::open(dir)?,
    };
    session.project(action, guard)
}

fn pre_init_doctor(cli_url: Option<&str>, root: &Path, dir: &Path, caller: &Caller) -> Result<i32> {
    let mode = if caller.restricted {
        "restricted ai_agent"
    } else {
        "human"
    };
    println!("NEXV Doctor (v{}, {mode})", env!("CARGO_PKG_VERSION"));
    println!("  Data directory: {}", dir.display());
    println!("  Device identity: not initialized (run 'nexv init')");
    let cfg_opt = if root.join("nexv.toml").try_exists()? {
        Some(Config::read(root)?)
    } else {
        None
    };
    let effective = cli_url
        .map(str::to_owned)
        .or_else(|| std::env::var("NEXV_SYNC_URL").ok())
        .or_else(|| cfg_opt.as_ref().and_then(|c| c.sync_url.clone()));
    if let Some(url) = effective {
        match nexv_sync::probe_health(&url) {
            Ok(h) => println!(
                "  Relay ({url}): {} (version={}, tier={})",
                h.status,
                h.version.as_deref().unwrap_or("unknown"),
                h.tier.as_deref().unwrap_or("unknown"),
            ),
            Err(err) => println!("  Relay ({url}): unreachable ({err})"),
        }
    } else {
        println!("  Relay: local offline default");
    }
    Ok(0)
}

fn run() -> Result<i32> {
    let cli = Cli::parse();
    if let Action::Agent(Agent::Hook { client, post }) = &cli.action {
        return nexv_agent_guard::respond(
            client,
            *post,
            io::stdin().lock(),
            io::stdout().lock(),
            io::stderr().lock(),
        );
    }
    nexv_crypto::harden_process()?;
    let caller = Caller::inspect();
    if let Action::Serve {
        bind,
        data,
        allow_non_loopback,
        workers,
        rate_limit,
    } = &cli.action
    {
        ensure!(
            !caller.restricted,
            "relay management requires an interactive administrator"
        );
        let config = nexv_sync::RelayConfig {
            allow_non_loopback: *allow_non_loopback,
            workers: *workers,
            rate_limit_per_min: *rate_limit,
            ..nexv_sync::RelayConfig::default()
        };
        nexv_sync::Relay::open(data)?.serve_with_config(*bind, config)?;
        return Ok(0);
    }
    let root = std::env::current_dir()?.canonicalize()?;
    let dir = storage::data_dir()?;
    execute(cli, &root, &dir, caller)
}

fn main() {
    let code = match run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("nexv: {err:#}");
            1
        }
    };
    std::process::exit(code)
}
