use crate::{
    Session,
    options::{Action, Agent, Device, Recovery, RelayAction, VaultAction},
    recovery::Kit,
};
use anyhow::{Context, Result, bail, ensure};
use nexv_crypto::LockedBuffer;
use nexv_sync::now;
use nexv_vault::{
    AlgSuite, Cache, Config, FREE_RELAY_URL, ImportFile, MAX_VALUE, Role, Snapshot, command_digest,
    validate_name, validate_sync_url,
};
use std::{
    io::{self, Write},
    path::Path,
};

fn names(state: &Snapshot) -> Vec<String> {
    state.items.keys().cloned().collect()
}

fn warn_short_secret(name: &str, value: &[u8]) {
    if value.len() < nexv_runner::MIN_REDACT_LEN {
        eprintln!(
            "warning: {name} is shorter than {} bytes and will not be stream-redacted",
            nexv_runner::MIN_REDACT_LEN
        );
    }
}

impl Session {
    fn pre_vault_action(&mut self, action: Action) -> Result<Option<Action>> {
        match action {
            Action::Init => {
                self.init()?;
                Ok(None)
            }
            Action::Doctor => {
                self.doctor()?;
                Ok(None)
            }
            Action::Relay(relay_cmd) => {
                self.relay_cmd(relay_cmd)?;
                Ok(None)
            }
            Action::Recovery(Recovery::Restore { file, stdin }) => {
                self.restore(&file, stdin)?;
                Ok(None)
            }
            other => Ok(Some(other)),
        }
    }

    pub fn project(mut self, action: Action, guard: nexv_vault::storage::LockGuard) -> Result<i32> {
        let Some(action) = self.pre_vault_action(action)? else {
            return Ok(0);
        };
        let config = Config::read(&self.root).context("open nexv.toml from the project root")?;
        let scope = config.scope(&self.env)?;
        if matches!(action, Action::Device(Device::Pair { code: None, .. })) {
            self.record(&scope, "device pair", vec![], None)?;
            let invite = self.client(&config)?.pair()?;
            println!(
                "Pairing code (10 minutes)  {}\nDevice fingerprint         {}",
                invite.code,
                invite.device.pairing_fingerprint()?
            );
            return Ok(0);
        }
        let mut current = self.repo.load(&scope, &self.identity)?;
        if let Some(cache) = &current {
            ensure!(
                self.root == cache.directory,
                "project identity bound to another directory"
            );
        }
        if let Action::Sync { accept_remote } = action {
            self.sync(&config, current.as_ref(), accept_remote)?;
            return Ok(0);
        }
        if self.machine {
            current = Some(self.sync(&config, current.as_ref(), false)?);
        }
        let mut cache = current.context("missing local environment, run nexv init or nexv sync")?;
        let (_, member) = cache.state.member(&self.identity.public(), now()?)?;
        ensure!(
            self.machine == member.expires.is_some(),
            "incorrect device mode"
        );
        let role = member.role;
        match action {
            Action::List => {
                self.record(&scope, "list", names(&cache.state), None)?;
                for (name, item) in &cache.state.items {
                    println!("{name}\tv{}", item.version);
                }
            }
            Action::Members => {
                for (name, member) in &cache.state.members {
                    let kind = if member.device.has_pq() { "pq" } else { "v1" };
                    println!(
                        "{name}\t{:?}\t{}\t{kind}",
                        member.role,
                        member.device.pairing_fingerprint()?
                    );
                }
            }
            Action::Vault(VaultAction::Status) => vault_status(&cache)?,
            Action::Get { name } => {
                ensure!(role != Role::Injector, "injectors cannot read values");
                validate_name(&name)?;
                self.record(&scope, "get", vec![name.clone()], None)?;
                let key = cache.state.unlock(&self.identity, now()?)?;
                let value = cache.state.read(&key, &name)?;
                let mut out = io::stdout().lock();
                out.write_all(value.expose())?;
                writeln!(out)?;
            }
            Action::Run { command } => {
                let restricted = self.caller.restricted || role == Role::Injector;
                if restricted {
                    ensure!(
                        !nexv_agent_guard::unsafe_command(&command)
                            && cache.state.allowed.contains(&command_digest(&command)?),
                        "command requires explicit approval by an admin with nexv agent allow"
                    );
                }
                if let Some(required) = config.required.get(&self.env) {
                    ensure!(
                        required
                            .iter()
                            .all(|name| cache.state.items.contains_key(name)),
                        "missing required variables"
                    );
                }
                let values = self.inject(&cache.state, &command)?;
                drop(guard);
                drop(self);
                return nexv_runner::run(&command, values);
            }
            admin => {
                ensure!(role == Role::Admin, "administrator role required");
                self.admin(&config, &mut cache, admin)?;
            }
        }
        Ok(0)
    }

    fn inject(
        &mut self,
        state: &Snapshot,
        command: &[String],
    ) -> Result<std::collections::BTreeMap<String, LockedBuffer>> {
        self.record(
            &state.scope,
            "run",
            names(state),
            command.first().map(String::as_str),
        )?;
        let key = state.unlock(&self.identity, now()?)?;
        state
            .items
            .keys()
            .map(|name| Ok((name.clone(), state.read(&key, name)?)))
            .collect()
    }

    fn init(&mut self) -> Result<()> {
        let create = !self.root.join("nexv.toml").try_exists()?;
        let cfg = if create {
            Config::new(self.identity.public())?
        } else {
            Config::read(&self.root)?
        };
        let scope = cfg.scope(&self.env)?;
        self.record(&scope, "init", vec![], None)?;
        if let Some(cache) = self.repo.load(&scope, &self.identity)? {
            ensure!(
                cache.directory == self.root,
                "project registered in a different directory"
            );
            cache.state.member(&self.identity.public(), now()?)?;
            self.schema(&cfg, &cache.state, false)?;
            println!("Environment {} already initialized", self.env);
            return Ok(());
        }
        ensure!(
            cfg.owner.matches_identity(&self.identity.public()),
            "only the project owner can initialize an environment, use nexv sync"
        );
        ensure!(
            !cfg.required.contains_key(&self.env),
            "environment already registered, use nexv sync or recovery"
        );
        let mut cache = Cache::new(Snapshot::create(scope, cfg.owner.clone())?, &self.root);
        self.save(&cfg, &mut cache, create)?;
        println!("Initialized {} ({})", cfg.project_id, self.env);
        Ok(())
    }

    fn restore(&mut self, path: &Path, stdin: bool) -> Result<()> {
        ensure!(
            !self.root.join("nexv.toml").try_exists()?,
            "restore into a directory without nexv.toml"
        );
        let kit = Kit::read(path)?;
        self.record(
            &kit.snapshot.scope,
            "recovery restore",
            names(&kit.snapshot),
            None,
        )?;
        let pass = nexv_keyring::passphrase("Recovery passphrase: ", stdin, false)?;
        let (cfg, state) = kit.restore(&pass, &self.identity)?;
        let mut cache = Cache::new(state, &self.root);
        self.save(&cfg, &mut cache, true)?;
        println!(
            "Restored {} as new project {}",
            cache.state.scope.environment, cfg.project_id
        );
        Ok(())
    }

    fn schema(&self, cfg: &Config, state: &Snapshot, create: bool) -> Result<()> {
        let mut next = cfg.clone();
        next.required.insert(
            state.scope.environment.clone(),
            state.items.keys().cloned().collect(),
        );
        if create || next != *cfg {
            if !create {
                ensure!(
                    Config::read(&self.root)? == *cfg,
                    "project file changed during operation"
                );
            }
            next.save(&self.root, create)?;
        }
        Ok(())
    }

    pub fn save(&self, cfg: &Config, cache: &mut Cache, create: bool) -> Result<()> {
        self.repo.save(cache, &self.identity)?;
        if !self.machine {
            self.schema(cfg, &cache.state, create).context(
                "vault saved, metadata write failed. Run nexv init to refresh the schema",
            )?;
        }
        Ok(())
    }

    fn install_guard(&mut self, scope: &nexv_vault::Scope, clients: &[String]) -> Result<()> {
        self.record(scope, "agent guard", vec![], None)?;
        nexv_agent_guard::install_clients(&self.root, clients)?;
        println!("Installed project hooks. Review and trust them in each agent.");
        Ok(())
    }

    fn admin(&mut self, cfg: &Config, cache: &mut Cache, action: Action) -> Result<()> {
        let state = &mut cache.state;
        match action {
            Action::Set { name, stdin } => {
                validate_name(&name)?;
                let value = nexv_keyring::input("Value: ", stdin, MAX_VALUE)?;
                self.record(&state.scope, "set", vec![name.clone()], None)?;
                let dek = state.unlock(&self.identity, now()?)?;
                state.put(&dek, &name, value.expose())?;
                warn_short_secret(&name, value.expose());
            }
            Action::Rm { name } => {
                validate_name(&name)?;
                self.record(&state.scope, "rm", vec![name.clone()], None)?;
                state.items.remove(&name).context("variable not found")?;
            }
            Action::Import {
                file,
                shred,
                replace,
            } => {
                let source = ImportFile::open(&file, shred)?;
                ensure!(
                    replace || source.values.keys().all(|k| !state.items.contains_key(k)),
                    "existing variable, use --replace to overwrite"
                );
                self.record(
                    &state.scope,
                    "import",
                    source.values.keys().cloned().collect(),
                    None,
                )?;
                let dek = state.unlock(&self.identity, now()?)?;
                for (name, value) in &source.values {
                    state.put(&dek, name, value.expose())?;
                    warn_short_secret(name, value.expose());
                }
                self.save(cfg, cache, false)?;
                if shred {
                    source
                        .shred()
                        .context("import committed, source removal failed")?;
                    eprintln!(
                        "Source overwritten and removed. Snapshots and SSD remapping can retain previous data."
                    );
                }
                return Ok(());
            }
            Action::Agent(Agent::Guard {
                install: true,
                clients,
            }) => {
                return self.install_guard(&state.scope, &clients);
            }
            Action::Agent(Agent::Allow { command }) => {
                ensure!(
                    !nexv_agent_guard::unsafe_command(&command),
                    "unsafe command for restricted execution"
                );
                self.record(
                    &state.scope,
                    "agent allow",
                    vec![],
                    command.first().map(String::as_str),
                )?;
                state.allowed.insert(command_digest(&command)?);
            }
            Action::Agent(Agent::Deny { command }) => {
                self.record(
                    &state.scope,
                    "agent deny",
                    vec![],
                    command.first().map(String::as_str),
                )?;
                ensure!(
                    state.allowed.remove(&command_digest(&command)?),
                    "command was not approved"
                );
            }
            Action::Recovery(Recovery::Generate { file, stdin }) => {
                let password = nexv_keyring::passphrase("New recovery passphrase: ", stdin, true)?;
                self.record(&state.scope, "recovery generate", names(state), None)?;
                let key = state.unlock(&self.identity, now()?)?;
                return Kit::generate(state, &key, &password, &file);
            }
            Action::Vault(VaultAction::Upgrade { pq, rotate_dek }) => {
                return self.upgrade_vault(cfg, cache, pq, rotate_dek);
            }
            Action::Vault(VaultAction::Compact) => {
                return self.compact_vault(cfg, cache);
            }
            team @ (Action::Grant { .. }
            | Action::Device(Device::Pair { .. })
            | Action::Revoke { .. }
            | Action::Machine(_)) => {
                return self.team(cfg, cache, team);
            }
            _ => bail!("unsupported command"),
        }
        self.save(cfg, cache, false)
    }

    fn upgrade_vault(
        &mut self,
        cfg: &Config,
        cache: &mut Cache,
        pq: bool,
        rotate_dek: bool,
    ) -> Result<()> {
        ensure!(pq, "pass --pq to upgrade to v2-pq-hybrid");
        let state = &mut cache.state;
        self.record(&state.scope, "vault upgrade", names(state), None)?;
        let previous_suite = state.alg_suite;
        let upgraded = state.upgrade_pq(&self.identity, now()?, rotate_dek)?;
        if !rotate_dek && previous_suite == AlgSuite::V2X25519MlKem768Aes256Gcm {
            println!(
                "Environment {} is already using {} (epoch {})",
                state.scope.environment, state.alg_suite, state.epoch
            );
            return Ok(());
        }
        *state = upgraded;
        self.save(cfg, cache, false)?;
        if self.effective_url(cfg).is_some() {
            self.sync(cfg, Some(cache), false)
                .context("upgrade saved locally. Retry nexv sync to publish")?;
        }
        println!(
            "Upgraded {} to {} (epoch {}, {} items {})",
            cache.state.scope.environment,
            cache.state.alg_suite,
            cache.state.epoch,
            cache.state.items.len(),
            if rotate_dek {
                "re-encrypted"
            } else {
                "preserved in-place"
            }
        );
        Ok(())
    }

    fn compact_vault(&mut self, cfg: &Config, cache: &mut Cache) -> Result<()> {
        ensure!(
            cfg.owner.matches_identity(&self.identity.public()),
            "compacting remote history requires the project owner device"
        );
        self.record(&cache.state.scope, "vault compact", vec![], None)?;
        let mut next = self.client(cfg)?.compact(cache, &self.root)?;
        self.save(cfg, &mut next, false)?;
        *cache = next;
        let rev = cache.base.as_ref().map_or(0, |h| h.revision);
        println!(
            "Compacted {} at revision {} (pruned prior relay history to 1 checkpoint commit)",
            cache.state.scope.environment, rev
        );
        Ok(())
    }

    fn relay_cmd(&mut self, action: RelayAction) -> Result<()> {
        let cfg_opt = if self.root.join("nexv.toml").try_exists()? {
            Some(Config::read(&self.root)?)
        } else {
            None
        };
        match action {
            RelayAction::Status => {
                let saved = cfg_opt.as_ref().and_then(|c| c.sync_url.as_deref());
                let override_url = self.url.as_deref();
                let effective = override_url.or(saved);
                println!(
                    "Saved in nexv.toml: {}",
                    saved.unwrap_or("none (offline default)")
                );
                println!(
                    "Override (--url / NEXV_SYNC_URL): {}",
                    override_url.unwrap_or("none")
                );
                if let Some(url) = effective {
                    match nexv_sync::probe_health(url) {
                        Ok(h) => print_relay_health(url, &h, None),
                        Err(err) => println!("Relay ({url}): unreachable ({err})"),
                    }
                } else {
                    println!("Relay mode: local offline default");
                }
            }
            RelayAction::Set { url, free } => {
                let mut cfg = cfg_opt.context("open nexv.toml from the project root")?;
                let scope = cfg.scope(&self.env)?;
                if let Some(cache) = self.repo.load(&scope, &self.identity)? {
                    let (_, member) = cache.state.member(&self.identity.public(), now()?)?;
                    ensure!(member.role == Role::Admin, "administrator role required");
                } else {
                    ensure!(
                        cfg.owner.matches_identity(&self.identity.public()),
                        "administrator or project owner required"
                    );
                }
                let target = if free {
                    FREE_RELAY_URL.to_owned()
                } else {
                    url.context("provide a relay URL or pass --free")?
                };
                validate_sync_url(&target)?;
                self.record(&scope, "relay set", vec![], None)?;
                cfg.sync_url = Some(target.clone());
                cfg.save(&self.root, false)?;
                println!("Saved sync_url = {target} in nexv.toml (project_id unchanged)");
            }
            RelayAction::Clear => {
                let mut cfg = cfg_opt.context("open nexv.toml from the project root")?;
                let scope = cfg.scope(&self.env)?;
                if let Some(cache) = self.repo.load(&scope, &self.identity)? {
                    let (_, member) = cache.state.member(&self.identity.public(), now()?)?;
                    ensure!(member.role == Role::Admin, "administrator role required");
                } else {
                    ensure!(
                        cfg.owner.matches_identity(&self.identity.public()),
                        "administrator or project owner required"
                    );
                }
                self.record(&scope, "relay clear", vec![], None)?;
                cfg.sync_url = None;
                cfg.save(&self.root, false)?;
                println!("Cleared sync_url from nexv.toml (local offline mode active)");
            }
        }
        Ok(())
    }

    pub(crate) fn doctor(&mut self) -> Result<()> {
        let mode = if self.machine {
            "ci machine"
        } else if self.caller.restricted {
            "restricted ai_agent"
        } else {
            "human"
        };
        println!("NEXV Doctor (v{}, {mode})", env!("CARGO_PKG_VERSION"));
        println!("  Data directory: {}", self.data.display());
        let pub_dev = self.identity.public();
        println!(
            "  Device identity: {} (PQ keys: {})",
            pub_dev.pairing_fingerprint()?,
            pub_dev.has_pq()
        );
        let (records, checkpoints) = self.audit.verify_with_checkpoints()?;
        println!(
            "  Audit journal: OK ({} events, {} hybrid PQ checkpoints)",
            records.len(),
            checkpoints.len()
        );

        let hook_paths: Vec<String> = nexv_agent_guard::HOOK_FILES
            .iter()
            .map(|(_, folder, file)| format!("{folder}/{file}"))
            .collect();
        let installed_hooks: Vec<&str> = hook_paths
            .iter()
            .map(String::as_str)
            .filter(|rel| self.root.join(rel).is_file())
            .collect();
        println!(
            "  Agent guard hooks: {}/{} ({})",
            installed_hooks.len(),
            hook_paths.len(),
            if installed_hooks.is_empty() {
                "none — run 'nexv agent guard --install'".into()
            } else {
                installed_hooks.join(", ")
            }
        );

        if self.root.join("nexv.toml").try_exists()? {
            let cfg = Config::read(&self.root)?;
            let scope = cfg.scope(&self.env)?;
            let effective = self.effective_url(&cfg).map(str::to_owned);
            let cache_opt = self.repo.load(&scope, &self.identity)?;
            let synced_rev = cache_opt
                .as_ref()
                .and_then(|c| c.base.as_ref().map(|b| b.revision));
            if let Some(cache) = &cache_opt {
                println!(
                    "  Vault ({}): suite={}, epoch={}, items={}, members={}, synced_rev={}",
                    self.env,
                    cache.state.alg_suite,
                    cache.state.epoch,
                    cache.state.items.len(),
                    cache.state.members.len(),
                    synced_rev.map_or_else(|| "none".into(), |r| r.to_string())
                );
                if cache.state.alg_suite == AlgSuite::V1X25519Aes256Gcm {
                    println!("  Warning: legacy v1 vault — run 'nexv vault upgrade --pq'");
                }
            } else {
                println!(
                    "  Vault ({}): not loaded locally (run 'nexv init' or 'nexv sync')",
                    self.env
                );
            }
            if let Some(url) = effective {
                match nexv_sync::probe_health(&url) {
                    Ok(health) => print_relay_health(&url, &health, synced_rev),
                    Err(err) => println!("  Relay ({url}): unreachable ({err})"),
                }
            } else {
                println!("  Relay: local offline mode (run 'nexv relay set --free' to opt in)");
            }
        } else if let Some(url) = self.url.as_deref() {
            println!("  Project: no nexv.toml in {}", self.root.display());
            match nexv_sync::probe_health(url) {
                Ok(health) => print_relay_health(url, &health, None),
                Err(err) => println!("  Relay ({url}): unreachable ({err})"),
            }
        } else {
            println!("  Project: no nexv.toml in {}", self.root.display());
        }
        Ok(())
    }
}

fn print_relay_health(url: &str, h: &nexv_sync::RelayHealth, synced_rev: Option<u64>) {
    println!(
        "  Relay ({url}): {} (service={}, version={}, tier={}, protocol={})",
        h.status,
        h.service.as_deref().unwrap_or("nexv"),
        h.version.as_deref().unwrap_or("unknown"),
        h.tier.as_deref().unwrap_or("unknown"),
        h.protocol.as_deref().unwrap_or("unknown"),
    );
    if let Some(q) = &h.quotas
        && let (Some(max_commits), Some(max_bytes), Some(max_pkt)) = (
            q.max_commits_per_scope,
            q.max_storage_bytes_per_scope,
            q.max_packet_bytes,
        )
    {
        println!(
            "  Relay quotas: max_packet={max_pkt}B, max_commits/scope={max_commits}, max_storage/scope={max_bytes}B"
        );
        if let Some(rev) = synced_rev
            && rev.saturating_mul(5) >= max_commits.saturating_mul(4)
        {
            println!(
                "  Warning: revision {rev} is >=80% of max_commits ({max_commits}); consider 'nexv vault compact'"
            );
        }
    }
}

fn vault_status(cache: &Cache) -> Result<()> {
    println!("Environment: {}", cache.state.scope.environment);
    println!("Algorithm suite: {}", cache.state.alg_suite);
    println!("Epoch: {}", cache.state.epoch);
    println!("Variables: {}", cache.state.items.len());
    for (name, member) in &cache.state.members {
        let kind = if member.device.has_pq() {
            "v2-pq-hybrid"
        } else {
            "v1-classical-only"
        };
        println!(
            "  {name}\t{:?}\t{kind}\t{}",
            member.role,
            member.device.pairing_fingerprint()?
        );
    }
    Ok(())
}
