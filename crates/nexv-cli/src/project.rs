use crate::{
    Session,
    options::{Action, Agent, Device, Recovery, VaultAction},
    recovery::Kit,
};
use anyhow::{Context, Result, bail, ensure};
use nexv_crypto::LockedBuffer;
use nexv_sync::now;
use nexv_vault::{
    AlgSuite, Cache, Config, ImportFile, MAX_VALUE, Role, Snapshot, command_digest, validate_name,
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
    pub fn project(mut self, action: Action, guard: nexv_vault::storage::LockGuard) -> Result<i32> {
        if matches!(action, Action::Init) {
            self.init()?;
            return Ok(0);
        }
        if let Action::Recovery(Recovery::Restore { file, stdin }) = &action {
            self.restore(file, *stdin)?;
            return Ok(0);
        }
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
            Action::Agent(Agent::Guard { install: true }) => {
                self.record(&state.scope, "agent guard", vec![], None)?;
                nexv_agent_guard::install(&self.root)?;
                println!("Installed project hooks. Review and trust them in each agent.");
                return Ok(());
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
        if self.url.is_some() {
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
