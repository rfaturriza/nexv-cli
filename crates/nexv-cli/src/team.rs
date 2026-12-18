use crate::{
    Session,
    options::{Action, Device, Machine},
};
use anyhow::{Context, Result, bail, ensure};
use nexv_crypto::{Identity, LockedBuffer, generate_key};
use nexv_sync::{Client, Project, now};
use nexv_vault::{Cache, Config, OidcPolicy, Role, validate_env};
use std::io::{self, IsTerminal, Write};

impl Session {
    pub fn effective_url<'a>(&'a self, cfg: &'a Config) -> Option<&'a str> {
        self.url.as_deref().or(cfg.sync_url.as_deref())
    }

    pub fn client(&self, cfg: &Config) -> Result<Client<'_>> {
        let oidc = if self.machine {
            nexv_sync::machine::oidc_token()?
        } else {
            None
        };
        Ok(Client::new(
            self.effective_url(cfg)
                .context("provide --url, NEXV_SYNC_URL, or configure nexv relay set")?,
            Project::new(cfg, &self.env)?,
            &self.identity,
        )?
        .with_oidc_token(oidc))
    }

    pub fn sync(&mut self, cfg: &Config, local: Option<&Cache>, accept: bool) -> Result<Cache> {
        self.record(&cfg.scope(&self.env)?, "sync", vec![], None)?;
        let mut cache = self.client(cfg)?.sync(local, &self.root, accept)?;
        let (_, member) = cache.state.member(&self.identity.public(), now()?)?;
        ensure!(
            member.expires.is_some() == self.machine,
            "incorrect identity type"
        );
        cache.state.unlock(&self.identity, now()?)?;
        self.save(cfg, &mut cache, false)?;
        if let Some(head) = &cache.base {
            eprintln!("Synced {} revision {}", self.env, head.revision);
        }
        Ok(cache)
    }

    pub fn team(&mut self, cfg: &Config, cache: &mut Cache, action: Action) -> Result<()> {
        let state = &mut cache.state;
        let mut bootstrap = None;
        match action {
            Action::Grant {
                member,
                code,
                fingerprint,
                role,
            } => {
                self.authorize(cfg, state, &member, &code, &fingerprint, role.into())?;
            }
            Action::Device(Device::Pair {
                code: Some(code),
                fingerprint,
                name,
            }) => {
                let fingerprint =
                    fingerprint.context("verify the second device with --fingerprint")?;
                let name = name.unwrap_or_else(|| {
                    format!(
                        "device-{}",
                        fingerprint.chars().take(12).collect::<String>()
                    )
                });
                self.authorize(cfg, state, &name, &code, &fingerprint, Role::Admin)?;
            }
            Action::Revoke { member } => {
                validate_env(&member)?;
                ensure!(
                    state
                        .members
                        .get(&member)
                        .context("member not found")?
                        .device
                        != self.identity.public(),
                    "cannot revoke your active device"
                );
                self.record(
                    &state.scope,
                    "revoke",
                    state.items.keys().cloned().collect(),
                    None,
                )?;
                let key = state.unlock(&self.identity, now()?)?;
                *state = state.revoke(&key, &member)?;
            }
            Action::Machine(Machine::Issue {
                name,
                ttl,
                oidc_issuer,
                oidc_subject,
                oidc_audience,
            }) => {
                ensure!(
                    self.effective_url(cfg).is_some(),
                    "machine issuance requires a configured relay"
                );
                bootstrap = Some(self.issue_machine(
                    state,
                    &name,
                    ttl,
                    oidc_issuer,
                    oidc_subject,
                    oidc_audience,
                )?);
            }
            _ => bail!("invalid team command"),
        }
        self.save(cfg, cache, false)?;
        if self.effective_url(cfg).is_some() {
            self.sync(cfg, Some(cache), false)
                .context("membership saved locally. Retry nexv sync to publish")?;
        } else {
            eprintln!("Updated locally. Run nexv sync to publish the change.");
        }
        if let Some(seed) = bootstrap {
            let mut encoded = LockedBuffer::new(64)?;
            hex::encode_to_slice(seed.expose(), encoded.expose_mut())?;
            let mut out = io::stdout().lock();
            out.write_all(encoded.expose())?;
            writeln!(out)?;
        }
        Ok(())
    }

    fn issue_machine(
        &mut self,
        state: &mut nexv_vault::Snapshot,
        name: &str,
        ttl: u32,
        oidc_issuer: Option<String>,
        oidc_subject: Option<String>,
        oidc_audience: Option<String>,
    ) -> Result<LockedBuffer> {
        ensure!(
            !io::stdout().is_terminal(),
            "pipe the one-time bootstrap directly into a secret store"
        );
        ensure!(
            (1..=86_400).contains(&ttl),
            "use a TTL between 1 and 86400 seconds"
        );
        let oidc = match (oidc_issuer, oidc_subject, oidc_audience) {
            (Some(issuer), Some(subject), Some(audience)) => Some(OidcPolicy {
                issuer,
                subject,
                audience,
            }),
            (None, None, None) => None,
            _ => {
                bail!("provide --oidc-issuer, --oidc-subject, and --oidc-audience together")
            }
        };
        let seed = generate_key()?;
        let device = Identity::from_seed(&seed)?.public();
        self.record(&state.scope, "machine issue", vec![], None)?;
        let key = state.unlock(&self.identity, now()?)?;
        state.grant_with_oidc(
            &key,
            name,
            device,
            Role::Injector,
            Some(now()? + i64::from(ttl)),
            oidc,
        )?;
        Ok(seed)
    }

    fn authorize(
        &mut self,
        cfg: &Config,
        state: &mut nexv_vault::Snapshot,
        name: &str,
        code: &str,
        fingerprint: &str,
        role: Role,
    ) -> Result<()> {
        validate_env(name)?;
        ensure!(
            !state.members.contains_key(name),
            "member already registered"
        );
        self.record(&state.scope, "grant", vec![], None)?;
        let public = self.client(cfg)?.redeem(code, fingerprint)?;
        let key = state.unlock(&self.identity, now()?)?;
        state.grant(&key, name, public, role, None)
    }
}
