//! Signed, append-only changes to one environment. The relay has no DEKs.
use anyhow::{Context, Result, ensure};
use nexv_crypto::{Identity, PublicDevice, random};
use nexv_vault::{Config, Head, Item, Member, Role, Scope, Snapshot};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_PACKET: usize = 1_048_576;
pub const PAGE: usize = 4;
pub const PAIR_SECONDS: i64 = 600;
pub const SKEW: u64 = 90;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Project {
    pub scope: Scope,
    pub owner: PublicDevice,
    pub nonce: String,
}

impl Project {
    /// # Errors
    /// Requires a valid project contract and environment.
    pub fn new(config: &Config, env: &str) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            scope: config.scope(env)?,
            owner: config.owner,
            nonce: config.project_nonce.clone(),
        })
    }

    pub(crate) fn validate(&self) -> Result<()> {
        self.scope.validate()?;
        ensure!(
            self.nonce.len() == 32
                && hex::decode(&self.nonce).is_ok()
                && self.scope.project_id == Config::project_id(self.owner, &self.nonce),
            "invalid project root"
        );
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct Delta {
    epoch: u64,
    counter: u64,
    members: Option<BTreeMap<String, Member>>,
    allowed: Option<BTreeSet<String>>,
    items: BTreeMap<String, Option<Item>>,
}

impl Delta {
    fn between(before: Option<&Snapshot>, state: &Snapshot) -> Self {
        let mut items = BTreeMap::new();
        if let Some(old) = before {
            for name in old
                .items
                .keys()
                .filter(|name| !state.items.contains_key(*name))
            {
                items.insert(name.clone(), None);
            }
        }
        for (name, item) in &state.items {
            if before.and_then(|old| old.items.get(name)) != Some(item) {
                items.insert(name.clone(), Some(item.clone()));
            }
        }
        Self {
            epoch: state.epoch,
            counter: state.counter,
            items,
            members: before
                .is_none_or(|s| s.members != state.members)
                .then(|| state.members.clone()),
            allowed: before
                .is_none_or(|s| s.allowed != state.allowed)
                .then(|| state.allowed.clone()),
        }
    }

    fn apply(&self, scope: &Scope, before: Option<&Snapshot>) -> Result<Snapshot> {
        let mut state = Snapshot {
            scope: scope.clone(),
            epoch: self.epoch,
            counter: self.counter,
            members: self
                .members
                .clone()
                .or_else(|| before.map(|s| s.members.clone()))
                .context("missing initial membership")?,
            allowed: self
                .allowed
                .clone()
                .or_else(|| before.map(|s| s.allowed.clone()))
                .context("missing initial policy")?,
            items: before.map(|s| s.items.clone()).unwrap_or_default(),
        };
        ensure!(
            self.items.len() <= 2 * nexv_vault::MAX_ITEMS,
            "oversized delta"
        );
        for (name, item) in &self.items {
            if let Some(value) = item {
                ensure!(
                    before.is_none_or(|old| value.version > old.counter),
                    "item version did not advance"
                );
                state.items.insert(name.clone(), value.clone());
            } else {
                state.items.remove(name).context("invalid tombstone")?;
            }
        }
        state.validate()?;
        if let Some(old) = before {
            ensure!(
                state.epoch >= old.epoch && state.counter >= old.counter,
                "epoch or counter rollback"
            );
            let removed = old.members.iter().any(|(name, m)| {
                state.members.get(name).is_none_or(|n| {
                    n.device != m.device
                        || n.role != m.role
                        || n.expires != m.expires
                        || n.oidc != m.oidc
                })
            });
            if removed {
                ensure!(state.epoch > old.epoch, "revocation requires key rotation");
            }
            if state.epoch > old.epoch {
                ensure!(
                    state.items.values().all(|i| i.version > old.counter),
                    "incomplete rotation"
                );
                ensure!(
                    state.members.iter().all(|(name, m)| old
                        .members
                        .get(name)
                        .is_none_or(|n| m.wrapped != n.wrapped)),
                    "stale key envelope"
                );
            }
        }
        Ok(state)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub(crate) struct Commit {
    pub revision: u64,
    previous: String,
    pub author: PublicDevice,
    delta: Delta,
    signature: String,
}

impl Commit {
    fn message(&self, project: &Project) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "nexv/v1/commit",
            project,
            self.revision,
            &self.previous,
            self.author,
            &self.delta,
        ))?)
    }

    pub fn build(
        project: &Project,
        before: Option<&Head>,
        state: &Snapshot,
        id: &Identity,
    ) -> Result<Self> {
        ensure!(state.scope == project.scope, "wrong environment");
        state.validate()?;
        let mut commit = Self {
            revision: before
                .map_or(0, |h| h.revision)
                .checked_add(1)
                .context("revision overflow")?,
            previous: before.map(|h| h.hash.clone()).unwrap_or_default(),
            author: id.public(),
            delta: Delta::between(before.map(|h| &h.state), state),
            signature: String::new(),
        };
        commit.signature = id.sign(&commit.message(project)?)?;
        Ok(commit)
    }

    pub fn apply(&self, project: &Project, before: Option<&Head>) -> Result<Head> {
        project.validate()?;
        if let Some(old) = before {
            ensure!(
                old.state.scope == project.scope
                    && Some(self.revision) == old.revision.checked_add(1)
                    && self.previous == old.hash,
                "conflicting revision"
            );
            let member = old
                .state
                .members
                .values()
                .find(|m| m.device == self.author)
                .context("unknown commit author")?;
            ensure!(
                member.role == Role::Admin && member.expires.is_none(),
                "commit requires admin"
            );
        } else {
            ensure!(
                self.author == project.owner && self.revision == 1 && self.previous.is_empty(),
                "invalid genesis"
            );
        }
        let message = self.message(project)?;
        self.author.verify(&message, &self.signature)?;
        let state = self.delta.apply(&project.scope, before.map(|h| &h.state))?;
        let hash = blake3::hash(&message).to_hex().to_string();
        Ok(Head {
            revision: self.revision,
            hash,
            state,
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Invitation {
    pub device: PublicDevice,
    pub code: String,
    pub expires: i64,
    signature: String,
}

impl Invitation {
    fn message(&self, project: &Project) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "nexv/v1/invite",
            project,
            self.device,
            &self.code,
            self.expires,
        ))?)
    }
    pub(crate) fn issue(project: &Project, id: &Identity, now: i64) -> Result<Self> {
        let mut invitation = Self {
            device: id.public(),
            code: hex::encode(random::<12>()?),
            expires: now + PAIR_SECONDS,
            signature: String::new(),
        };
        invitation.signature = id.sign(&invitation.message(project)?)?;
        Ok(invitation)
    }
    pub(crate) fn verify(&self, project: &Project, now: i64) -> Result<()> {
        ensure!(
            self.expires > now && self.expires <= now + PAIR_SECONDS + i64::try_from(SKEW)?,
            "expired pairing code"
        );
        ensure!(
            self.code.len() == 24 && hex::decode(&self.code).is_ok(),
            "invalid pairing code"
        );
        self.device.verify(&self.message(project)?, &self.signature)
    }
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Request {
    Pull { after: u64 },
    Push { commit: Box<Commit> },
    Pair { invite: Invitation },
    Redeem { code: String, fingerprint: String },
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Response {
    History { commits: Vec<Commit>, more: bool },
    Stored { hash: String },
    Paired,
    Device { invite: Invitation },
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Packet {
    pub(crate) project: Project,
    pub(crate) device: PublicDevice,
    pub(crate) timestamp: i64,
    pub(crate) nonce: [u8; 16],
    pub(crate) request: Request,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) oidc_token: Option<String>,
    signature: String,
}

impl Packet {
    fn message(&self) -> Result<Vec<u8>> {
        if let Some(token) = &self.oidc_token {
            Ok(serde_json::to_vec(&(
                "nexv/v1/request",
                &self.project,
                self.device,
                self.timestamp,
                self.nonce,
                &self.request,
                token,
            ))?)
        } else {
            Ok(serde_json::to_vec(&(
                "nexv/v1/request",
                &self.project,
                self.device,
                self.timestamp,
                self.nonce,
                &self.request,
            ))?)
        }
    }
    #[cfg(test)]
    pub(crate) fn sign(
        project: &Project,
        id: &Identity,
        request: Request,
        now: i64,
    ) -> Result<Self> {
        Self::sign_with_oidc(project, id, request, None, now)
    }

    pub(crate) fn sign_with_oidc(
        project: &Project,
        id: &Identity,
        request: Request,
        oidc_token: Option<String>,
        now: i64,
    ) -> Result<Self> {
        let mut packet = Self {
            project: project.clone(),
            device: id.public(),
            timestamp: now,
            nonce: random()?,
            request,
            oidc_token,
            signature: String::new(),
        };
        packet.signature = id.sign(&packet.message()?)?;
        Ok(packet)
    }
    /// # Errors
    /// Rejects unrecognized, oversized or unsigned messages before dispatch.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= MAX_PACKET, "oversized packet");
        let value: Self = serde_json::from_slice(bytes)?;
        ensure!(
            value
                .oidc_token
                .as_deref()
                .is_none_or(|token| !token.is_empty() && token.len() <= 16_384),
            "invalid OIDC token"
        );
        value.project.validate()?;
        value.device.verify(&value.message()?, &value.signature)?;
        Ok(value)
    }
}
