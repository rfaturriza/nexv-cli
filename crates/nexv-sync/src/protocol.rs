//! Signed, append-only changes to one environment. The relay has no DEKs.
use anyhow::{Context, Result, ensure};
use nexv_crypto::{Identity, PublicDevice, random};
use nexv_vault::{AlgSuite, Config, Head, Item, Member, Role, Scope, Snapshot};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_PACKET: usize = 4_194_304;
pub const PAGE: usize = 4;
pub const PAIR_SECONDS: i64 = 600;
pub const SKEW: u64 = 90;

const PQ_COMMIT_DOMAIN: &[u8] = b"nexv/v2/commit";
const PQ_INVITE_DOMAIN: &[u8] = b"nexv/v2/invite";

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
            owner: config.owner.clone(),
            nonce: config.project_nonce.clone(),
        })
    }

    pub(crate) fn validate(&self) -> Result<()> {
        self.scope.validate()?;
        self.owner.validate()?;
        ensure!(
            self.nonce.len() == 32
                && hex::decode(&self.nonce).is_ok()
                && self.scope.project_id == Config::project_id(&self.owner, &self.nonce),
            "invalid project root"
        );
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct Delta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    alg_suite: Option<AlgSuite>,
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
        let alg_suite = match before {
            None => (state.alg_suite != AlgSuite::V1X25519Aes256Gcm).then_some(state.alg_suite),
            Some(old) => (old.alg_suite != state.alg_suite).then_some(state.alg_suite),
        };
        Self {
            alg_suite,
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
        let alg_suite = self
            .alg_suite
            .or_else(|| before.map(|s| s.alg_suite))
            .unwrap_or(AlgSuite::V1X25519Aes256Gcm);
        let mut state = Snapshot {
            alg_suite,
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
                state.alg_suite >= old.alg_suite,
                "algorithm suite downgrade rejected"
            );
            ensure!(
                state.epoch >= old.epoch && state.counter >= old.counter,
                "epoch or counter rollback"
            );
            let upgrading_to_pq = old.alg_suite == AlgSuite::V1X25519Aes256Gcm
                && state.alg_suite == AlgSuite::V2X25519MlKem768Aes256Gcm;
            let removed = old.members.iter().any(|(name, m)| {
                state.members.get(name).is_none_or(|n| {
                    let device_unchanged = if upgrading_to_pq {
                        m.device.matches_identity(&n.device)
                    } else {
                        n.device == m.device
                    };
                    !device_unchanged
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
            } else if upgrading_to_pq {
                ensure!(
                    state.members.iter().all(|(name, m)| old
                        .members
                        .get(name)
                        .is_none_or(|n| m.wrapped != n.wrapped)),
                    "incomplete suite upgrade"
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_signature: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<bool>,
}

impl Commit {
    fn message(&self, project: &Project) -> Result<Vec<u8>> {
        let domain = if self.checkpoint == Some(true) {
            "nexv/v2/checkpoint"
        } else {
            "nexv/v1/commit"
        };
        Ok(serde_json::to_vec(&(
            domain,
            project,
            self.revision,
            &self.previous,
            &self.author,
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
            pq_signature: None,
            checkpoint: None,
        };
        let msg = commit.message(project)?;
        commit.signature = id.sign(&msg)?;
        if commit.author.has_pq() {
            commit.pq_signature = Some(id.sign_pq(PQ_COMMIT_DOMAIN, &msg)?);
        }
        Ok(commit)
    }

    pub fn build_checkpoint(project: &Project, current: &Head, id: &Identity) -> Result<Self> {
        ensure!(current.state.scope == project.scope, "wrong environment");
        ensure!(
            project.owner.matches_identity(&id.public()),
            "compacting remote history requires the project owner device"
        );
        current.state.validate()?;
        let mut commit = Self {
            revision: current
                .revision
                .checked_add(1)
                .context("revision overflow")?,
            previous: current.hash.clone(),
            author: id.public(),
            delta: Delta::between(None, &current.state),
            signature: String::new(),
            pq_signature: None,
            checkpoint: Some(true),
        };
        let msg = commit.message(project)?;
        commit.signature = id.sign(&msg)?;
        if commit.author.has_pq() {
            commit.pq_signature = Some(id.sign_pq(PQ_COMMIT_DOMAIN, &msg)?);
        }
        Ok(commit)
    }

    pub fn apply(&self, project: &Project, before: Option<&Head>) -> Result<Head> {
        project.validate()?;
        self.author.validate()?;
        ensure!(self.checkpoint != Some(false), "invalid checkpoint flag");
        if self.checkpoint == Some(true) {
            ensure!(
                project.owner.matches_identity(&self.author) && self.revision > 0,
                "checkpoint commit requires project owner"
            );
            let message = self.message(project)?;
            self.author.verify(&message, &self.signature)?;
            let state = self.delta.apply(&project.scope, None)?;
            let owner_member = state
                .members
                .values()
                .find(|m| m.device.matches_identity(&self.author))
                .context("unknown checkpoint author")?;
            ensure!(
                owner_member.role == Role::Admin && owner_member.expires.is_none(),
                "checkpoint commit requires active owner admin"
            );
            if let Some(pq_sig) = &self.pq_signature {
                self.author.verify_pq(PQ_COMMIT_DOMAIN, &message, pq_sig)?;
            } else {
                ensure!(
                    !self.author.has_pq() && state.alg_suite == AlgSuite::V1X25519Aes256Gcm,
                    "missing ML-DSA-65 commit signature"
                );
            }
            if let Some(old) = before {
                ensure!(
                    old.state.scope == project.scope && self.revision > old.revision,
                    "conflicting revision"
                );
                ensure!(
                    state.alg_suite >= old.state.alg_suite,
                    "algorithm suite downgrade rejected"
                );
                ensure!(
                    state.epoch >= old.state.epoch && state.counter >= old.state.counter,
                    "epoch or counter rollback"
                );
                if self.revision == old.revision + 1 {
                    ensure!(self.previous == old.hash, "conflicting revision");
                    ensure!(
                        state == old.state,
                        "compaction cannot modify environment state"
                    );
                }
            }
            let hash = blake3::hash(&message).to_hex().to_string();
            return Ok(Head {
                revision: self.revision,
                hash,
                state,
            });
        }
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
                .find(|m| m.device.matches_identity(&self.author))
                .context("unknown commit author")?;
            ensure!(
                member.role == Role::Admin && member.expires.is_none(),
                "commit requires admin"
            );
        } else {
            ensure!(
                project.owner.matches_identity(&self.author)
                    && self.revision == 1
                    && self.previous.is_empty(),
                "invalid genesis"
            );
        }
        let message = self.message(project)?;
        self.author.verify(&message, &self.signature)?;
        let state = self.delta.apply(&project.scope, before.map(|h| &h.state))?;
        if let Some(pq_sig) = &self.pq_signature {
            self.author.verify_pq(PQ_COMMIT_DOMAIN, &message, pq_sig)?;
        } else {
            ensure!(
                !self.author.has_pq() && state.alg_suite == AlgSuite::V1X25519Aes256Gcm,
                "missing ML-DSA-65 commit signature"
            );
        }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_signature: Option<String>,
}

impl Invitation {
    fn message(&self, project: &Project) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "nexv/v1/invite",
            project,
            &self.device,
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
            pq_signature: None,
        };
        let msg = invitation.message(project)?;
        invitation.signature = id.sign(&msg)?;
        if invitation.device.has_pq() {
            invitation.pq_signature = Some(id.sign_pq(PQ_INVITE_DOMAIN, &msg)?);
        }
        Ok(invitation)
    }
    pub(crate) fn verify(&self, project: &Project, now: i64) -> Result<()> {
        self.device.validate()?;
        ensure!(
            self.expires > now && self.expires <= now + PAIR_SECONDS + i64::try_from(SKEW)?,
            "expired pairing code"
        );
        ensure!(
            self.code.len() == 24 && hex::decode(&self.code).is_ok(),
            "invalid pairing code"
        );
        let msg = self.message(project)?;
        self.device.verify(&msg, &self.signature)?;
        if let Some(pq_sig) = &self.pq_signature {
            self.device.verify_pq(PQ_INVITE_DOMAIN, &msg, pq_sig)?;
        } else {
            ensure!(!self.device.has_pq(), "missing ML-DSA-65 pairing signature");
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Request {
    Pull { after: u64 },
    Push { commit: Box<Commit> },
    Compact { commit: Box<Commit> },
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
                &self.device,
                self.timestamp,
                self.nonce,
                &self.request,
                token,
            ))?)
        } else {
            Ok(serde_json::to_vec(&(
                "nexv/v1/request",
                &self.project,
                &self.device,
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
        value.device.validate()?;
        value.device.verify(&value.message()?, &value.signature)?;
        Ok(value)
    }
}
