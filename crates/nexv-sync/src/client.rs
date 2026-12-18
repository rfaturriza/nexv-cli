use crate::{
    now,
    protocol::{Commit, Invitation, MAX_PACKET, PAGE, Packet, Project, Request, Response},
};
use anyhow::{Context, Result, bail, ensure};
use nexv_crypto::{Identity, PublicDevice};
use nexv_vault::{Cache, Head};
use serde::Deserialize;
use std::{path::Path, time::Duration};
use url::{Host, Url};

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct RelayQuotas {
    pub max_packet_bytes: Option<usize>,
    pub max_commits_per_scope: Option<u64>,
    pub max_storage_bytes_per_scope: Option<u64>,
    pub max_invitations_per_scope: Option<u64>,
    pub max_seen_nonces_per_scope: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct RelayHealth {
    pub status: String,
    pub service: Option<String>,
    pub version: Option<String>,
    pub tier: Option<String>,
    pub protocol: Option<String>,
    pub billing_webhooks_configured: Option<bool>,
    pub quotas: Option<RelayQuotas>,
}

/// # Errors
/// Queries `<origin>/healthz` on the configured relay URL.
pub fn probe_health(raw_url: &str) -> Result<RelayHealth> {
    let url = endpoint(raw_url)?.join("/healthz")?;
    let mut response = transport().get(url.as_str()).call()?;
    ensure!(
        response.status().is_success(),
        "relay health check returned HTTP {}",
        response.status()
    );
    let data = response
        .body_mut()
        .with_config()
        .limit(64 * 1024)
        .read_to_vec()?;
    Ok(serde_json::from_slice(&data)?)
}

pub(crate) fn endpoint(raw: &str) -> Result<Url> {
    let url = Url::parse(raw)?;
    let local = matches!(url.host(), Some(Host::Ipv4(ip)) if ip.is_loopback())
        || matches!(url.host(), Some(Host::Ipv6(ip)) if ip.is_loopback());
    ensure!(
        (url.scheme() == "https" || (local && url.scheme() == "http"))
            && url.host().is_some()
            && url.password().is_none()
            && url.username().is_empty()
            && url.query().is_none()
            && url.fragment().is_none(),
        "use an HTTPS origin or a numeric loopback HTTP address"
    );
    Ok(url)
}

pub(crate) fn transport() -> ureq::Agent {
    ureq::Agent::config_builder()
        .max_redirects(0)
        .proxy(None)
        .timeout_global(Some(Duration::from_secs(20)))
        .build()
        .into()
}

pub struct Client<'a> {
    url: Url,
    agent: ureq::Agent,
    project: Project,
    identity: &'a Identity,
    oidc_token: Option<String>,
}

impl<'a> Client<'a> {
    /// # Errors
    /// Requires a secure relay URL and a pinned project identity.
    pub fn new(url: &str, project: Project, identity: &'a Identity) -> Result<Self> {
        project.validate()?;
        let url = endpoint(url)?.join("/v1/sync")?;
        Ok(Self {
            url,
            agent: transport(),
            project,
            identity,
            oidc_token: None,
        })
    }

    #[must_use]
    pub fn with_oidc_token(mut self, token: Option<String>) -> Self {
        self.oidc_token = token;
        self
    }

    fn request(&self, request: Request) -> Result<Response> {
        let oidc = matches!(request, Request::Pull { .. })
            .then(|| self.oidc_token.clone())
            .flatten();
        let packet = Packet::sign_with_oidc(&self.project, self.identity, request, oidc, now()?)?;
        let body = serde_json::to_vec(&packet)?;
        ensure!(body.len() <= MAX_PACKET, "oversized request");
        let mut response = self
            .agent
            .post(self.url.as_str())
            .header("Content-Type", "application/json")
            .send(&body[..])
            .context(
                "relay request failed, check membership, clock, pairing code or concurrent updates",
            )?;
        ensure!(response.status().is_success(), "unexpected relay response");
        let data = response
            .body_mut()
            .with_config()
            .limit((MAX_PACKET * PAGE + 4096) as u64)
            .read_to_vec()?;
        Ok(serde_json::from_slice(&data)?)
    }

    /// # Errors
    /// Fails when the relay cannot register a new single-use pairing code.
    pub fn pair(&self) -> Result<Invitation> {
        let invite = Invitation::issue(&self.project, self.identity, now()?)?;
        ensure!(
            matches!(
                self.request(Request::Pair {
                    invite: invite.clone()
                })?,
                Response::Paired
            ),
            "invalid pairing response"
        );
        Ok(invite)
    }

    /// # Errors
    /// Requires an unexpired invitation signed by the device whose fingerprint
    /// an admin independently checked.
    pub fn redeem(&self, code: &str, fingerprint: &str) -> Result<PublicDevice> {
        ensure!(
            code.len() == 24 && fingerprint.len() == 64,
            "invalid pairing code or fingerprint"
        );
        let Response::Device { invite } = self.request(Request::Redeem {
            code: code.into(),
            fingerprint: fingerprint.into(),
        })?
        else {
            bail!("unexpected redemption response")
        };
        invite.verify(&self.project, now()?)?;
        ensure!(
            invite.code == code && invite.device.pairing_fingerprint()? == fingerprint,
            "pairing fingerprint mismatch"
        );
        Ok(invite.device)
    }

    fn pull(&self, mut head: Option<Head>, pending: Option<&Head>) -> Result<(Option<Head>, bool)> {
        let mut included = false;
        loop {
            let after = head.as_ref().map_or(0, |h| h.revision);
            let Response::History { commits, more } = self.request(Request::Pull { after })? else {
                bail!("expected history")
            };
            ensure!(
                commits.len() <= PAGE && (!more || !commits.is_empty()),
                "invalid relay page"
            );
            for commit in commits {
                let next = commit.apply(&self.project, head.as_ref())?;
                included |= pending.is_some_and(|ours| ours.hash == next.hash);
                head = Some(next);
            }
            if !more {
                return Ok((head, included));
            }
        }
    }

    /// Validate each link against previously authorized admins before applying
    /// it. A lost push response can be retried without creating a second commit.
    ///
    /// # Errors
    /// Conflicting edits require explicit acceptance of the remote version.
    pub fn sync(&self, local: Option<&Cache>, dir: &Path, accept_remote: bool) -> Result<Cache> {
        let base = local.and_then(|cache| cache.base.as_ref());
        let dirty = local.filter(|cache| base.is_none_or(|old| old.state != cache.state));
        let pending = dirty
            .map(|cache| Commit::build(&self.project, base, &cache.state, self.identity))
            .transpose()?;
        let candidate = pending
            .as_ref()
            .map(|c| c.apply(&self.project, base))
            .transpose()?;
        let (remote, included) = self.pull(base.cloned(), candidate.as_ref())?;
        let changed = base.map(|h| h.revision) != remote.as_ref().map(|h| h.revision);
        let head = if let (Some(commit), Some(next)) = (pending, candidate)
            && !changed
            && !accept_remote
        {
            let Response::Stored { hash } = self.request(Request::Push {
                commit: Box::new(commit),
            })?
            else {
                bail!("missing relay receipt")
            };
            ensure!(hash == next.hash, "wrong relay receipt");
            next
        } else {
            ensure!(
                dirty.is_none() || included || accept_remote,
                "sync conflict, local edits preserved. Review changes before using --accept-remote"
            );
            remote.context("no remote state for this environment")?
        };
        head.state.member(&self.identity.public(), now()?)?;
        let mut cache = local
            .cloned()
            .unwrap_or_else(|| Cache::new(head.state.clone(), dir));
        cache.state = head.state.clone();
        cache.base = Some(head);
        Ok(cache)
    }

    /// Synchronize local state and squash remote history into one signed checkpoint commit.
    ///
    /// # Errors
    /// Requires the project owner identity and synchronized remote history.
    pub fn compact(&self, local: &Cache, dir: &Path) -> Result<Cache> {
        let mut synced = self.sync(Some(local), dir, false)?;
        let base = synced.base.as_ref().context("nothing synced to compact")?;
        let commit = Commit::build_checkpoint(&self.project, base, self.identity)?;
        let next = commit.apply(&self.project, Some(base))?;
        let Response::Stored { hash } = self.request(Request::Compact {
            commit: Box::new(commit),
        })?
        else {
            bail!("missing relay receipt")
        };
        ensure!(hash == next.hash, "wrong relay receipt");
        synced.base = Some(next);
        Ok(synced)
    }
}
