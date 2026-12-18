use crate::{MAX_ITEMS, storage};
use anyhow::{Result, anyhow, ensure};
use nexv_crypto::{PublicDevice, random};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
use url::{Host, Url};

pub const FREE_RELAY_URL: &str = "https://relay.rfaturriza.my.id";

/// # Errors
/// Accepts HTTPS relay origins or numeric loopback HTTP URLs without credentials or query strings.
pub fn validate_sync_url(raw: &str) -> Result<()> {
    ensure!(
        !raw.is_empty() && raw.len() <= 256 && !raw.contains('\0'),
        "invalid sync URL length"
    );
    let url = Url::parse(raw).map_err(|_| anyhow!("invalid sync URL"))?;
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
    Ok(())
}

/// # Errors
/// Accepts portable environment variable names, reserving NEXV's own prefix.
pub fn validate_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty()
            && name.len() <= 128
            && !name.as_bytes()[0].is_ascii_digit()
            && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            && !name.to_ascii_uppercase().starts_with("NEXV_"),
        "invalid or reserved variable name"
    );
    Ok(())
}

/// # Errors
/// Rejects path separators, whitespace and unbounded environment names.
pub fn validate_env(value: &str) -> Result<()> {
    ensure!(
        (1..=64).contains(&value.len())
            && value
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)),
        "invalid environment or member name"
    );
    Ok(())
}

#[derive(Serialize, Deserialize, Clone, Debug, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub project_id: String,
    pub environment: String,
}

impl Scope {
    /// # Errors
    /// Checks the canonical project identifier and environment.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.project_id.len() == 64
                && self
                    .project_id
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
            "invalid project identifier"
        );
        validate_env(&self.environment)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub format: u8,
    pub project_id: String,
    pub project_nonce: String,
    pub owner: PublicDevice,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_url: Option<String>,
    #[serde(default)]
    pub required: BTreeMap<String, BTreeSet<String>>,
}

impl Config {
    /// # Errors
    /// Fails if OS randomness is unavailable.
    pub fn new(owner: PublicDevice) -> Result<Self> {
        let project_nonce = hex::encode(random::<16>()?);
        Ok(Self {
            format: 1,
            project_id: Self::project_id(&owner, &project_nonce),
            project_nonce,
            owner,
            sync_url: None,
            required: BTreeMap::new(),
        })
    }

    #[must_use]
    pub fn project_id(owner: &PublicDevice, nonce: &str) -> String {
        let mut hash = blake3::Hasher::new_derive_key("nexv/v1/project");
        hash.update(owner.fingerprint().as_bytes());
        hash.update(nonce.as_bytes());
        hash.finalize().to_hex().to_string()
    }

    /// # Errors
    /// Rejects malformed, oversized and unrecognized metadata.
    pub fn parse(input: &[u8]) -> Result<Self> {
        ensure!(input.len() <= 512 * 1024, "oversized nexv.toml");
        let cfg: Self = toml::from_str(std::str::from_utf8(input)?)
            .map_err(|_| anyhow!("invalid nexv.toml"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// # Errors
    /// Validates the project identity and per-environment schema.
    pub fn validate(&self) -> Result<()> {
        self.owner.validate()?;
        ensure!(
            self.format == 1
                && self.project_nonce.len() == 32
                && hex::decode(&self.project_nonce).is_ok()
                && self.project_id == Self::project_id(&self.owner, &self.project_nonce),
            "project identity mismatch or unsupported format"
        );
        if let Some(sync_url) = &self.sync_url {
            validate_sync_url(sync_url)?;
        }
        for (env, names) in &self.required {
            validate_env(env)?;
            ensure!(names.len() <= MAX_ITEMS, "too many variables");
            for name in names {
                validate_name(name)?;
            }
        }
        Ok(())
    }

    /// # Errors
    /// Returns an error for a missing or untrusted project file.
    pub fn read(dir: &Path) -> Result<Self> {
        Self::parse(&storage::read_limited(&dir.join("nexv.toml"), 512 * 1024)?)
    }

    /// # Errors
    /// Writes metadata atomically and never replaces a file during initialization.
    pub fn save(&self, dir: &Path, create: bool) -> Result<()> {
        self.validate()?;
        let data = toml::to_string_pretty(self)?;
        ensure!(data.len() <= 512 * 1024, "project metadata exceeds limit");
        storage::write_atomic(&dir.join("nexv.toml"), data.as_bytes(), create)
    }

    /// # Errors
    /// Rejects invalid environment names.
    pub fn scope(&self, env: &str) -> Result<Scope> {
        validate_env(env)?;
        Ok(Scope {
            project_id: self.project_id.clone(),
            environment: env.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexv_crypto::{Identity, generate_key};

    fn sample_owner() -> Result<PublicDevice> {
        Ok(Identity::from_seed(&generate_key()?)?.public())
    }

    #[test]
    fn variable_and_environment_validation() {
        for valid in ["API_KEY", "_PRIVATE", "a1_b2"] {
            assert!(validate_name(valid).is_ok(), "{valid}");
        }
        let long = "A".repeat(129);
        for invalid in [
            "",
            "1START",
            "BAD-KEY",
            "NEXV_TOKEN",
            "nexv_lower",
            long.as_str(),
        ] {
            assert!(validate_name(invalid).is_err(), "{invalid}");
        }

        for valid in ["dev", "prod-1", "stage_eu"] {
            assert!(validate_env(valid).is_ok(), "{valid}");
        }
        let long_env = "a".repeat(65);
        for invalid in ["", "../prod", "prod/1", "bad space", long_env.as_str()] {
            assert!(validate_env(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn config_parse_validate_and_save_noclobber() -> Result<()> {
        let owner = sample_owner()?;
        let mut cfg = Config::new(owner)?;
        cfg.required
            .insert("dev".into(), BTreeSet::from(["API_KEY".into()]));
        let raw = toml::to_string_pretty(&cfg)?;
        let parsed = Config::parse(raw.as_bytes())?;
        assert_eq!(parsed, cfg);

        let extra = format!("{raw}\nextra = \"nope\"\n");
        assert!(Config::parse(extra.as_bytes()).is_err());

        let mut bad_id = cfg.clone();
        bad_id.project_id = "0".repeat(64);
        assert!(bad_id.validate().is_err());

        let mut bad_fmt = cfg.clone();
        bad_fmt.format = 2;
        assert!(bad_fmt.validate().is_err());

        let dir = tempfile::tempdir()?;
        cfg.save(dir.path(), true)?;
        assert!(cfg.save(dir.path(), true).is_err());
        assert_eq!(Config::read(dir.path())?, cfg);

        // Legacy TOML without sync_url parses cleanly as None
        let without_sync = format!(
            "format = 1\nproject_id = \"{}\"\nproject_nonce = \"{}\"\n\n[owner]\nsigning = {:?}\nwrapping = {:?}\n",
            cfg.project_id, cfg.project_nonce, cfg.owner.signing, cfg.owner.wrapping
        );
        let parsed_legacy = Config::parse(without_sync.as_bytes())?;
        assert_eq!(parsed_legacy.sync_url, None);

        // Valid HTTPS and loopback URLs persist without altering project_id
        let mut with_relay = cfg.clone();
        with_relay.sync_url = Some(FREE_RELAY_URL.into());
        assert_eq!(
            Config::parse(toml::to_string_pretty(&with_relay)?.as_bytes())?,
            with_relay
        );
        with_relay.sync_url = Some("http://127.0.0.1:7474".into());
        assert!(with_relay.validate().is_ok());

        for bad_url in [
            "",
            "http://relay.example.com",
            "https://user:pass@relay.example.com",
            "https://relay.example.com?foo=bar",
            "https://relay.example.com#frag",
        ] {
            let mut bad = cfg.clone();
            bad.sync_url = Some(bad_url.into());
            assert!(bad.validate().is_err(), "{bad_url}");
        }
        Ok(())
    }
}
