use crate::{MAX_ITEMS, MAX_TOTAL, MAX_VALUE, Scope, validate_env, validate_name};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use nexv_crypto::{
    AlgSuite, Identity, LockedBuffer, PublicDevice, Sealed, WrappedKey, generate_key,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Viewer,
    Injector,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OidcPolicy {
    pub issuer: String,
    pub subject: String,
    pub audience: String,
}

impl OidcPolicy {
    /// # Errors
    /// Requires an HTTPS issuer without credentials, query, fragment, or trailing slash,
    /// plus bounded non-empty subject and audience claims.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=256).contains(&self.issuer.len()) && !self.issuer.ends_with('/'),
            "invalid OIDC issuer"
        );
        let url = url::Url::parse(&self.issuer)?;
        ensure!(
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "OIDC issuer must be an HTTPS URL"
        );
        ensure!(
            (1..=256).contains(&self.subject.len()) && !self.subject.contains('\0'),
            "invalid OIDC subject"
        );
        ensure!(
            (1..=256).contains(&self.audience.len()) && !self.audience.contains('\0'),
            "invalid OIDC audience"
        );
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Member {
    pub device: PublicDevice,
    pub role: Role,
    /// Set only for short-lived CI identities.
    pub expires: Option<i64>,
    /// Optional OIDC workload policy bound into the wrapped DEK.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcPolicy>,
    pub wrapped: WrappedKey,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Item {
    pub version: u64,
    pub sealed: Sealed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    #[serde(default = "AlgSuite::v1", skip_serializing_if = "AlgSuite::is_v1")]
    pub alg_suite: AlgSuite,
    pub scope: Scope,
    pub epoch: u64,
    /// Monotonic across removals, imports, and rotation.
    pub counter: u64,
    pub members: BTreeMap<String, Member>,
    pub items: BTreeMap<String, Item>,
    /// Exact argv digests. Command arguments can themselves be sensitive.
    pub allowed: BTreeSet<String>,
}

#[allow(clippy::too_many_arguments)]
fn wrap_context(
    alg_suite: AlgSuite,
    scope: &Scope,
    epoch: u64,
    name: &str,
    device: &PublicDevice,
    role: Role,
    expires: Option<i64>,
    oidc: Option<&OidcPolicy>,
) -> Result<Vec<u8>> {
    match alg_suite {
        AlgSuite::V1X25519Aes256Gcm => Ok(serde_json::to_vec(&(
            "nexv/v1/member",
            scope,
            epoch,
            name,
            device,
            role,
            expires,
            oidc,
        ))?),
        AlgSuite::V2X25519MlKem768Aes256Gcm => Ok(serde_json::to_vec(&(
            "nexv/v2/member",
            alg_suite,
            scope,
            epoch,
            name,
            device,
            role,
            expires,
            oidc,
        ))?),
    }
}

/// # Errors
/// Rejects empty commands, NUL bytes and missing executable names.
pub fn command_digest(argv: &[String]) -> Result<String> {
    ensure!(
        argv.first().is_some_and(|v| !v.is_empty()) && argv.iter().all(|s| !s.contains('\0')),
        "invalid command"
    );
    Ok(blake3::hash(&serde_json::to_vec(&("nexv/v1/run", argv))?)
        .to_hex()
        .to_string())
}

impl Snapshot {
    /// # Errors
    /// Fails if generating or wrapping the first data key fails.
    pub fn create(scope: Scope, owner: PublicDevice) -> Result<Self> {
        let alg_suite = if owner.has_pq() {
            AlgSuite::V2X25519MlKem768Aes256Gcm
        } else {
            AlgSuite::V1X25519Aes256Gcm
        };
        Self::create_with_suite(scope, owner, alg_suite)
    }

    /// # Errors
    /// Creates an environment snapshot pinned to a specific [`AlgSuite`].
    pub fn create_with_suite(
        scope: Scope,
        owner: PublicDevice,
        alg_suite: AlgSuite,
    ) -> Result<Self> {
        scope.validate()?;
        owner.validate()?;
        let key = generate_key()?;
        let mut state = Self {
            alg_suite,
            scope,
            epoch: 1,
            counter: 0,
            members: BTreeMap::new(),
            items: BTreeMap::new(),
            allowed: BTreeSet::new(),
        };
        state.grant(&key, "owner", owner, Role::Admin, None)?;
        Ok(state)
    }

    /// # Errors
    /// Enforces structural limits before accepting local or synchronized data.
    pub fn validate(&self) -> Result<()> {
        self.scope.validate()?;
        ensure!(
            self.epoch > 0
                && self.members.len() <= 256
                && self.members.values().any(|m| m.role == Role::Admin),
            "invalid member set"
        );
        let mut devices = BTreeSet::new();
        for (name, member) in &self.members {
            validate_env(name)?;
            member.device.validate()?;
            member.wrapped.validate()?;
            ensure!(
                member.wrapped.alg_suite == self.alg_suite,
                "member envelope suite mismatch"
            );
            ensure!(
                self.alg_suite != AlgSuite::V2X25519MlKem768Aes256Gcm || member.device.has_pq(),
                "post-quantum environment requires ML-KEM-768 keys for every member"
            );
            ensure!(
                devices.insert(member.device.signing)
                    && (member.expires.is_none() || member.role == Role::Injector),
                "invalid device assignment"
            );
            if let Some(policy) = &member.oidc {
                ensure!(
                    member.role == Role::Injector && member.expires.is_some(),
                    "OIDC policy requires expiring machine injector"
                );
                policy.validate()?;
            }
        }
        ensure!(
            self.allowed.len() <= 256
                && self
                    .allowed
                    .iter()
                    .all(|arg| arg.len() == 64 && hex::decode(arg).is_ok()),
            "invalid execution policy"
        );
        ensure!(self.items.len() <= MAX_ITEMS, "too many variables");
        let mut total = 0;
        let mut names = BTreeSet::new();
        let mut versions = BTreeSet::new();
        let mut nonces = BTreeSet::new();
        for (name, item) in &self.items {
            validate_name(name)?;
            ensure!(
                names.insert(name.to_ascii_uppercase()),
                "ambiguous variable casing"
            );
            ensure!(
                item.version > 0 && item.version <= self.counter && versions.insert(item.version),
                "invalid item version"
            );
            ensure!(nonces.insert(item.sealed.nonce), "repeated nonce");
            ensure!(
                item.sealed.ciphertext.len() <= MAX_VALUE.div_ceil(3) * 4,
                "oversized ciphertext"
            );
            let len = STANDARD.decode(&item.sealed.ciphertext)?.len();
            total += len;
            ensure!(
                len <= MAX_VALUE && total <= MAX_TOTAL,
                "environment size limit exceeded"
            );
        }
        Ok(())
    }

    /// # Errors
    /// Fails for a revoked, expired or unknown identity.
    pub fn member(&self, device: &PublicDevice, now: i64) -> Result<(&str, &Member)> {
        device.validate()?;
        let (name, member) = self
            .members
            .iter()
            .find(|(_, m)| m.device.matches_identity(device))
            .context("device has no access to this environment")?;
        ensure!(
            member.expires.is_none_or(|end| now < end),
            "machine identity expired"
        );
        Ok((name, member))
    }

    /// # Errors
    /// Requires a valid key envelope for this device, role and scope.
    pub fn unlock(&self, identity: &Identity, now: i64) -> Result<LockedBuffer> {
        let (name, m) = self.member(&identity.public(), now)?;
        identity.unwrap_key(
            &m.wrapped,
            &wrap_context(
                m.wrapped.alg_suite,
                &self.scope,
                self.epoch,
                name,
                &m.device,
                m.role,
                m.expires,
                m.oidc.as_ref(),
            )?,
        )
    }

    fn aad(&self, name: &str, version: u64) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            "nexv/v1/item",
            &self.scope,
            self.epoch,
            name,
            version,
        ))?)
    }

    /// # Errors
    /// Fails if the item is missing or fails authentication.
    pub fn read(&self, key: &LockedBuffer, name: &str) -> Result<LockedBuffer> {
        let item = self.items.get(name).context("variable not found")?;
        item.sealed.open(key, &self.aad(name, item.version)?)
    }

    /// # Errors
    /// Rejects invalid variables and encryption failures. Validate the entire
    /// batch before saving so an import never commits a partial result.
    pub fn put(&mut self, key: &LockedBuffer, name: &str, value: &[u8]) -> Result<()> {
        validate_name(name)?;
        ensure!(
            !self
                .items
                .keys()
                .any(|existing| existing != name && existing.eq_ignore_ascii_case(name)),
            "ambiguous variable casing"
        );
        ensure!(
            value.len() <= MAX_VALUE && !value.contains(&0) && std::str::from_utf8(value).is_ok(),
            "invalid environment value"
        );
        let version = self.counter.checked_add(1).context("version overflow")?;
        let sealed = Sealed::seal(key, &self.aad(name, version)?, value)?;
        self.items.insert(name.into(), Item { version, sealed });
        self.counter = version;
        Ok(())
    }

    /// # Errors
    /// Fails if a name or device is already assigned, or wrapping fails.
    pub fn grant(
        &mut self,
        key: &LockedBuffer,
        name: &str,
        device: PublicDevice,
        role: Role,
        expires: Option<i64>,
    ) -> Result<()> {
        self.grant_with_oidc(key, name, device, role, expires, None)
    }

    /// # Errors
    /// Fails if a name, device, or OIDC policy is invalid, or wrapping fails.
    pub fn grant_with_oidc(
        &mut self,
        key: &LockedBuffer,
        name: &str,
        device: PublicDevice,
        role: Role,
        expires: Option<i64>,
        oidc: Option<OidcPolicy>,
    ) -> Result<()> {
        validate_env(name)?;
        device.validate()?;
        ensure!(
            self.alg_suite != AlgSuite::V2X25519MlKem768Aes256Gcm || device.has_pq(),
            "member {name} lacks post-quantum ML-KEM-768 public keys"
        );
        ensure!(
            self.members.len() < 256
                && !self.members.contains_key(name)
                && self.members.values().all(|m| {
                    m.device.signing != device.signing && m.device.wrapping != device.wrapping
                }),
            "duplicate member or device"
        );
        ensure!(
            expires.is_none() || role == Role::Injector,
            "machine must use injector role"
        );
        if let Some(policy) = &oidc {
            ensure!(
                expires.is_some() && role == Role::Injector,
                "OIDC policy requires expiring machine injector"
            );
            policy.validate()?;
        }
        let wrapped = device.wrap_with_suite(
            self.alg_suite,
            key,
            &wrap_context(
                self.alg_suite,
                &self.scope,
                self.epoch,
                name,
                &device,
                role,
                expires,
                oidc.as_ref(),
            )?,
        )?;
        self.members.insert(
            name.to_owned(),
            Member {
                device,
                role,
                expires,
                oidc,
                wrapped,
            },
        );
        Ok(())
    }

    /// Upgrade the snapshot envelope in-place (or with full DEK rotation) to `v2-pq-hybrid`.
    /// Fails closed if any other member or machine lacks ML-KEM-768 public keys.
    ///
    /// # Errors
    /// Requires an active admin identity, valid DEK, and PQ keys on every peer/machine.
    pub fn upgrade_pq(&self, identity: &Identity, now: i64, rotate_dek: bool) -> Result<Self> {
        let caller_pub = identity.public();
        ensure!(
            caller_pub.has_pq(),
            "active device identity has no post-quantum keys"
        );
        let (caller_name, caller_member) = self.member(&caller_pub, now)?;
        ensure!(
            caller_member.role == Role::Admin,
            "administrator role required"
        );
        if self.alg_suite == AlgSuite::V2X25519MlKem768Aes256Gcm && !rotate_dek {
            self.validate()?;
            return Ok(self.clone());
        }
        let missing: Vec<&str> = self
            .members
            .iter()
            .filter(|(label, member)| label.as_str() != caller_name && !member.device.has_pq())
            .map(|(label, _)| label.as_str())
            .collect();
        ensure!(
            missing.is_empty(),
            "cannot upgrade to v2-pq-hybrid while members lack post-quantum keys (re-pair or revoke): {}",
            missing.join(", ")
        );

        let existing_dek = self.unlock(identity, now)?;
        let target_dek = if rotate_dek {
            generate_key()?
        } else {
            existing_dek
        };
        let mut next = Self {
            alg_suite: AlgSuite::V2X25519MlKem768Aes256Gcm,
            scope: self.scope.clone(),
            epoch: if rotate_dek {
                self.epoch.checked_add(1).context("epoch overflow")?
            } else {
                self.epoch
            },
            counter: self.counter,
            members: BTreeMap::new(),
            items: if rotate_dek {
                BTreeMap::new()
            } else {
                self.items.clone()
            },
            allowed: self.allowed.clone(),
        };
        for (label, member) in &self.members {
            let member_device = if label == caller_name {
                caller_pub.clone()
            } else {
                member.device.clone()
            };
            next.grant_with_oidc(
                &target_dek,
                label,
                member_device,
                member.role,
                member.expires,
                member.oidc.clone(),
            )?;
        }
        if rotate_dek {
            let old_dek = self.unlock(identity, now)?;
            for variable in self.items.keys() {
                let plaintext = self.read(&old_dek, variable)?;
                next.put(&target_dek, variable, plaintext.expose())?;
            }
        }
        next.validate()?;
        Ok(next)
    }

    /// Rotate into an independent snapshot. The old one survives any error.
    ///
    /// # Errors
    /// Rejects missing members, loss of all admins and failed re-encryption.
    pub fn revoke(&self, key: &LockedBuffer, name: &str) -> Result<Self> {
        ensure!(self.members.contains_key(name), "member not found");
        let new_key = generate_key()?;
        let mut next = Self {
            alg_suite: self.alg_suite,
            scope: self.scope.clone(),
            epoch: self.epoch.checked_add(1).context("epoch overflow")?,
            counter: self.counter,
            items: BTreeMap::new(),
            members: BTreeMap::new(),
            allowed: self.allowed.clone(),
        };
        for (label, member) in &self.members {
            if name != label {
                next.grant_with_oidc(
                    &new_key,
                    label,
                    member.device.clone(),
                    member.role,
                    member.expires,
                    member.oidc.clone(),
                )?;
            }
        }
        for variable in self.items.keys() {
            let plaintext = self.read(key, variable)?;
            next.put(&new_key, variable, plaintext.expose())?;
        }
        next.validate()?;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_identity() -> Result<Identity> {
        Identity::from_seed(&generate_key()?)
    }

    fn test_scope() -> Scope {
        Scope {
            project_id: "a".repeat(64),
            environment: "dev".into(),
        }
    }

    #[test]
    fn aad_prevents_ciphertext_swapping_and_case_collisions() -> Result<()> {
        let owner = test_identity()?;
        let mut snap = Snapshot::create(test_scope(), owner.public())?;
        let dek = snap.unlock(&owner, 100)?;
        snap.put(&dek, "FIRST_KEY", b"value-one")?;
        snap.put(&dek, "SECOND_KEY", b"value-two")?;
        assert!(snap.put(&dek, "first_key", b"collision").is_err());

        let first_item = snap.items.get("FIRST_KEY").unwrap().clone();
        snap.items.insert("SECOND_KEY".into(), first_item);
        assert!(snap.read(&dek, "SECOND_KEY").is_err());
        Ok(())
    }

    #[test]
    fn grant_revoke_rotates_dek_and_rejects_expired_machine() -> Result<()> {
        let owner = test_identity()?;
        let alice = test_identity()?;
        let ci = test_identity()?;
        let mut snap = Snapshot::create(test_scope(), owner.public())?;
        let old_dek = snap.unlock(&owner, 100)?;
        snap.put(&old_dek, "SECRET", b"before-revoke")?;
        snap.grant(&old_dek, "alice", alice.public(), Role::Viewer, None)?;
        snap.grant(&old_dek, "ci", ci.public(), Role::Injector, Some(200))?;

        assert!(snap.unlock(&ci, 199).is_ok());
        assert!(snap.unlock(&ci, 200).is_err());
        assert!(
            snap.grant(
                &old_dek,
                "bad_ci",
                test_identity()?.public(),
                Role::Viewer,
                Some(300)
            )
            .is_err()
        );

        let rotated = snap.revoke(&old_dek, "alice")?;
        assert_eq!(rotated.epoch, 2);
        assert!(rotated.unlock(&alice, 100).is_err());
        assert!(rotated.read(&old_dek, "SECRET").is_err());
        let new_dek = rotated.unlock(&owner, 100)?;
        assert_eq!(rotated.read(&new_dek, "SECRET")?.expose(), b"before-revoke");
        Ok(())
    }

    #[test]
    fn validate_rejects_tampered_nonces_versions_and_adminless_snapshots() -> Result<()> {
        let owner = test_identity()?;
        let mut snap = Snapshot::create(test_scope(), owner.public())?;
        let dek = snap.unlock(&owner, 100)?;
        snap.put(&dek, "A", b"111111")?;
        snap.put(&dek, "B", b"222222")?;

        let mut dup_nonce = snap.clone();
        dup_nonce.items.get_mut("B").unwrap().sealed.nonce =
            dup_nonce.items.get("A").unwrap().sealed.nonce;
        assert!(dup_nonce.validate().is_err());

        let mut rollback = snap.clone();
        rollback.counter = 1;
        assert!(rollback.validate().is_err());

        let mut no_admin = snap;
        no_admin.members.get_mut("owner").unwrap().role = Role::Viewer;
        assert!(no_admin.validate().is_err());
        Ok(())
    }

    #[test]
    fn v1_compatibility_in_place_pq_upgrade_and_fail_closed_legacy_peer() -> Result<()> {
        let owner = test_identity()?;
        let legacy_peer = test_identity()?;

        // Simulate an existing v1 snapshot without any alg_suite/pq fields in JSON.
        let mut v1 = Snapshot::create_with_suite(
            test_scope(),
            owner.public_v1(),
            AlgSuite::V1X25519Aes256Gcm,
        )?;
        let dek = v1.unlock(&owner, 100)?;
        v1.put(&dek, "API_KEY", b"secret-v1-value")?;
        v1.grant(&dek, "legacy", legacy_peer.public_v1(), Role::Viewer, None)?;

        let json_bytes = serde_json::to_vec(&v1)?;
        let text = std::str::from_utf8(&json_bytes)?;
        assert!(!text.contains("alg_suite"));
        assert!(!text.contains("pq_wrapping"));

        let reparsed: Snapshot = serde_json::from_slice(&json_bytes)?;
        assert_eq!(reparsed.alg_suite, AlgSuite::V1X25519Aes256Gcm);
        assert_eq!(
            reparsed
                .read(&reparsed.unlock(&owner, 100)?, "API_KEY")?
                .expose(),
            b"secret-v1-value"
        );

        // Fail closed when a teammate still lacks ML-KEM-768 keys.
        let err = reparsed.upgrade_pq(&owner, 100, false).unwrap_err();
        assert!(format!("{err:#}").contains("legacy"));

        // After legacy member rotates/revokes, single-admin in-place upgrade keeps
        // item ciphertexts, epoch, and counter intact while re-wrapping DEK to v2.
        let single_admin = reparsed.revoke(&dek, "legacy")?;
        let single_json = serde_json::to_vec(&single_admin)?;
        let v1_single: Snapshot = serde_json::from_slice(&single_json)?;
        assert_eq!(v1_single.alg_suite, AlgSuite::V1X25519Aes256Gcm);

        let upgraded = v1_single.upgrade_pq(&owner, 100, false)?;
        assert_eq!(upgraded.alg_suite, AlgSuite::V2X25519MlKem768Aes256Gcm);
        assert_eq!(upgraded.epoch, v1_single.epoch);
        assert_eq!(upgraded.items, v1_single.items);
        let upgraded_dek = upgraded.unlock(&owner, 100)?;
        assert_eq!(
            upgraded.read(&upgraded_dek, "API_KEY")?.expose(),
            b"secret-v1-value"
        );

        // Full --rotate-dek upgrade rotates DEK, increments epoch, and re-encrypts items.
        let rotated = v1_single.upgrade_pq(&owner, 100, true)?;
        assert_eq!(rotated.alg_suite, AlgSuite::V2X25519MlKem768Aes256Gcm);
        assert_eq!(rotated.epoch, v1_single.epoch + 1);
        assert_ne!(
            rotated.items["API_KEY"].sealed,
            v1_single.items["API_KEY"].sealed
        );
        let rotated_dek = rotated.unlock(&owner, 100)?;
        assert_eq!(
            rotated.read(&rotated_dek, "API_KEY")?.expose(),
            b"secret-v1-value"
        );
        Ok(())
    }
}
