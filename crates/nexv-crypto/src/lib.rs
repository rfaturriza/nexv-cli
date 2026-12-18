//! Device identities, authenticated item encryption and recovery primitives.
mod memory;
mod pqc;
pub use memory::{LockedBuffer, harden_process};
pub use pqc::{
    AlgSuite, ML_DSA_65_SIG_LEN, ML_DSA_65_VK_LEN, ML_KEM_768_CT_LEN, ML_KEM_768_EK_LEN,
};

use aes_gcm::{Aes256Gcm, KeyInit, Nonce, Tag, aead::AeadInPlace};
use anyhow::{Context, Result, anyhow, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable,
    aead::{AeadTag, AesGcm256},
    kdf::HkdfSha256,
    kem::X25519HkdfSha256,
    single_shot_open_inout_detached, single_shot_seal_inout_detached,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

const WRAP_INFO: &[u8] = b"nexv/v1/dek";
pub const KEY_SIZE: usize = 32;

/// # Errors
/// Returns an error when the OS cannot provide cryptographic randomness.
pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut output = [0; N];
    fill_random(&mut output)?;
    Ok(output)
}

fn fill_random(bytes: &mut [u8]) -> Result<()> {
    OsRng
        .try_fill_bytes(bytes)
        .map_err(|_| anyhow!("OS randomness unavailable"))
}

/// # Errors
/// Fails if locked allocation or OS randomness is unavailable.
pub fn generate_key() -> Result<LockedBuffer> {
    let mut key = LockedBuffer::new(KEY_SIZE)?;
    fill_random(key.expose_mut())?;
    Ok(key)
}

/// # Errors
/// Fails for an empty passphrase or unavailable memory.
pub fn derive_recovery_key(passphrase: &LockedBuffer, salt: &[u8; 16]) -> Result<LockedBuffer> {
    ensure!(!passphrase.expose().is_empty(), "empty passphrase");
    let params = Params::new(65_536, 3, 4, Some(KEY_SIZE))
        .map_err(|_| anyhow!("invalid Argon2 settings"))?;
    let mut key = LockedBuffer::new(KEY_SIZE)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.expose(), salt, key.expose_mut())
        .map_err(|_| anyhow!("recovery derivation failed"))?;
    Ok(key)
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Sealed {
    pub nonce: [u8; 12],
    pub ciphertext: String,
    pub tag: [u8; 16],
}

pub(crate) fn cipher(key: &LockedBuffer) -> Result<Aes256Gcm> {
    Aes256Gcm::new_from_slice(key.expose()).map_err(|_| anyhow!("invalid encryption key size"))
}

impl Sealed {
    /// # Errors
    /// Fails on missing context, invalid key, lock or encryption failure.
    pub fn seal(key: &LockedBuffer, aad: &[u8], value: &[u8]) -> Result<Self> {
        ensure!(!aad.is_empty(), "missing encryption context");
        let nonce = random()?;
        let mut buf = LockedBuffer::copy(value)?;
        let tag = cipher(key)?
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), aad, buf.expose_mut())
            .map_err(|_| anyhow!("encryption failed"))?;
        Ok(Self {
            nonce,
            ciphertext: STANDARD.encode(buf.expose()),
            tag: tag.into(),
        })
    }

    /// # Errors
    /// Rejects malformed, modified or incorrectly scoped ciphertext.
    pub fn open(&self, key: &LockedBuffer, aad: &[u8]) -> Result<LockedBuffer> {
        ensure!(!aad.is_empty(), "missing encryption context");
        let bytes = STANDARD.decode(&self.ciphertext)?;
        let mut buf = LockedBuffer::copy(&bytes)?;
        cipher(key)?
            .decrypt_in_place_detached(
                Nonce::from_slice(&self.nonce),
                aad,
                buf.expose_mut(),
                Tag::from_slice(&self.tag),
            )
            .map_err(|_| anyhow!("ciphertext authentication failed"))?;
        Ok(buf)
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct PublicDevice {
    pub signing: [u8; 32],
    pub wrapping: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_wrapping: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signing: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct WrappedKey {
    #[serde(default = "AlgSuite::v1", skip_serializing_if = "AlgSuite::is_v1")]
    pub alg_suite: AlgSuite,
    encapsulation: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pq_encapsulation: Option<String>,
    body: [u8; KEY_SIZE],
    tag: [u8; 16],
}

impl WrappedKey {
    /// # Errors
    /// Validates structural alignment between `alg_suite` and post-quantum ciphertext fields.
    pub fn validate(&self) -> Result<()> {
        match (self.alg_suite, &self.pq_encapsulation) {
            (AlgSuite::V1X25519Aes256Gcm, None) => Ok(()),
            (AlgSuite::V2X25519MlKem768Aes256Gcm, Some(ct)) => {
                pqc::decode_canonical_b64(ct, ML_KEM_768_CT_LEN, "ML-KEM-768 ciphertext")?;
                Ok(())
            }
            _ => Err(anyhow!("inconsistent wrapped key envelope suite")),
        }
    }
}

impl PublicDevice {
    /// Classical device fingerprint used for local lookups and `v1` project continuity.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let mut h = blake3::Hasher::new_derive_key("nexv/v1/device");
        h.update(&self.signing);
        h.update(&self.wrapping);
        h.finalize().to_hex().to_string()
    }

    /// Returns `true` when both ML-KEM-768 and ML-DSA-65 public keys are present.
    #[must_use]
    pub fn has_pq(&self) -> bool {
        self.pq_wrapping.is_some() && self.pq_signing.is_some()
    }

    /// Returns a classical-only (`v1`) view of this device identity.
    #[must_use]
    pub fn classical_only(&self) -> Self {
        Self {
            signing: self.signing,
            wrapping: self.wrapping,
            pq_wrapping: None,
            pq_signing: None,
        }
    }

    /// Returns `true` when both devices share the same classical Ed25519 and X25519 keys.
    #[must_use]
    pub fn same_classical(&self, other: &Self) -> bool {
        self.signing == other.signing && self.wrapping == other.wrapping
    }

    /// Returns `true` when `self` matches `full` (tolerating a `v1` classical record matching
    /// an upgraded `v2` device, while rejecting mismatched or half-populated PQ keys).
    #[must_use]
    pub fn matches_identity(&self, full: &Self) -> bool {
        self.same_classical(full)
            && self.pq_wrapping.is_some() == self.pq_signing.is_some()
            && self
                .pq_wrapping
                .as_ref()
                .is_none_or(|v| full.pq_wrapping.as_ref() == Some(v))
            && self
                .pq_signing
                .as_ref()
                .is_none_or(|v| full.pq_signing.as_ref() == Some(v))
    }

    /// # Errors
    /// Rejects partial, non-canonical, or mathematically invalid post-quantum keys.
    pub fn validate(&self) -> Result<()> {
        match (&self.pq_wrapping, &self.pq_signing) {
            (None, None) => Ok(()),
            (Some(ek), Some(vk)) => {
                let ek_bytes = pqc::decode_canonical_b64(
                    ek,
                    ML_KEM_768_EK_LEN,
                    "ML-KEM-768 encapsulation key",
                )?;
                pqc::parse_mlkem_ek(&ek_bytes)?;
                let vk_bytes =
                    pqc::decode_canonical_b64(vk, ML_DSA_65_VK_LEN, "ML-DSA-65 verifying key")?;
                let _ = pqc::parse_mldsa_vk(&vk_bytes)?;
                Ok(())
            }
            _ => Err(anyhow!("incomplete post-quantum device keys")),
        }
    }

    /// # Errors
    /// Requires valid post-quantum keys on this device.
    pub fn hybrid_fingerprint(&self) -> Result<String> {
        self.validate()?;
        let (ek_b64, vk_b64) = match (&self.pq_wrapping, &self.pq_signing) {
            (Some(ek), Some(vk)) => (ek.as_str(), vk.as_str()),
            _ => return Err(anyhow!("device has no post-quantum keys")),
        };
        let ek_bytes =
            pqc::decode_canonical_b64(ek_b64, ML_KEM_768_EK_LEN, "ML-KEM-768 encapsulation key")?;
        let vk_bytes =
            pqc::decode_canonical_b64(vk_b64, ML_DSA_65_VK_LEN, "ML-DSA-65 verifying key")?;
        let mut h = blake3::Hasher::new_derive_key("nexv/v2/device");
        h.update(&self.signing);
        h.update(&self.wrapping);
        h.update(&ek_bytes);
        h.update(&vk_bytes);
        Ok(h.finalize().to_hex().to_string())
    }

    /// Fingerprint displayed for interactive device verification (binds PQ keys when present).
    ///
    /// # Errors
    /// Rejects malformed post-quantum keys.
    pub fn pairing_fingerprint(&self) -> Result<String> {
        if self.has_pq() {
            self.hybrid_fingerprint()
        } else {
            self.validate()?;
            Ok(self.fingerprint())
        }
    }

    /// # Errors
    /// Rejects malformed keys, signatures and tampered messages.
    pub fn verify(&self, message: &[u8], signature: &str) -> Result<()> {
        let key = VerifyingKey::from_bytes(&self.signing)?;
        let sig = Signature::from_slice(&hex::decode(signature)?)?;
        key.verify_strict(message, &sig)
            .map_err(|_| anyhow!("device signature invalid"))
    }

    /// # Errors
    /// Rejects missing PQ verifying keys, malformed base64, invalid contexts, or invalid signatures.
    pub fn verify_pq(&self, domain: &[u8], message: &[u8], signature_b64: &str) -> Result<()> {
        let vk_b64 = self
            .pq_signing
            .as_deref()
            .context("device has no ML-DSA-65 verifying key")?;
        pqc::verify_mldsa(vk_b64, domain, message, signature_b64)
    }

    /// # Errors
    /// Fails on an invalid recipient, key, context or encapsulation failure.
    pub fn wrap(&self, key: &LockedBuffer, context: &[u8]) -> Result<WrappedKey> {
        let suite = if self.has_pq() {
            AlgSuite::V2X25519MlKem768Aes256Gcm
        } else {
            AlgSuite::V1X25519Aes256Gcm
        };
        self.wrap_with_suite(suite, key, context)
    }

    /// # Errors
    /// Wraps a 32-byte DEK using the requested `AlgSuite`, failing closed if keys are missing.
    pub fn wrap_with_suite(
        &self,
        suite: AlgSuite,
        key: &LockedBuffer,
        context: &[u8],
    ) -> Result<WrappedKey> {
        ensure!(
            key.expose().len() == KEY_SIZE && !context.is_empty(),
            "invalid wrap input"
        );
        match suite {
            AlgSuite::V1X25519Aes256Gcm => {
                let public = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&self.wrapping)?;
                let mut data = LockedBuffer::copy(key.expose())?;
                let (enc, tag) =
                    single_shot_seal_inout_detached::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
                        &OpModeS::Base,
                        &public,
                        WRAP_INFO,
                        data.expose_mut().into(),
                        context,
                    )?;
                Ok(WrappedKey {
                    alg_suite: AlgSuite::V1X25519Aes256Gcm,
                    encapsulation: enc.to_bytes().into(),
                    pq_encapsulation: None,
                    body: data.expose().try_into()?,
                    tag: tag.to_bytes().into(),
                })
            }
            AlgSuite::V2X25519MlKem768Aes256Gcm => pqc::wrap_v2(self, key, context),
        }
    }
}

/// The OS credential is the only persisted device seed. The signing and
/// wrapping keys have separate derivation domains and are never serialized.
pub struct Identity {
    signing: LockedBuffer,
    wrapping: LockedBuffer,
    pq_wrapping_seed: LockedBuffer,
    pq_signing_seed: LockedBuffer,
    public: PublicDevice,
}

impl Identity {
    /// # Errors
    /// Returns an error on invalid key size or failed allocation.
    pub fn from_seed(seed: &LockedBuffer) -> Result<Self> {
        ensure!(seed.expose().len() == KEY_SIZE, "invalid device seed");
        let hkdf = Hkdf::<Sha256>::new(Some(b"nexv/v1/device"), seed.expose());
        let mut signing = LockedBuffer::new(KEY_SIZE)?;
        let mut wrapping = LockedBuffer::new(KEY_SIZE)?;
        let mut pq_wrapping_seed = LockedBuffer::new(pqc::ML_KEM_768_SEED_LEN)?;
        let mut pq_signing_seed = LockedBuffer::new(pqc::ML_DSA_65_SEED_LEN)?;
        hkdf.expand(b"ed25519", signing.expose_mut())
            .map_err(|_| anyhow!("key derivation failed"))?;
        hkdf.expand(b"x25519", wrapping.expose_mut())
            .map_err(|_| anyhow!("key derivation failed"))?;
        hkdf.expand(b"ml-kem-768", pq_wrapping_seed.expose_mut())
            .map_err(|_| anyhow!("key derivation failed"))?;
        hkdf.expand(b"ml-dsa-65", pq_signing_seed.expose_mut())
            .map_err(|_| anyhow!("key derivation failed"))?;
        let (pq_wrapping, pq_signing) =
            pqc::derive_pq_public_keys(&pq_wrapping_seed, &pq_signing_seed)?;
        let public = PublicDevice {
            signing: SigningKey::from_bytes(signing.expose().try_into()?)
                .verifying_key()
                .to_bytes(),
            wrapping: X25519HkdfSha256::derive_keypair(wrapping.expose())
                .1
                .to_bytes()
                .into(),
            pq_wrapping: Some(pq_wrapping),
            pq_signing: Some(pq_signing),
        };
        Ok(Self {
            signing,
            wrapping,
            pq_wrapping_seed,
            pq_signing_seed,
            public,
        })
    }

    #[must_use]
    pub fn public(&self) -> PublicDevice {
        self.public.clone()
    }

    #[must_use]
    pub fn public_v1(&self) -> PublicDevice {
        self.public.classical_only()
    }

    /// # Errors
    /// Fails if the device key length is invalid.
    pub fn sign(&self, message: &[u8]) -> Result<String> {
        let key = SigningKey::from_bytes(self.signing.expose().try_into()?);
        Ok(hex::encode(key.sign(message).to_bytes()))
    }

    /// # Errors
    /// Signs `message` deterministically using ML-DSA-65 bound to domain context `domain`.
    pub fn sign_pq(&self, domain: &[u8], message: &[u8]) -> Result<String> {
        pqc::sign_mldsa(&self.pq_signing_seed, domain, message)
    }

    /// # Errors
    /// Rejects a key for another identity or context.
    pub fn unwrap_key(&self, wrapped: &WrappedKey, context: &[u8]) -> Result<LockedBuffer> {
        ensure!(!context.is_empty(), "missing wrap context");
        wrapped.validate()?;
        match wrapped.alg_suite {
            AlgSuite::V1X25519Aes256Gcm => {
                let private = X25519HkdfSha256::derive_keypair(self.wrapping.expose()).0;
                let enc =
                    <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&wrapped.encapsulation)?;
                let mut data = LockedBuffer::copy(&wrapped.body)?;
                single_shot_open_inout_detached::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
                    &OpModeR::Base,
                    &private,
                    &enc,
                    WRAP_INFO,
                    data.expose_mut().into(),
                    context,
                    &AeadTag::from_bytes(&wrapped.tag)?,
                )
                .map_err(|_| anyhow!("device key authentication failed"))?;
                Ok(data)
            }
            AlgSuite::V2X25519MlKem768Aes256Gcm => pqc::unwrap_v2(
                &self.wrapping,
                &self.pq_wrapping_seed,
                &self.public,
                wrapped,
                context,
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256_gcm_known_answer_and_tampering() -> Result<()> {
        let key = LockedBuffer::new(32)?;
        let mut block = [0; 16];
        let tag = cipher(&key)?
            .encrypt_in_place_detached(&Nonce::default(), &[], &mut block)
            .unwrap();
        assert_eq!(hex::encode(block), "cea7403d4d606b6e074ec5d3baf39d18");
        assert_eq!(hex::encode(tag), "d0d1c8a799996bf0265b98b5d48ab919");
        let mut blob = Sealed::seal(&key, b"dev", b"synthetic")?;
        assert_eq!(blob.open(&key, b"dev")?.expose(), b"synthetic");
        assert!(blob.open(&key, b"prod").is_err());
        blob.tag[0] ^= 1;
        assert!(blob.open(&key, b"dev").is_err());
        Ok(())
    }

    #[test]
    fn device_and_context_binding() -> Result<()> {
        let a = Identity::from_seed(&generate_key()?)?;
        let b = Identity::from_seed(&generate_key()?)?;
        let key = generate_key()?;
        let wrapped = a.public().wrap(&key, b"project")?;
        assert_eq!(wrapped.alg_suite, AlgSuite::V2X25519MlKem768Aes256Gcm);
        assert_eq!(a.unwrap_key(&wrapped, b"project")?.expose(), key.expose());
        assert!(a.unwrap_key(&wrapped, b"other").is_err());
        assert!(b.unwrap_key(&wrapped, b"project").is_err());
        let wrapped_v1 = a.public_v1().wrap(&key, b"project")?;
        assert_eq!(wrapped_v1.alg_suite, AlgSuite::V1X25519Aes256Gcm);
        assert_eq!(
            a.unwrap_key(&wrapped_v1, b"project")?.expose(),
            key.expose()
        );
        let signature = a.sign(b"event")?;
        a.public().verify(b"event", &signature)?;
        assert!(b.public().verify(b"event", &signature).is_err());
        assert!(a.public().verify(b"changed", &signature).is_err());
        let pq_sig = a.sign_pq(b"nexv/v2/test", b"event")?;
        a.public().verify_pq(b"nexv/v2/test", b"event", &pq_sig)?;
        assert!(
            a.public()
                .verify_pq(b"nexv/v2/other", b"event", &pq_sig)
                .is_err()
        );
        assert!(
            b.public()
                .verify_pq(b"nexv/v2/test", b"event", &pq_sig)
                .is_err()
        );
        assert_eq!(a.public().fingerprint(), a.public_v1().fingerprint());
        assert_ne!(a.public().pairing_fingerprint()?, a.public().fingerprint());
        assert!(a.public_v1().matches_identity(&a.public()));
        Ok(())
    }
}
