//! Device identities, authenticated item encryption and recovery primitives.
mod memory;
pub use memory::{LockedBuffer, harden_process};

use aes_gcm::{Aes256Gcm, KeyInit, Nonce, Tag, aead::AeadInPlace};
use anyhow::{Result, anyhow, ensure};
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

fn cipher(key: &LockedBuffer) -> Result<Aes256Gcm> {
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

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct PublicDevice {
    pub signing: [u8; 32],
    pub wrapping: [u8; 32],
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct WrappedKey {
    encapsulation: [u8; 32],
    body: [u8; KEY_SIZE],
    tag: [u8; 16],
}

impl PublicDevice {
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let mut h = blake3::Hasher::new_derive_key("nexv/v1/device");
        h.update(&self.signing);
        h.update(&self.wrapping);
        h.finalize().to_hex().to_string()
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
    /// Fails on an invalid recipient, key, context or encapsulation failure.
    pub fn wrap(&self, key: &LockedBuffer, context: &[u8]) -> Result<WrappedKey> {
        ensure!(
            key.expose().len() == KEY_SIZE && !context.is_empty(),
            "invalid wrap input"
        );
        let public = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&self.wrapping)?;
        let mut data = LockedBuffer::copy(key.expose())?;
        let (enc, tag) = single_shot_seal_inout_detached::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
            &OpModeS::Base,
            &public,
            WRAP_INFO,
            data.expose_mut().into(),
            context,
        )?;
        Ok(WrappedKey {
            encapsulation: enc.to_bytes().into(),
            body: data.expose().try_into()?,
            tag: tag.to_bytes().into(),
        })
    }
}

/// The OS credential is the only persisted device seed. The signing and
/// wrapping keys have separate derivation domains and are never serialized.
pub struct Identity {
    signing: LockedBuffer,
    wrapping: LockedBuffer,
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
        hkdf.expand(b"ed25519", signing.expose_mut())
            .map_err(|_| anyhow!("key derivation failed"))?;
        hkdf.expand(b"x25519", wrapping.expose_mut())
            .map_err(|_| anyhow!("key derivation failed"))?;
        let public = PublicDevice {
            signing: SigningKey::from_bytes(signing.expose().try_into()?)
                .verifying_key()
                .to_bytes(),
            wrapping: X25519HkdfSha256::derive_keypair(wrapping.expose())
                .1
                .to_bytes()
                .into(),
        };
        Ok(Self {
            signing,
            wrapping,
            public,
        })
    }

    #[must_use]
    pub fn public(&self) -> PublicDevice {
        self.public
    }

    /// # Errors
    /// Fails if the device key length is invalid.
    pub fn sign(&self, message: &[u8]) -> Result<String> {
        let key = SigningKey::from_bytes(self.signing.expose().try_into()?);
        Ok(hex::encode(key.sign(message).to_bytes()))
    }

    /// # Errors
    /// Rejects a key for another identity or context.
    pub fn unwrap_key(&self, wrapped: &WrappedKey, context: &[u8]) -> Result<LockedBuffer> {
        ensure!(!context.is_empty(), "missing wrap context");
        let private = X25519HkdfSha256::derive_keypair(self.wrapping.expose()).0;
        let enc = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&wrapped.encapsulation)?;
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
        assert_eq!(a.unwrap_key(&wrapped, b"project")?.expose(), key.expose());
        assert!(a.unwrap_key(&wrapped, b"other").is_err());
        assert!(b.unwrap_key(&wrapped, b"project").is_err());
        let signature = a.sign(b"event")?;
        a.public().verify(b"event", &signature)?;
        assert!(b.public().verify(b"event", &signature).is_err());
        assert!(a.public().verify(b"changed", &signature).is_err());
        Ok(())
    }
}
