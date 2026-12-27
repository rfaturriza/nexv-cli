use crate::{KEY_SIZE, LockedBuffer, PublicDevice, WrappedKey, cipher};
use aes_gcm::{Nonce, Tag, aead::AeadInPlace};
use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use hkdf::Hkdf;
use hpke::{Deserializable, Kem, Serializable, kem::X25519HkdfSha256};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, Keypair, MlDsa65, Seed as MlDsaSeed,
    Signature as MlDsaSig, SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::{
    Ciphertext as MlKemCiphertext, Decapsulate, DecapsulationKey, Encapsulate, EncapsulationKey,
    KeyExport as _, MlKem768, Seed as MlKemSeed,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

pub const ML_KEM_768_EK_LEN: usize = 1184;
pub const ML_KEM_768_CT_LEN: usize = 1088;
pub const ML_KEM_768_SEED_LEN: usize = 64;
pub const ML_DSA_65_VK_LEN: usize = 1952;
pub const ML_DSA_65_SIG_LEN: usize = 3309;
pub const ML_DSA_65_SEED_LEN: usize = 32;

const V2_DEK_SALT: &[u8] = b"nexv/v2/pq-hybrid-dek";

/// Versioned cryptographic suite identifier for DEK key-wrapping envelopes and vault snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum AlgSuite {
    #[serde(rename = "v1")]
    V1X25519Aes256Gcm = 1,
    #[serde(rename = "v2-pq-hybrid")]
    V2X25519MlKem768Aes256Gcm = 2,
}

impl AlgSuite {
    /// Legacy classical X25519-only envelope suite (`v1`).
    #[must_use]
    pub const fn v1() -> Self {
        Self::V1X25519Aes256Gcm
    }

    /// Hybrid post-quantum X25519 + ML-KEM-768 suite (`v2-pq-hybrid`).
    #[must_use]
    pub const fn v2() -> Self {
        Self::V2X25519MlKem768Aes256Gcm
    }

    /// Returns `true` when this suite is the legacy classical `v1` format.
    #[must_use]
    pub const fn is_v1(&self) -> bool {
        matches!(self, Self::V1X25519Aes256Gcm)
    }

    /// Numeric identifier stored in `SQLite` and binary transcripts.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// # Errors
    /// Rejects unrecognized algorithm suite identifiers.
    pub fn from_u8(raw: u8) -> Result<Self> {
        match raw {
            1 => Ok(Self::V1X25519Aes256Gcm),
            2 => Ok(Self::V2X25519MlKem768Aes256Gcm),
            _ => Err(anyhow!("unsupported algorithm suite v{raw}")),
        }
    }
}

impl fmt::Display for AlgSuite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V1X25519Aes256Gcm => f.write_str("v1"),
            Self::V2X25519MlKem768Aes256Gcm => f.write_str("v2-pq-hybrid"),
        }
    }
}

pub(crate) fn decode_canonical_b64(
    encoded: &str,
    expected_len: usize,
    label: &str,
) -> Result<Vec<u8>> {
    let bytes = STANDARD
        .decode(encoded)
        .with_context(|| format!("invalid base64 for {label}"))?;
    ensure!(
        bytes.len() == expected_len && STANDARD.encode(&bytes) == encoded,
        "malformed {label} encoding"
    );
    Ok(bytes)
}

pub(crate) fn parse_mlkem_ek(bytes: &[u8]) -> Result<EncapsulationKey<MlKem768>> {
    let arr = ml_kem::Key::<EncapsulationKey<MlKem768>>::try_from(bytes)
        .map_err(|_| anyhow!("invalid ML-KEM-768 encapsulation key size"))?;
    EncapsulationKey::<MlKem768>::new(&arr)
        .map_err(|_| anyhow!("invalid ML-KEM-768 encapsulation key"))
}

pub(crate) fn parse_mldsa_vk(bytes: &[u8]) -> Result<MlDsaVerifyingKey<MlDsa65>> {
    let enc = EncodedVerifyingKey::<MlDsa65>::try_from(bytes)
        .map_err(|_| anyhow!("invalid ML-DSA-65 verifying key size"))?;
    Ok(MlDsaVerifyingKey::<MlDsa65>::decode(&enc))
}

pub(crate) fn derive_pq_public_keys(
    mlkem_seed: &LockedBuffer,
    mldsa_seed: &LockedBuffer,
) -> Result<(String, String)> {
    ensure!(
        mlkem_seed.expose().len() == ML_KEM_768_SEED_LEN,
        "invalid ML-KEM-768 seed length"
    );
    ensure!(
        mldsa_seed.expose().len() == ML_DSA_65_SEED_LEN,
        "invalid ML-DSA-65 seed length"
    );
    let ek_b64 = {
        let mut raw_seed = Zeroizing::new(
            MlKemSeed::try_from(mlkem_seed.expose())
                .map_err(|_| anyhow!("invalid ML-KEM-768 seed"))?,
        );
        let dk = DecapsulationKey::<MlKem768>::from_seed(*raw_seed);
        raw_seed.zeroize();
        STANDARD.encode(dk.encapsulation_key().to_bytes().as_slice())
    };
    let vk_b64 = {
        let mut raw_seed = Zeroizing::new(
            MlDsaSeed::try_from(mldsa_seed.expose())
                .map_err(|_| anyhow!("invalid ML-DSA-65 seed"))?,
        );
        let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&raw_seed);
        raw_seed.zeroize();
        STANDARD.encode(sk.verifying_key().encode().as_slice())
    };
    Ok((ek_b64, vk_b64))
}

pub(crate) fn sign_mldsa(
    mldsa_seed: &LockedBuffer,
    domain: &[u8],
    message: &[u8],
) -> Result<String> {
    ensure!(
        domain.len() <= 255,
        "ML-DSA-65 domain context exceeds 255 bytes"
    );
    ensure!(
        mldsa_seed.expose().len() == ML_DSA_65_SEED_LEN,
        "invalid ML-DSA-65 seed length"
    );
    let mut raw_seed = Zeroizing::new(
        MlDsaSeed::try_from(mldsa_seed.expose()).map_err(|_| anyhow!("invalid ML-DSA-65 seed"))?,
    );
    let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&raw_seed);
    raw_seed.zeroize();
    let sig = sk
        .expanded_key()
        .sign_deterministic(message, domain)
        .map_err(|_| anyhow!("ML-DSA-65 signing failed"))?;
    Ok(STANDARD.encode(sig.encode().as_slice()))
}

pub(crate) fn verify_mldsa(
    vk_b64: &str,
    domain: &[u8],
    message: &[u8],
    signature_b64: &str,
) -> Result<()> {
    ensure!(
        domain.len() <= 255,
        "ML-DSA-65 domain context exceeds 255 bytes"
    );
    let vk_bytes = decode_canonical_b64(vk_b64, ML_DSA_65_VK_LEN, "ML-DSA-65 verifying key")?;
    let sig_bytes = decode_canonical_b64(signature_b64, ML_DSA_65_SIG_LEN, "ML-DSA-65 signature")?;
    let vk = parse_mldsa_vk(&vk_bytes)?;
    let enc_sig = EncodedSignature::<MlDsa65>::try_from(sig_bytes.as_slice())
        .map_err(|_| anyhow!("invalid ML-DSA-65 signature length"))?;
    let sig = MlDsaSig::<MlDsa65>::decode(&enc_sig)
        .ok_or_else(|| anyhow!("malformed ML-DSA-65 signature"))?;
    ensure!(
        vk.verify_with_context(message, domain, &sig),
        "ML-DSA-65 signature invalid"
    );
    Ok(())
}

fn v2_transcript(
    ct_x25519: &[u8; 32],
    ct_mlkem768: &[u8],
    pk_x25519: &[u8; 32],
    pk_mlkem768: &[u8],
    context: &[u8],
) -> Result<[u8; 32]> {
    let mut h = blake3::Hasher::new_derive_key("nexv/v2/pq-hybrid-transcript");
    h.update(&[AlgSuite::V2X25519MlKem768Aes256Gcm.as_u8()]);
    for part in [
        ct_x25519.as_slice(),
        ct_mlkem768,
        pk_x25519.as_slice(),
        pk_mlkem768,
        context,
    ] {
        h.update(&u64::try_from(part.len())?.to_be_bytes());
        h.update(part);
    }
    Ok(*h.finalize().as_bytes())
}

/// Derives the 32-byte AES-256-GCM key-encryption key (KEK) and 12-byte nonce
/// from the hybrid X25519 + ML-KEM-768 shared secrets bound to the full KEM
/// transcript.
///
/// # Single-Shot Invariant
/// Like HPKE (RFC 9180), the deterministic 12-byte nonce derived here is only
/// safe when this `(kek, nonce)` pair wraps **at most one** DEK per fresh
/// hybrid KEM encapsulation (`wrap_v2`). Never reuse `combine_hybrid_okm`
/// across multiple `encrypt_in_place_detached` invocations.
fn combine_hybrid_okm(
    ss_x25519: &[u8],
    ss_mlkem768: &[u8],
    transcript: &[u8; 32],
) -> Result<(LockedBuffer, [u8; 12])> {
    ensure!(
        ss_x25519.len() == KEY_SIZE && ss_mlkem768.len() == KEY_SIZE,
        "invalid hybrid shared secret length"
    );
    let mut ikm = LockedBuffer::new(KEY_SIZE * 2)?;
    ikm.expose_mut()[..KEY_SIZE].copy_from_slice(ss_x25519);
    ikm.expose_mut()[KEY_SIZE..].copy_from_slice(ss_mlkem768);
    let hkdf = Hkdf::<Sha256>::new(Some(V2_DEK_SALT), ikm.expose());
    let mut okm = LockedBuffer::new(KEY_SIZE + 12)?;
    hkdf.expand(transcript, okm.expose_mut())
        .map_err(|_| anyhow!("hybrid key derivation failed"))?;
    let kek = LockedBuffer::copy(&okm.expose()[..KEY_SIZE])?;
    let mut nonce = [0_u8; 12];
    nonce.copy_from_slice(&okm.expose()[KEY_SIZE..]);
    Ok((kek, nonce))
}

pub(crate) fn wrap_v2(
    recipient: &PublicDevice,
    key: &LockedBuffer,
    context: &[u8],
) -> Result<WrappedKey> {
    recipient.validate()?;
    let ek_b64 = recipient
        .pq_wrapping
        .as_deref()
        .context("recipient lacks ML-KEM-768 encapsulation key")?;
    let ek_bytes = decode_canonical_b64(ek_b64, ML_KEM_768_EK_LEN, "ML-KEM-768 encapsulation key")?;
    let ek = parse_mlkem_ek(&ek_bytes)?;

    let pk_x25519 = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(&recipient.wrapping)?;
    let (ss_x25519, enc_x25519) = X25519HkdfSha256::encap(&pk_x25519, None)
        .map_err(|_| anyhow!("X25519 encapsulation failed"))?;
    let (ct_mlkem, ss_mlkem_raw) = ek.encapsulate();
    let ss_mlkem = Zeroizing::new(ss_mlkem_raw);

    let enc_x25519_bytes: [u8; 32] = enc_x25519.to_bytes().into();
    let ct_mlkem_bytes = ct_mlkem.as_slice();
    let transcript = v2_transcript(
        &enc_x25519_bytes,
        ct_mlkem_bytes,
        &recipient.wrapping,
        &ek_bytes,
        context,
    )?;

    let (kek, mut nonce) = combine_hybrid_okm(&ss_x25519.0, ss_mlkem.as_slice(), &transcript)?;
    let mut body = LockedBuffer::copy(key.expose())?;
    let tag = cipher(&kek)?
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &transcript, body.expose_mut())
        .map_err(|_| anyhow!("hybrid wrap encryption failed"))?;
    nonce.zeroize();

    Ok(WrappedKey {
        alg_suite: AlgSuite::V2X25519MlKem768Aes256Gcm,
        encapsulation: enc_x25519_bytes,
        pq_encapsulation: Some(STANDARD.encode(ct_mlkem_bytes)),
        body: body.expose().try_into()?,
        tag: tag.into(),
    })
}

pub(crate) fn unwrap_v2(
    x25519_seed: &LockedBuffer,
    mlkem_seed: &LockedBuffer,
    public: &PublicDevice,
    wrapped: &WrappedKey,
    context: &[u8],
) -> Result<LockedBuffer> {
    wrapped.validate()?;
    public.validate()?;
    let ct_b64 = wrapped
        .pq_encapsulation
        .as_deref()
        .context("missing ML-KEM-768 ciphertext")?;
    let ct_bytes = decode_canonical_b64(ct_b64, ML_KEM_768_CT_LEN, "ML-KEM-768 ciphertext")?;
    let ct_mlkem = MlKemCiphertext::<MlKem768>::try_from(ct_bytes.as_slice())
        .map_err(|_| anyhow!("invalid ML-KEM-768 ciphertext"))?;
    let ek_b64 = public
        .pq_wrapping
        .as_deref()
        .context("identity lacks ML-KEM-768 encapsulation key")?;
    let ek_bytes = decode_canonical_b64(ek_b64, ML_KEM_768_EK_LEN, "ML-KEM-768 encapsulation key")?;

    let transcript = v2_transcript(
        &wrapped.encapsulation,
        &ct_bytes,
        &public.wrapping,
        &ek_bytes,
        context,
    )?;

    let ss_mlkem = {
        let mut raw_seed = Zeroizing::new(
            MlKemSeed::try_from(mlkem_seed.expose())
                .map_err(|_| anyhow!("invalid ML-KEM-768 seed"))?,
        );
        let dk = DecapsulationKey::<MlKem768>::from_seed(*raw_seed);
        raw_seed.zeroize();
        Zeroizing::new(dk.decapsulate(&ct_mlkem))
    };

    let private = X25519HkdfSha256::derive_keypair(x25519_seed.expose()).0;
    let enc_x25519 = <X25519HkdfSha256 as Kem>::EncappedKey::from_bytes(&wrapped.encapsulation)?;
    let ss_x25519 = X25519HkdfSha256::decap(&private, None, &enc_x25519)
        .map_err(|_| anyhow!("device key authentication failed"))?;

    let (kek, mut nonce) = combine_hybrid_okm(&ss_x25519.0, ss_mlkem.as_slice(), &transcript)?;
    let mut body = LockedBuffer::copy(&wrapped.body)?;
    let res = cipher(&kek)?.decrypt_in_place_detached(
        Nonce::from_slice(&nonce),
        &transcript,
        body.expose_mut(),
        Tag::from_slice(&wrapped.tag),
    );
    nonce.zeroize();
    res.map_err(|_| anyhow!("device key authentication failed"))?;
    Ok(body)
}
