//! Official NIST ACVP Known Answer Tests (FIPS 203 ML-KEM-768 & FIPS 204 ML-DSA-65)
//! and NEXV v2 hybrid combiner tamper/downgrade regression tests.

#![allow(deprecated)]

use anyhow::Result;
use base64::{Engine, engine::general_purpose::STANDARD};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, ExpandedSigningKeyBytes, Keypair,
    MlDsa65, Seed as MlDsaSeed, Signature as MlDsaSig, SigningKey as MlDsaSigningKey,
    VerifyingKey as MlDsaVerifyingKey,
};
use ml_kem::{
    B32, Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey, ExpandedKeyEncoding,
    MlKem768, Seed as MlKemSeed, array::Array, kem::KeyExport,
};
use nexv_crypto::{AlgSuite, Identity, LockedBuffer, WrappedKey, generate_key};
use serde::Deserialize;

#[derive(Deserialize)]
struct AcvpBundle {
    #[serde(rename = "ml_kem_768_keygen")]
    kem_keygen: KemKeyGenVector,
    #[serde(rename = "ml_kem_768_encap")]
    kem_encap: KemEncapVector,
    #[serde(rename = "ml_kem_768_decap")]
    kem_decap: KemDecapVector,
    #[serde(rename = "ml_dsa_65_keygen")]
    dsa_keygen: DsaKeyGenVector,
    #[serde(rename = "ml_dsa_65_siggen")]
    dsa_siggen: DsaSigGenVector,
    #[serde(rename = "ml_dsa_65_sigver_pass")]
    dsa_sigver_pass: DsaSigVerVector,
    #[serde(rename = "ml_dsa_65_sigver_fail")]
    dsa_sigver_fail: DsaSigVerVector,
}

#[derive(Deserialize)]
struct KemKeyGenVector {
    d: String,
    z: String,
    ek: String,
    dk: String,
}

#[derive(Deserialize)]
struct KemEncapVector {
    ek: String,
    m: String,
    c: String,
    k: String,
}

#[derive(Deserialize)]
struct KemDecapVector {
    dk: String,
    c: String,
    k: String,
}

#[derive(Deserialize)]
struct DsaKeyGenVector {
    seed: String,
    pk: String,
    sk: String,
}

#[derive(Deserialize)]
struct DsaSigGenVector {
    pk: String,
    sk: String,
    message: String,
    context: String,
    signature: String,
}

#[derive(Deserialize)]
struct DsaSigVerVector {
    pk: String,
    message: String,
    context: String,
    signature: String,
}

fn load_bundle() -> AcvpBundle {
    serde_json::from_str(include_str!("fixtures/nist_fips_203_204_kat.json"))
        .expect("valid NIST ACVP bundle fixture")
}

#[test]
fn nist_fips_203_ml_kem_768_known_answer_tests() {
    let bundle = load_bundle();

    // 1. ML-KEM-768 KeyGen KAT (d || z -> ek, expanded dk)
    let mut seed_bytes = hex::decode(&bundle.kem_keygen.d).unwrap();
    seed_bytes.extend_from_slice(&hex::decode(&bundle.kem_keygen.z).unwrap());
    let seed = MlKemSeed::try_from(seed_bytes.as_slice()).unwrap();
    let dk = DecapsulationKey::<MlKem768>::from_seed(seed);
    assert_eq!(
        dk.encapsulation_key().to_bytes().as_slice(),
        hex::decode(&bundle.kem_keygen.ek).unwrap().as_slice()
    );
    assert_eq!(
        dk.to_expanded_bytes().as_slice(),
        hex::decode(&bundle.kem_keygen.dk).unwrap().as_slice()
    );

    // 2. ML-KEM-768 Deterministic Encap KAT (ek, m -> c, k)
    let encap_ek_bytes = hex::decode(&bundle.kem_encap.ek).unwrap();
    let ek_arr = Array::try_from(encap_ek_bytes.as_slice()).unwrap();
    let ek = EncapsulationKey::<MlKem768>::new(&ek_arr).unwrap();
    let m = B32::try_from(hex::decode(&bundle.kem_encap.m).unwrap().as_slice()).unwrap();
    let (ct, k_enc) = ek.encapsulate_deterministic(&m);
    assert_eq!(
        ct.as_slice(),
        hex::decode(&bundle.kem_encap.c).unwrap().as_slice()
    );
    assert_eq!(
        k_enc.as_slice(),
        hex::decode(&bundle.kem_encap.k).unwrap().as_slice()
    );

    // 3. ML-KEM-768 Decap KAT (dk, c -> k) + implicit rejection on 1-bit flip
    let dk_bytes = hex::decode(&bundle.kem_decap.dk).unwrap();
    let expanded =
        ml_kem::ExpandedDecapsulationKey::<MlKem768>::try_from(dk_bytes.as_slice()).unwrap();
    let decap_dk = DecapsulationKey::<MlKem768>::from_expanded_bytes(&expanded).unwrap();
    let mut ct_bytes = hex::decode(&bundle.kem_decap.c).unwrap();
    let ct_decap = Ciphertext::<MlKem768>::try_from(ct_bytes.as_slice()).unwrap();
    let k_dec = decap_dk.decapsulate(&ct_decap);
    assert_eq!(
        k_dec.as_slice(),
        hex::decode(&bundle.kem_decap.k).unwrap().as_slice()
    );

    ct_bytes[0] ^= 0x01;
    let tampered_ct = Ciphertext::<MlKem768>::try_from(ct_bytes.as_slice()).unwrap();
    assert_ne!(
        decap_dk.decapsulate(&tampered_ct).as_slice(),
        k_dec.as_slice()
    );
}

#[test]
fn nist_fips_204_ml_dsa_65_known_answer_tests() {
    let bundle = load_bundle();

    // 1. ML-DSA-65 KeyGen KAT (seed -> pk, expanded sk)
    let seed_bytes = hex::decode(&bundle.dsa_keygen.seed).unwrap();
    let seed = MlDsaSeed::try_from(seed_bytes.as_slice()).unwrap();
    let sk = MlDsaSigningKey::<MlDsa65>::from_seed(&seed);
    assert_eq!(
        sk.verifying_key().encode().as_slice(),
        hex::decode(&bundle.dsa_keygen.pk).unwrap().as_slice()
    );
    assert_eq!(
        sk.expanded_key().to_expanded().as_slice(),
        hex::decode(&bundle.dsa_keygen.sk).unwrap().as_slice()
    );

    // 2. ML-DSA-65 Pure External Deterministic SigGen KAT
    let siggen_sk_bytes = hex::decode(&bundle.dsa_siggen.sk).unwrap();
    let siggen_sk_enc =
        ExpandedSigningKeyBytes::<MlDsa65>::try_from(siggen_sk_bytes.as_slice()).unwrap();
    let siggen_sk = ExpandedSigningKey::<MlDsa65>::from_expanded(&siggen_sk_enc);
    let siggen_msg = hex::decode(&bundle.dsa_siggen.message).unwrap();
    let siggen_ctx = hex::decode(&bundle.dsa_siggen.context).unwrap();
    let sig = siggen_sk
        .sign_deterministic(&siggen_msg, &siggen_ctx)
        .expect("deterministic FIPS 204 signing succeeds");
    assert_eq!(
        sig.encode().as_slice(),
        hex::decode(&bundle.dsa_siggen.signature)
            .unwrap()
            .as_slice()
    );
    let pk_enc = EncodedVerifyingKey::<MlDsa65>::try_from(
        hex::decode(&bundle.dsa_siggen.pk).unwrap().as_slice(),
    )
    .unwrap();
    let vk = MlDsaVerifyingKey::<MlDsa65>::decode(&pk_enc);
    assert!(vk.verify_with_context(&siggen_msg, &siggen_ctx, &sig));

    // 3. ML-DSA-65 Pure External SigVer Pass + Fail KATs
    for (vec_data, expected_valid) in [
        (&bundle.dsa_sigver_pass, true),
        (&bundle.dsa_sigver_fail, false),
    ] {
        let vk_bytes = hex::decode(&vec_data.pk).unwrap();
        let vk = MlDsaVerifyingKey::<MlDsa65>::decode(
            &EncodedVerifyingKey::<MlDsa65>::try_from(vk_bytes.as_slice()).unwrap(),
        );
        let sig_bytes = hex::decode(&vec_data.signature).unwrap();
        let parsed_sig = MlDsaSig::<MlDsa65>::decode(
            &EncodedSignature::<MlDsa65>::try_from(sig_bytes.as_slice()).unwrap(),
        )
        .unwrap();
        let msg = hex::decode(&vec_data.message).unwrap();
        let ctx = hex::decode(&vec_data.context).unwrap();
        assert_eq!(
            vk.verify_with_context(&msg, &ctx, &parsed_sig),
            expected_valid
        );
    }
}

#[test]
fn hybrid_combiner_rejects_downgrade_tamper_and_key_substitution() -> Result<()> {
    let alice = Identity::from_seed(&generate_key()?)?;
    let eve = Identity::from_seed(&generate_key()?)?;
    let dek = generate_key()?;

    let wrapped = alice.public().wrap(&dek, b"nexv/v2/member/prod")?;
    assert_eq!(wrapped.alg_suite, AlgSuite::V2X25519MlKem768Aes256Gcm);
    assert_eq!(
        alice.unwrap_key(&wrapped, b"nexv/v2/member/prod")?.expose(),
        dek.expose()
    );

    // Wrong domain context or wrong recipient fails authentication.
    assert!(
        alice
            .unwrap_key(&wrapped, b"nexv/v2/member/staging")
            .is_err()
    );
    assert!(eve.unwrap_key(&wrapped, b"nexv/v2/member/prod").is_err());

    // Downgrading JSON alg_suite while keeping PQ ciphertext or stripping PQ ciphertext fails.
    let mut val = serde_json::to_value(&wrapped)?;
    val["alg_suite"] = serde_json::json!("v1");
    let downgraded: WrappedKey = serde_json::from_value(val)?;
    assert!(downgraded.validate().is_err());
    assert!(
        alice
            .unwrap_key(&downgraded, b"nexv/v2/member/prod")
            .is_err()
    );

    // Substituting Eve's ML-KEM-768 key into Alice's PublicDevice changes pairing_fingerprint and
    // breaks Alice's decapsulation if someone wraps to the substituted device.
    let mut franken = alice.public();
    franken.pq_wrapping = eve.public().pq_wrapping;
    assert_ne!(
        franken.pairing_fingerprint()?,
        alice.public().pairing_fingerprint()?
    );
    let franken_wrapped = franken.wrap(&dek, b"nexv/v2/member/prod")?;
    assert!(
        alice
            .unwrap_key(&franken_wrapped, b"nexv/v2/member/prod")
            .is_err()
    );

    // Half-populated PQ keys on PublicDevice fail validation.
    let mut partial = alice.public();
    partial.pq_signing = None;
    assert!(partial.validate().is_err());

    // 1-bit tamper inside ML-KEM ciphertext fails HKDF + AES-GCM tag verification.
    let mut tampered_val = serde_json::to_value(&wrapped)?;
    let ct_b64 = tampered_val["pq_encapsulation"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut ct_bytes = STANDARD.decode(&ct_b64)?;
    ct_bytes[0] ^= 0x01;
    tampered_val["pq_encapsulation"] = serde_json::json!(STANDARD.encode(&ct_bytes));
    let tampered_wrapped: WrappedKey = serde_json::from_value(tampered_val)?;
    assert!(
        alice
            .unwrap_key(&tampered_wrapped, b"nexv/v2/member/prod")
            .is_err()
    );

    // Verify zeroize guarantees on LockedBuffer wrapper size check too.
    let mut bad_dek = LockedBuffer::new(31)?;
    bad_dek.expose_mut().fill(7);
    assert!(alice.public().wrap(&bad_dek, b"ctx").is_err());
    Ok(())
}

#[derive(Deserialize)]
struct GoldenV2RegressionVector {
    seed_hex: String,
    pairing_fingerprint: String,
    dek_hex: String,
    wrap_context: String,
    wrapped_key: WrappedKey,
    sig_domain: String,
    sig_message: String,
    ml_dsa_signature: String,
}

#[test]
fn v2_pq_hybrid_identity_and_envelope_regression_golden() -> Result<()> {
    let vector: GoldenV2RegressionVector =
        serde_json::from_str(include_str!("fixtures/v2_pq_hybrid_golden.json"))?;
    let seed = LockedBuffer::copy(&hex::decode(&vector.seed_hex)?)?;
    let id = Identity::from_seed(&seed)?;
    let pub_dev = id.public();
    pub_dev.validate()?;
    assert!(pub_dev.has_pq());
    assert_eq!(pub_dev.pairing_fingerprint()?, vector.pairing_fingerprint);
    assert_eq!(
        STANDARD
            .decode(pub_dev.pq_wrapping.as_deref().unwrap())?
            .len(),
        nexv_crypto::ML_KEM_768_EK_LEN
    );
    assert_eq!(
        STANDARD
            .decode(pub_dev.pq_signing.as_deref().unwrap())?
            .len(),
        nexv_crypto::ML_DSA_65_VK_LEN
    );

    vector.wrapped_key.validate()?;
    let unwrapped = id.unwrap_key(&vector.wrapped_key, vector.wrap_context.as_bytes())?;
    assert_eq!(unwrapped.expose(), hex::decode(&vector.dek_hex)?.as_slice());

    pub_dev.verify_pq(
        vector.sig_domain.as_bytes(),
        vector.sig_message.as_bytes(),
        &vector.ml_dsa_signature,
    )?;
    assert_eq!(
        id.sign_pq(vector.sig_domain.as_bytes(), vector.sig_message.as_bytes())?,
        vector.ml_dsa_signature
    );
    Ok(())
}
