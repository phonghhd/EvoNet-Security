//! Strictly Verify-Only Post-Quantum Hybrid (`pqc-hybrid-v4`) & `ed25519-v3` Signature Verifier.
//!
//! Bit-for-bit interoperable with:
//! - Python `vietnamese_ai.crypto.pqc`, `evonet_studio_enterprise.license`, and `evonet_security`
//! - Cloudflare Workers / Portal `src/crypto/pqc.ts` (`@noble/post-quantum` + WebCrypto)
//! - Rust `evonet-desktop/crates/evonet-core/src/pqc.rs`
//!
//! SECURITY INVARIANT:
//! Production builds of this module contain **ZERO private keys** and **ZERO signing functions**.
//! All signing helpers exist exclusively under `#[cfg(test)]` for unit & regression testing.

use crate::{SecError, ED25519_V3_SCHEME, PQC_HYBRID_SCHEME};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signature as EdSignature, VerifyingKey as EdVerifyingKey};
use fips204::{
    ml_dsa_65,
    traits::{SerDes as DsaSerDes, Verifier as DsaVerifier},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const ED25519_LICENSE_DOMAIN: &[u8] = b"evonet-license-ed25519-v3:";
pub const PQC_LICENSE_DOMAIN: &[u8] = b"evonet-license-pqc-hybrid-v4:";
pub const PQC_CRL_DOMAIN: &[u8] = b"evonet-crl-pqc-hybrid-v4:";
pub const PQC_ARTIFACT_DOMAIN: &[u8] = b"evonet-artifact-pqc-hybrid-v4:";
pub const PQC_POI_DOMAIN: &[u8] = b"evonet-poi-pqc-hybrid-v4:";

pub const MLDSA65_PUBLIC_KEY_BYTES: usize = 1952;
pub const MLDSA65_SIGNATURE_BYTES: usize = 3309;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcHybridSignatureBlock {
    pub ed25519_sig: String,
    pub ed25519_pub: String,
    pub mldsa65_sig: String,
    pub mldsa65_pub: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcHybridEnvelope {
    pub version: u32,
    pub scheme: String,
    #[serde(default)]
    pub algorithms: Vec<String>,
    pub envelope_type: String,
    pub payload: serde_json::Value,
    pub signature: PqcHybridSignatureBlock,
}

/// Constant-time byte slice equality (never short-circuits on content bytes).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Canonical JSON serialization with recursively sorted object keys and no extra whitespace,
/// bit-for-bit identical to Python `json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=False)`
/// and Portal JS `canonicalJson(...)`.
pub fn canonical_json_string(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null
        | serde_json::Value::Bool(_)
        | serde_json::Value::Number(_)
        | serde_json::Value::String(_) => {
            serde_json::to_string(value).unwrap_or_else(|_| "null".to_string())
        }
        serde_json::Value::Array(arr) => {
            let parts: Vec<String> = arr.iter().map(canonical_json_string).collect();
            format!("[{}]", parts.join(","))
        }
        serde_json::Value::Object(map) => {
            let sorted: BTreeMap<&String, &serde_json::Value> = map.iter().collect();
            let parts: Vec<String> = sorted
                .into_iter()
                .map(|(k, v)| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).unwrap_or_else(|_| "\"\"".to_string()),
                        canonical_json_string(v)
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

/// Resolve domain separation prefix for `pqc-hybrid-v4` envelope types.
pub fn domain_prefix(envelope_type: &str) -> Result<&'static [u8], SecError> {
    match envelope_type {
        "license" => Ok(PQC_LICENSE_DOMAIN),
        "crl" => Ok(PQC_CRL_DOMAIN),
        "artifact" => Ok(PQC_ARTIFACT_DOMAIN),
        "poi" => Ok(PQC_POI_DOMAIN),
        other => Err(SecError::Verification(format!(
            "Unsupported PQC envelope_type '{}'",
            other
        ))),
    }
}

/// Build the exact domain-separated signing message `domain_prefix(envelope_type) || canonical_json(payload)`.
pub fn build_pqc_signing_message(
    payload: &serde_json::Value,
    envelope_type: &str,
) -> Result<Vec<u8>, SecError> {
    let prefix = domain_prefix(envelope_type)?;
    let canon = canonical_json_string(payload);
    let mut msg = Vec::with_capacity(prefix.len() + canon.len());
    msg.extend_from_slice(prefix);
    msg.extend_from_slice(canon.as_bytes());
    Ok(msg)
}

/// Compute the pinned 16-character lowercase hex SHA-256 fingerprint of an ML-DSA-65 public key
/// (`sha256(mldsa65_pub_bytes)[..8]` hex-encoded, matching `DEFAULT_PORTAL_MLDSA65_FP_SHA256`).
pub fn compute_mldsa65_fingerprint_sha256(mldsa65_pub_bytes: &[u8]) -> String {
    let digest = Sha256::digest(mldsa65_pub_bytes);
    hex::encode(&digest[..8])
}

/// Strictly Verify-Only check of a `pqc-hybrid-v4` envelope.
///
/// Enforces:
/// 1. `version == 4`, `scheme == "pqc-hybrid-v4"`, `envelope_type == expected_envelope_type`, `payload` is JSON object.
/// 2. Constant-time pinning of `ed25519_pub` against `expected_ed25519_pub_hex`.
/// 3. Constant-time pinning of `mldsa65_pub` against `expected_mldsa65_pub_b64` AND/OR
///    `expected_mldsa65_fp_sha256` (fail-closed if neither is supplied!).
/// 4. BOTH Ed25519 (RFC 8032 strict) AND ML-DSA-65 (NIST FIPS 204) signatures verify over
///    `domain_prefix(expected_envelope_type) || canonical_json(payload)`.
pub fn verify_pqc_hybrid_envelope(
    envelope: &PqcHybridEnvelope,
    expected_envelope_type: &str,
    expected_ed25519_pub_hex: &str,
    expected_mldsa65_pub_b64: Option<&str>,
    expected_mldsa65_fp_sha256: Option<&str>,
) -> Result<serde_json::Value, SecError> {
    if envelope.version != 4 {
        return Err(SecError::Verification(format!(
            "Unsupported pqc-hybrid-v4 version: {}",
            envelope.version
        )));
    }
    if envelope.scheme != PQC_HYBRID_SCHEME {
        return Err(SecError::Verification(format!(
            "Unexpected PQC scheme '{}'",
            envelope.scheme
        )));
    }
    if envelope.envelope_type != expected_envelope_type {
        return Err(SecError::Verification(format!(
            "PQC domain separation violation: expected '{}', got '{}'",
            expected_envelope_type, envelope.envelope_type
        )));
    }
    if !envelope.payload.is_object() {
        return Err(SecError::Verification(
            "Malformed pqc-hybrid-v4 envelope: payload must be a JSON object".to_string(),
        ));
    }

    // 1. Constant-time Ed25519 public key pin
    let got_ed_pub = envelope.signature.ed25519_pub.trim().to_ascii_lowercase();
    let exp_ed_pub = expected_ed25519_pub_hex.trim().to_ascii_lowercase();
    if exp_ed_pub.len() != 64
        || got_ed_pub.len() != 64
        || !constant_time_eq(got_ed_pub.as_bytes(), exp_ed_pub.as_bytes())
    {
        return Err(SecError::Verification(
            "Ed25519 public key mismatch in pqc-hybrid-v4 envelope".to_string(),
        ));
    }

    // 2. Decode & pin ML-DSA-65 public key (fail closed if neither pub_b64 nor fp_sha256 is pinned)
    let exp_ml_b64 = expected_mldsa65_pub_b64
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let exp_ml_fp = expected_mldsa65_fp_sha256
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if exp_ml_b64.is_none() && exp_ml_fp.is_none() {
        return Err(SecError::Verification(
            "ML-DSA-65 public key or SHA-256 fingerprint pin is required for fail-closed verification"
                .to_string(),
        ));
    }

    let got_ml_pub = B64
        .decode(envelope.signature.mldsa65_pub.trim())
        .map_err(|e| SecError::Verification(format!("Invalid ML-DSA-65 pub base64: {}", e)))?;
    if got_ml_pub.len() != MLDSA65_PUBLIC_KEY_BYTES {
        return Err(SecError::Verification(format!(
            "Invalid ML-DSA-65 public key length: expected {}, got {}",
            MLDSA65_PUBLIC_KEY_BYTES,
            got_ml_pub.len()
        )));
    }

    if let Some(exp_b64) = exp_ml_b64 {
        let exp_ml_pub = B64.decode(exp_b64).map_err(|e| {
            SecError::Verification(format!("Invalid expected ML-DSA-65 pub base64: {}", e))
        })?;
        if exp_ml_pub.len() != MLDSA65_PUBLIC_KEY_BYTES
            || !constant_time_eq(&got_ml_pub, &exp_ml_pub)
        {
            return Err(SecError::Verification(
                "ML-DSA-65 public key mismatch in pqc-hybrid-v4 envelope".to_string(),
            ));
        }
    }

    if let Some(exp_fp) = exp_ml_fp {
        if exp_fp.len() != 16 {
            return Err(SecError::Verification(
                "Invalid expected ML-DSA-65 SHA-256 fingerprint length (expected 16 hex chars)"
                    .to_string(),
            ));
        }
        let got_fp = compute_mldsa65_fingerprint_sha256(&got_ml_pub);
        if !constant_time_eq(got_fp.as_bytes(), exp_fp.as_bytes()) {
            return Err(SecError::Verification(
                "ML-DSA-65 public key SHA-256 fingerprint mismatch in pqc-hybrid-v4 envelope"
                    .to_string(),
            ));
        }
    }

    // 3. Decode signature components
    let ed_pub_bytes: [u8; 32] = hex::decode(&got_ed_pub)
        .map_err(|e| SecError::Verification(format!("Invalid Ed25519 pub hex: {}", e)))?
        .try_into()
        .map_err(|_| SecError::Verification("Invalid Ed25519 pub length".to_string()))?;

    let ed_sig_bytes: [u8; 64] = hex::decode(envelope.signature.ed25519_sig.trim())
        .map_err(|e| SecError::Verification(format!("Invalid Ed25519 sig hex: {}", e)))?
        .try_into()
        .map_err(|_| SecError::Verification("Invalid Ed25519 sig length".to_string()))?;

    let ml_pub_arr: [u8; MLDSA65_PUBLIC_KEY_BYTES] = got_ml_pub
        .try_into()
        .map_err(|_| SecError::Verification("Invalid ML-DSA-65 pub length".to_string()))?;

    let ml_sig_arr: [u8; MLDSA65_SIGNATURE_BYTES] = B64
        .decode(envelope.signature.mldsa65_sig.trim())
        .map_err(|e| SecError::Verification(format!("Invalid ML-DSA-65 sig base64: {}", e)))?
        .try_into()
        .map_err(|_| SecError::Verification("Invalid ML-DSA-65 sig length".to_string()))?;

    // 4. Construct domain-separated canonical message & verify BOTH signatures
    let msg = build_pqc_signing_message(&envelope.payload, expected_envelope_type)?;

    let ed_vk = EdVerifyingKey::from_bytes(&ed_pub_bytes)
        .map_err(|e| SecError::Verification(format!("Malformed Ed25519 public key: {}", e)))?;
    let ed_sig = EdSignature::from_bytes(&ed_sig_bytes);
    ed_vk
        .verify_strict(&msg, &ed_sig)
        .map_err(|e| SecError::Verification(format!("Ed25519 signature invalid: {}", e)))?;

    let ml_pk = ml_dsa_65::PublicKey::try_from_bytes(ml_pub_arr)
        .map_err(|e| SecError::Verification(format!("Malformed ML-DSA-65 public key: {}", e)))?;
    if !ml_pk.verify(&msg, &ml_sig_arr, &[]) {
        return Err(SecError::Verification(
            "ML-DSA-65 post-quantum signature invalid".to_string(),
        ));
    }

    Ok(envelope.payload.clone())
}

/// Strictly Verify-Only check of an `ed25519-v3` license envelope over `evonet-license-ed25519-v3:`.
pub fn verify_ed25519_v3_license(
    doc: &serde_json::Value,
    expected_ed25519_pub_hex: &str,
) -> Result<serde_json::Value, SecError> {
    let obj = doc.as_object().ok_or_else(|| {
        SecError::Verification("Invalid ed25519-v3 envelope: expected JSON object".to_string())
    })?;

    let scheme = obj.get("scheme").and_then(|v| v.as_str()).unwrap_or("");
    if scheme != ED25519_V3_SCHEME {
        return Err(SecError::Verification(format!(
            "Not an ed25519-v3 envelope: got scheme '{}'",
            scheme
        )));
    }

    let env_type = obj
        .get("envelope_type")
        .and_then(|v| v.as_str())
        .unwrap_or("license")
        .trim()
        .to_ascii_lowercase();
    if env_type != "license" {
        return Err(SecError::Verification(format!(
            "Domain separation violation in ed25519-v3 envelope: got '{}'",
            env_type
        )));
    }

    let payload = obj
        .get("payload")
        .filter(|v| v.is_object())
        .ok_or_else(|| {
            SecError::Verification("Malformed ed25519-v3 envelope: missing payload object".to_string())
        })?;

    let sig_obj = obj
        .get("signature")
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            SecError::Verification(
                "Malformed ed25519-v3 envelope: missing signature object".to_string(),
            )
        })?;

    let pub_hex = sig_obj
        .get("pub")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let sig_hex = sig_obj
        .get("sig")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let exp_pub = expected_ed25519_pub_hex.trim().to_ascii_lowercase();

    if pub_hex.len() != 64 || sig_hex.len() != 128 {
        return Err(SecError::Verification(
            "Malformed Ed25519 public key or signature length in ed25519-v3".to_string(),
        ));
    }
    if exp_pub.len() != 64 || !constant_time_eq(pub_hex.as_bytes(), exp_pub.as_bytes()) {
        return Err(SecError::Verification(
            "Ed25519 public key mismatch in ed25519-v3 license".to_string(),
        ));
    }

    let pub_bytes: [u8; 32] = hex::decode(&pub_hex)
        .map_err(|e| SecError::Verification(format!("Invalid Ed25519 pub hex: {}", e)))?
        .try_into()
        .map_err(|_| SecError::Verification("Invalid Ed25519 pub length".to_string()))?;
    let sig_bytes: [u8; 64] = hex::decode(&sig_hex)
        .map_err(|e| SecError::Verification(format!("Invalid Ed25519 sig hex: {}", e)))?
        .try_into()
        .map_err(|_| SecError::Verification("Invalid Ed25519 sig length".to_string()))?;

    let canon = canonical_json_string(payload);
    let mut msg = Vec::with_capacity(ED25519_LICENSE_DOMAIN.len() + canon.len());
    msg.extend_from_slice(ED25519_LICENSE_DOMAIN);
    msg.extend_from_slice(canon.as_bytes());

    let vk = EdVerifyingKey::from_bytes(&pub_bytes)
        .map_err(|e| SecError::Verification(format!("Malformed Ed25519 public key: {}", e)))?;
    let sig = EdSignature::from_bytes(&sig_bytes);
    vk.verify_strict(&msg, &sig)
        .map_err(|e| SecError::Verification(format!("Ed25519 v3 signature invalid: {}", e)))?;

    Ok(payload.clone())
}

#[cfg(test)]
pub(crate) mod test_signer {
    //! Test-only deterministic Ed25519 + ML-DSA-65 signer. NEVER compiled into production builds.
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
    use fips204::traits::{KeyGen as DsaKeyGen, Signer as DsaSigner};
    use zeroize::Zeroizing;

    const TEST_ED25519_KEY_DOMAIN: &[u8] = b"evonet-ed25519-key-v3:";
    const TEST_MLDSA65_KEY_DOMAIN: &[u8] = b"evonet-mldsa65-key-v4:";

    pub struct TestKeyBundle {
        pub ed25519_pub_hex: String,
        pub mldsa65_pub_b64: String,
        pub mldsa65_fp_sha256: String,
    }

    pub fn derive_test_keys(seed_label: &str) -> TestKeyBundle {
        let mut ed_h = Sha256::new();
        ed_h.update(TEST_ED25519_KEY_DOMAIN);
        ed_h.update(seed_label.as_bytes());
        let ed_seed = Zeroizing::new(<[u8; 32]>::from(ed_h.finalize()));
        let ed_sk = EdSigningKey::from_bytes(&ed_seed);
        let ed_pub_hex = hex::encode(ed_sk.verifying_key().to_bytes());

        let mut ml_h = Sha256::new();
        ml_h.update(TEST_MLDSA65_KEY_DOMAIN);
        ml_h.update(seed_label.as_bytes());
        let ml_seed = Zeroizing::new(<[u8; 32]>::from(ml_h.finalize()));
        let (ml_pk, _ml_sk) = ml_dsa_65::KG::keygen_from_seed(&ml_seed);
        let ml_pk_bytes = ml_pk.into_bytes();

        TestKeyBundle {
            ed25519_pub_hex: ed_pub_hex,
            mldsa65_pub_b64: B64.encode(ml_pk_bytes),
            mldsa65_fp_sha256: compute_mldsa65_fingerprint_sha256(&ml_pk_bytes),
        }
    }

    pub fn sign_test_pqc_hybrid(
        seed_label: &str,
        payload: serde_json::Value,
        envelope_type: &str,
    ) -> PqcHybridEnvelope {
        let msg = build_pqc_signing_message(&payload, envelope_type).expect("valid domain");

        let mut ed_h = Sha256::new();
        ed_h.update(TEST_ED25519_KEY_DOMAIN);
        ed_h.update(seed_label.as_bytes());
        let ed_seed = Zeroizing::new(<[u8; 32]>::from(ed_h.finalize()));
        let ed_sk = EdSigningKey::from_bytes(&ed_seed);
        let ed_pub_hex = hex::encode(ed_sk.verifying_key().to_bytes());
        let ed_sig_hex = hex::encode(ed_sk.sign(&msg).to_bytes());

        let mut ml_h = Sha256::new();
        ml_h.update(TEST_MLDSA65_KEY_DOMAIN);
        ml_h.update(seed_label.as_bytes());
        let ml_seed = Zeroizing::new(<[u8; 32]>::from(ml_h.finalize()));
        let (ml_pk, ml_sk) = ml_dsa_65::KG::keygen_from_seed(&ml_seed);
        let ml_sig = ml_sk.try_sign(&msg, &[]).expect("ml-dsa-65 sign");

        PqcHybridEnvelope {
            version: 4,
            scheme: PQC_HYBRID_SCHEME.to_string(),
            algorithms: vec!["Ed25519".to_string(), "ML-DSA-65".to_string()],
            envelope_type: envelope_type.to_string(),
            payload,
            signature: PqcHybridSignatureBlock {
                ed25519_sig: ed_sig_hex,
                ed25519_pub: ed_pub_hex,
                mldsa65_sig: B64.encode(ml_sig),
                mldsa65_pub: B64.encode(ml_pk.into_bytes()),
            },
        }
    }

    pub fn sign_test_ed25519_v3(seed_label: &str, payload: serde_json::Value) -> serde_json::Value {
        let mut ed_h = Sha256::new();
        ed_h.update(TEST_ED25519_KEY_DOMAIN);
        ed_h.update(seed_label.as_bytes());
        let ed_seed = Zeroizing::new(<[u8; 32]>::from(ed_h.finalize()));
        let ed_sk = EdSigningKey::from_bytes(&ed_seed);
        let ed_pub_hex = hex::encode(ed_sk.verifying_key().to_bytes());

        let canon = canonical_json_string(&payload);
        let mut msg = Vec::with_capacity(ED25519_LICENSE_DOMAIN.len() + canon.len());
        msg.extend_from_slice(ED25519_LICENSE_DOMAIN);
        msg.extend_from_slice(canon.as_bytes());
        let ed_sig_hex = hex::encode(ed_sk.sign(&msg).to_bytes());

        serde_json::json!({
            "version": 3,
            "scheme": ED25519_V3_SCHEME,
            "envelope_type": "license",
            "payload": payload,
            "signature": {
                "pub": ed_pub_hex,
                "sig": ed_sig_hex
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_sorts_nested_keys_and_preserves_utf8() {
        let val = json!({
            "z": 1,
            "a": {"d": "Nghị định 13", "b": [3, 2, 1]},
            "m": true
        });
        assert_eq!(
            canonical_json_string(&val),
            r#"{"a":{"b":[3,2,1],"d":"Nghị định 13"},"m":true,"z":1}"#
        );
    }

    #[test]
    fn pqc_hybrid_v4_verify_and_tamper_fail_closed() {
        let seed = "unit-test-ephemeral-seed-pqc-v4";
        let keys = test_signer::derive_test_keys(seed);
        let payload = json!({
            "company_name": "Công ty Cổ phần EvoNet Việt Nam",
            "expiry_date": "2099-12-31T23:59:59Z",
            "features": ["security_shield", "security_threat_intel", "security_edge_cf", "security_purple_team"],
            "license_id": "LIC-TEST-PQC-01",
            "tier": "enterprise"
        });

        let env = test_signer::sign_test_pqc_hybrid(seed, payload.clone(), "license");

        // Verify with full ML-DSA-65 pubkey
        let verified = verify_pqc_hybrid_envelope(
            &env,
            "license",
            &keys.ed25519_pub_hex,
            Some(&keys.mldsa65_pub_b64),
            None,
        )
        .expect("valid pqc-hybrid-v4 envelope must verify");
        assert_eq!(verified, payload);

        // Verify with 16-char SHA-256 fingerprint pin
        verify_pqc_hybrid_envelope(
            &env,
            "license",
            &keys.ed25519_pub_hex,
            None,
            Some(&keys.mldsa65_fp_sha256),
        )
        .expect("valid pqc-hybrid-v4 envelope must verify via fp pin");

        // Fail closed if neither pubkey nor fingerprint is pinned
        assert!(verify_pqc_hybrid_envelope(&env, "license", &keys.ed25519_pub_hex, None, None).is_err());

        // Domain separation: license envelope MUST fail as artifact
        assert!(verify_pqc_hybrid_envelope(
            &env,
            "artifact",
            &keys.ed25519_pub_hex,
            Some(&keys.mldsa65_pub_b64),
            None,
        )
        .is_err());

        // Tamper payload
        let mut tampered_payload = env.clone();
        tampered_payload.payload["tier"] = json!("superadmin");
        assert!(verify_pqc_hybrid_envelope(
            &tampered_payload,
            "license",
            &keys.ed25519_pub_hex,
            Some(&keys.mldsa65_pub_b64),
            None,
        )
        .is_err());

        // Tamper ML-DSA-65 signature (Ed25519 still valid -> MUST STILL FAIL!)
        let mut tampered_ml = env.clone();
        let mut ml_bytes = B64.decode(&tampered_ml.signature.mldsa65_sig).unwrap();
        ml_bytes[0] ^= 0xFF;
        tampered_ml.signature.mldsa65_sig = B64.encode(ml_bytes);
        assert!(verify_pqc_hybrid_envelope(
            &tampered_ml,
            "license",
            &keys.ed25519_pub_hex,
            Some(&keys.mldsa65_pub_b64),
            None,
        )
        .is_err());

        // Tamper Ed25519 signature (ML-DSA-65 still valid -> MUST STILL FAIL!)
        let mut tampered_ed = env.clone();
        let mut ed_bytes = hex::decode(&tampered_ed.signature.ed25519_sig).unwrap();
        ed_bytes[0] ^= 0x01;
        tampered_ed.signature.ed25519_sig = hex::encode(ed_bytes);
        assert!(verify_pqc_hybrid_envelope(
            &tampered_ed,
            "license",
            &keys.ed25519_pub_hex,
            Some(&keys.mldsa65_pub_b64),
            None,
        )
        .is_err());
    }

    #[test]
    fn ed25519_v3_verify_and_tamper_fail_closed() {
        let seed = "unit-test-ephemeral-seed-ed-v3";
        let keys = test_signer::derive_test_keys(seed);
        let payload = json!({
            "license_id": "LIC-ED-V3-01",
            "tier": "pro",
            "expiry_date": "2099-01-01T00:00:00Z",
            "features": ["security_shield", "security_threat_intel"]
        });

        let doc = test_signer::sign_test_ed25519_v3(seed, payload.clone());
        let verified =
            verify_ed25519_v3_license(&doc, &keys.ed25519_pub_hex).expect("valid ed25519-v3");
        assert_eq!(verified, payload);

        let mut tampered = doc.clone();
        tampered["payload"]["tier"] = json!("enterprise");
        assert!(verify_ed25519_v3_license(&tampered, &keys.ed25519_pub_hex).is_err());
    }
}
