//! Unified 1-License Open-Core Entitlement Gate (Strictly Verify-Only).
//!
//! Verifies EvoNet Portal & LicenseManager `license.key` JSON envelopes (`pqc-hybrid-v4` and
//! `ed25519-v3`), rejects CRL revocation documents, enforces strict future UTC expiration, and
//! fails closed to Community Free edition on any missing/invalid/tampered/expired license.

use crate::pqc_verify::{verify_ed25519_v3_license, verify_pqc_hybrid_envelope, PqcHybridEnvelope};
use crate::{ED25519_V3_SCHEME, EVONET_SECURITY_SCHEMA, PQC_HYBRID_SCHEME, UPGRADE_URL};
use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use thiserror::Error;

/// Non-secret official EvoNet Portal verify-only Ed25519 public key (hex).
pub const DEFAULT_PORTAL_ED25519_PUBLIC_KEY_HEX: &str =
    "58df9a0444d5e696bbfa21c404af2907ca29245ba4d05c2fe3eae613f21e8fe0";

/// Non-secret official EvoNet Portal ML-DSA-65 public key SHA-256 fingerprint (first 16 hex chars).
pub const DEFAULT_PORTAL_MLDSA65_FP_SHA256: &str = "954325725e568718";

pub const PRO_FEATURES: &[&str] = &["security_shield", "security_threat_intel"];
pub const ENTERPRISE_FEATURES: &[&str] = &["security_edge_cf", "security_purple_team"];

/// Raised fail-closed when a Pro or Enterprise unified license claim is missing.
#[derive(Debug, Clone, Error, Serialize, Deserialize, PartialEq, Eq)]
#[error("{detail}")]
pub struct EntitlementError {
    pub feature: String,
    pub required_tier: String,
    pub upgrade_url: String,
    pub detail: String,
}

impl EntitlementError {
    pub fn new(feature: impl Into<String>, required_tier: impl Into<String>) -> Self {
        let feat = feature.into();
        let tier = required_tier.into();
        let tier_title = match tier.as_str() {
            "enterprise" => "Enterprise",
            "pro" => "Pro",
            other => other,
        };
        let detail = format!(
            "Feature '{}' requires EvoNet-Security {} edition (unified license.key). Upgrade at {}",
            feat, tier_title, UPGRADE_URL
        );
        Self {
            feature: feat,
            required_tier: tier,
            upgrade_url: UPGRADE_URL.to_string(),
            detail,
        }
    }

    pub fn to_http_body(&self) -> serde_json::Value {
        serde_json::json!({
            "schema": EVONET_SECURITY_SCHEMA,
            "error": "entitlement_required",
            "feature": self.feature,
            "required_tier": self.required_tier,
            "upgrade_url": self.upgrade_url,
            "detail": self.detail,
        })
    }
}

/// Resolved Open-Core security entitlement state (`evonet-security/v1`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityEntitlement {
    pub schema: String,
    pub edition: String,
    pub license_valid: bool,
    pub license_id: Option<String>,
    pub company_name: Option<String>,
    pub tier: String,
    pub signature_scheme: Option<String>,
    pub expires_at: Option<String>,
    pub features: Vec<String>,
    pub security_shield_pro: bool,
    pub security_threat_intel: bool,
    pub security_edge_cf: bool,
    pub security_purple_team_full: bool,
    pub ha_redis_sync: bool,
    pub verification_error: Option<String>,
}

impl Default for SecurityEntitlement {
    fn default() -> Self {
        Self::community(None)
    }
}

impl SecurityEntitlement {
    pub fn community(verification_error: Option<String>) -> Self {
        Self {
            schema: EVONET_SECURITY_SCHEMA.to_string(),
            edition: "community".to_string(),
            license_valid: false,
            license_id: None,
            company_name: None,
            tier: "community".to_string(),
            signature_scheme: None,
            expires_at: None,
            features: Vec::new(),
            security_shield_pro: false,
            security_threat_intel: false,
            security_edge_cf: false,
            security_purple_team_full: false,
            ha_redis_sync: false,
            verification_error,
        }
    }

    pub fn has_feature(&self, feature: &str) -> bool {
        let norm = feature.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return false;
        }
        match norm.as_str() {
            "security_shield" | "security_shield_pro" | "rag_injection_block" => {
                self.security_shield_pro
            }
            "security_threat_intel" => self.security_threat_intel,
            "security_edge_cf" => self.security_edge_cf,
            "security_purple_team" | "security_purple_team_full" => self.security_purple_team_full,
            "ha_redis_sync" => self.ha_redis_sync,
            _ => self.features.iter().any(|f| f == &norm),
        }
    }

    pub fn require_feature(&self, feature: &str) -> Result<(), EntitlementError> {
        let norm = feature.trim().to_ascii_lowercase();
        if self.has_feature(&norm) {
            return Ok(());
        }
        let req_tier = match norm.as_str() {
            "security_edge_cf" | "security_purple_team" | "security_purple_team_full" => {
                "enterprise"
            }
            "security_shield"
            | "security_shield_pro"
            | "rag_injection_block"
            | "ha_redis_sync"
            | "security_threat_intel" => "pro",
            _ if ENTERPRISE_FEATURES.contains(&norm.as_str()) => "enterprise",
            _ => "pro",
        };
        Err(EntitlementError::new(norm, req_tier))
    }
}

/// Parse an ISO-8601 / RFC-3339 timestamp string as UTC (supporting trailing `Z`, offsets, or naive UTC).
pub fn parse_utc_timestamp(raw: &str) -> Result<DateTime<Utc>, String> {
    let cleaned = raw.trim();
    if cleaned.is_empty() {
        return Err("empty timestamp".to_string());
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(cleaned) {
        return Ok(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(cleaned, fmt) {
            return Ok(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc));
        }
    }
    Err(format!("invalid UTC ISO-8601 timestamp '{}'", cleaned))
}

fn is_crl_document(doc: &serde_json::Value, payload: &serde_json::Value) -> bool {
    if doc
        .get("envelope_type")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().eq_ignore_ascii_case("crl"))
        .unwrap_or(false)
    {
        return true;
    }
    if let Some(obj) = payload.as_object() {
        if obj.contains_key("revoked_licenses") || obj.contains_key("revoked_license_ids") {
            return true;
        }
        if obj
            .get("tier")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().eq_ignore_ascii_case("crl"))
            .unwrap_or(false)
        {
            return true;
        }
        if let Some(feats) = obj.get("features").and_then(|v| v.as_array()) {
            if feats.iter().any(|item| {
                item.as_str()
                    .map(|s| s.trim().eq_ignore_ascii_case("crl"))
                    .unwrap_or(false)
            }) {
                return true;
            }
        }
    }
    false
}

/// Strictly Verify-Only unified 1-license verifier for EvoNet-Security Open-Core.
#[derive(Debug, Clone)]
pub struct SecurityLicenseVerifier {
    ed25519_public_key_hex: String,
    mldsa65_public_key_b64: Option<String>,
    mldsa65_fingerprint_sha256: Option<String>,
}

impl Default for SecurityLicenseVerifier {
    fn default() -> Self {
        Self::new_default()
    }
}

impl SecurityLicenseVerifier {
    /// Create verifier pinned to the official EvoNet Portal Ed25519 + ML-DSA-65 public keys.
    /// Honors optional `EVONET_ED25519_PUBLIC_KEY` and `EVONET_PQC_MLDSA65_PUBLIC_KEY` overrides.
    pub fn new_default() -> Self {
        let env_ed = std::env::var("EVONET_ED25519_PUBLIC_KEY")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let env_ml = std::env::var("EVONET_PQC_MLDSA65_PUBLIC_KEY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let (ed_pub, fp) = match env_ed {
            Some(ed) => (ed, None),
            None => (
                DEFAULT_PORTAL_ED25519_PUBLIC_KEY_HEX.to_string(),
                Some(DEFAULT_PORTAL_MLDSA65_FP_SHA256.to_string()),
            ),
        };

        Self {
            ed25519_public_key_hex: ed_pub,
            mldsa65_public_key_b64: env_ml,
            mldsa65_fingerprint_sha256: fp,
        }
    }

    /// Create verifier with explicit pinned public keys / fingerprint (used for custom portals & tests).
    pub fn with_keys(
        ed25519_public_key_hex: impl Into<String>,
        mldsa65_public_key_b64: Option<String>,
        mldsa65_fingerprint_sha256: Option<String>,
    ) -> Self {
        Self {
            ed25519_public_key_hex: ed25519_public_key_hex.into().trim().to_ascii_lowercase(),
            mldsa65_public_key_b64: mldsa65_public_key_b64
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            mldsa65_fingerprint_sha256: mldsa65_fingerprint_sha256
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty()),
        }
    }

    pub fn verify_envelope_text(&self, raw_text: &str) -> SecurityEntitlement {
        self.verify_envelope_text_at(raw_text, Utc::now())
    }

    pub fn verify_envelope_text_at(
        &self,
        raw_text: &str,
        now_utc: DateTime<Utc>,
    ) -> SecurityEntitlement {
        let cleaned = raw_text.trim();
        if cleaned.is_empty() {
            return SecurityEntitlement::community(Some("License file is empty.".to_string()));
        }

        let doc: serde_json::Value = match serde_json::from_str(cleaned) {
            Ok(v) => v,
            Err(e) => {
                return SecurityEntitlement::community(Some(format!(
                    "Invalid license JSON: {}",
                    e
                )));
            }
        };

        if !doc.is_object() {
            return SecurityEntitlement::community(Some(
                "Invalid license envelope: expected JSON object.".to_string(),
            ));
        }

        let scheme = doc
            .get("scheme")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();

        if scheme != PQC_HYBRID_SCHEME && scheme != ED25519_V3_SCHEME {
            return SecurityEntitlement::community(Some(format!(
                "Unsupported license scheme '{}' (expected pqc-hybrid-v4 or ed25519-v3).",
                scheme
            )));
        }

        let raw_payload = match doc.get("payload").filter(|v| v.is_object()) {
            Some(p) => p,
            None => {
                return SecurityEntitlement::community(Some(
                    "Malformed license envelope: missing payload object.".to_string(),
                ));
            }
        };

        // 1. Reject CRL documents immediately
        if is_crl_document(&doc, raw_payload) {
            return SecurityEntitlement::community(Some(
                "CRL revocation documents cannot be used as security licenses.".to_string(),
            ));
        }

        // 2. Cryptographic Verify-Only check
        let verified_payload = if scheme == PQC_HYBRID_SCHEME {
            let envelope: PqcHybridEnvelope = match serde_json::from_value(doc) {
                Ok(e) => e,
                Err(e) => {
                    return SecurityEntitlement::community(Some(format!(
                        "Malformed pqc-hybrid-v4 license envelope: {}",
                        e
                    )));
                }
            };
            match verify_pqc_hybrid_envelope(
                &envelope,
                "license",
                &self.ed25519_public_key_hex,
                self.mldsa65_public_key_b64.as_deref(),
                self.mldsa65_fingerprint_sha256.as_deref(),
            ) {
                Ok(p) => p,
                Err(e) => return SecurityEntitlement::community(Some(e.to_string())),
            }
        } else {
            match verify_ed25519_v3_license(&doc, &self.ed25519_public_key_hex) {
                Ok(p) => p,
                Err(e) => return SecurityEntitlement::community(Some(e.to_string())),
            }
        };

        // 3. Enforce strict future UTC expiry
        let expiry_raw = match verified_payload
            .get("expiry_date")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => s,
            None => {
                return SecurityEntitlement::community(Some(
                    "Invalid license payload: missing expiry_date.".to_string(),
                ));
            }
        };

        let exp_dt = match parse_utc_timestamp(expiry_raw) {
            Ok(dt) => dt,
            Err(e) => {
                return SecurityEntitlement::community(Some(format!(
                    "Invalid expiry_date timestamp: {}",
                    e
                )));
            }
        };

        if exp_dt <= now_utc {
            return SecurityEntitlement::community(Some(format!(
                "License expired on {}.",
                exp_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
            )));
        }

        // 4. Map verified features[] and tier to SecurityEntitlement
        let mut features: Vec<String> = Vec::new();
        let mut feat_set: HashSet<String> = HashSet::new();
        if let Some(arr) = verified_payload.get("features").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(raw_f) = item.as_str() {
                    let norm = raw_f.trim().to_ascii_lowercase();
                    if !norm.is_empty() && feat_set.insert(norm.clone()) {
                        features.push(norm);
                    }
                }
            }
        }

        let tier_str = verified_payload
            .get("tier")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("community")
            .to_string();
        let tier_low = tier_str.to_ascii_lowercase();

        let has_ent_feature = ENTERPRISE_FEATURES.iter().any(|f| feat_set.contains(*f));
        let has_pro_feature = PRO_FEATURES.iter().any(|f| feat_set.contains(*f));
        let is_enterprise_tier = tier_low.contains("enterprise");

        let edition = if has_ent_feature
            || (is_enterprise_tier && feat_set.contains("security_shield"))
        {
            "enterprise"
        } else if has_pro_feature {
            "pro"
        } else {
            "community"
        };

        let security_shield_pro = feat_set.contains("security_shield") || has_ent_feature;
        let security_threat_intel = feat_set.contains("security_threat_intel");
        let security_edge_cf = feat_set.contains("security_edge_cf");
        let security_purple_team_full = feat_set.contains("security_purple_team");
        let ha_redis_sync = security_shield_pro || feat_set.contains("ha_redis_sync");

        let license_id = verified_payload
            .get("license_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let company_name = verified_payload
            .get("company_name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        let expires_at = Some(exp_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));

        SecurityEntitlement {
            schema: EVONET_SECURITY_SCHEMA.to_string(),
            edition: edition.to_string(),
            license_valid: true,
            license_id,
            company_name,
            tier: tier_str,
            signature_scheme: Some(scheme),
            expires_at,
            features,
            security_shield_pro,
            security_threat_intel,
            security_edge_cf,
            security_purple_team_full,
            ha_redis_sync,
            verification_error: None,
        }
    }

    pub fn verify_file(&self, path: &Path) -> SecurityEntitlement {
        self.verify_file_at(path, Utc::now())
    }

    pub fn verify_file_at(&self, path: &Path, now_utc: DateTime<Utc>) -> SecurityEntitlement {
        if !path.is_file() {
            return SecurityEntitlement::community(Some(format!(
                "License file not found: {}",
                path.display()
            )));
        }
        match fs::read_to_string(path) {
            Ok(text) => self.verify_envelope_text_at(&text, now_utc),
            Err(e) => {
                SecurityEntitlement::community(Some(format!("Unable to read license file: {}", e)))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc_verify::test_signer;
    use serde_json::json;

    #[test]
    fn verifies_pro_and_enterprise_pqc_licenses_and_enforces_feature_gate() {
        let seed = "edition-test-seed-001";
        let keys = test_signer::derive_test_keys(seed);
        let verifier = SecurityLicenseVerifier::with_keys(
            &keys.ed25519_pub_hex,
            None,
            Some(keys.mldsa65_fp_sha256.clone()),
        );

        // Pro license
        let pro_env = test_signer::sign_test_pqc_hybrid(
            seed,
            json!({
                "license_id": "LIC-PRO-001",
                "company_name": "EvoNet VN",
                "tier": "pro",
                "expiry_date": "2099-06-01T00:00:00Z",
                "features": ["security_shield", "security_threat_intel"]
            }),
            "license",
        );
        let pro_ent = verifier.verify_envelope_text(&serde_json::to_string(&pro_env).unwrap());
        assert!(pro_ent.license_valid);
        assert_eq!(pro_ent.edition, "pro");
        assert!(pro_ent.security_shield_pro);
        assert!(pro_ent.security_threat_intel);
        assert!(!pro_ent.security_edge_cf);
        assert!(!pro_ent.security_purple_team_full);
        assert!(pro_ent.require_feature("security_shield").is_ok());
        let err = pro_ent
            .require_feature("security_purple_team")
            .expect_err("pro must not unlock enterprise purple team");
        assert_eq!(err.required_tier, "enterprise");
        assert_eq!(err.upgrade_url, UPGRADE_URL);

        // Enterprise license
        let ent_env = test_signer::sign_test_pqc_hybrid(
            seed,
            json!({
                "license_id": "LIC-ENT-001",
                "company_name": "Ngân hàng TMCP Mẫu",
                "tier": "enterprise",
                "expiry_date": "2099-06-01T00:00:00Z",
                "features": ["security_shield", "security_threat_intel", "security_edge_cf", "security_purple_team"]
            }),
            "license",
        );
        let ent = verifier.verify_envelope_text(&serde_json::to_string(&ent_env).unwrap());
        assert!(ent.license_valid);
        assert_eq!(ent.edition, "enterprise");
        assert!(ent.security_edge_cf);
        assert!(ent.security_purple_team_full);
        assert!(ent.require_feature("security_edge_cf").is_ok());
        assert!(ent.require_feature("security_purple_team").is_ok());
    }

    #[test]
    fn rejects_crl_expired_tampered_and_missing_files_fail_closed() {
        let seed = "edition-test-seed-002";
        let keys = test_signer::derive_test_keys(seed);
        let verifier = SecurityLicenseVerifier::with_keys(
            &keys.ed25519_pub_hex,
            Some(keys.mldsa65_pub_b64.clone()),
            None,
        );

        // CRL envelope_type
        let crl_env = test_signer::sign_test_pqc_hybrid(
            seed,
            json!({
                "revoked_licenses": ["LIC-BAD-1"],
                "expiry_date": "2099-01-01T00:00:00Z",
                "tier": "CRL"
            }),
            "crl",
        );
        let res_crl = verifier.verify_envelope_text(&serde_json::to_string(&crl_env).unwrap());
        assert!(!res_crl.license_valid);
        assert_eq!(res_crl.edition, "community");
        assert!(res_crl
            .verification_error
            .as_deref()
            .unwrap_or("")
            .contains("CRL"));

        // CRL payload disguised inside license envelope_type
        let disguised_crl = test_signer::sign_test_pqc_hybrid(
            seed,
            json!({
                "revoked_licenses": ["LIC-BAD-1"],
                "expiry_date": "2099-01-01T00:00:00Z",
                "features": ["security_shield"]
            }),
            "license",
        );
        let res_disguised =
            verifier.verify_envelope_text(&serde_json::to_string(&disguised_crl).unwrap());
        assert!(!res_disguised.license_valid);
        assert_eq!(res_disguised.edition, "community");

        // Expired license
        let exp_env = test_signer::sign_test_pqc_hybrid(
            seed,
            json!({
                "license_id": "LIC-EXP-1",
                "tier": "enterprise",
                "expiry_date": "2020-01-01T00:00:00Z",
                "features": ["security_shield", "security_purple_team"]
            }),
            "license",
        );
        let res_exp = verifier.verify_envelope_text(&serde_json::to_string(&exp_env).unwrap());
        assert!(!res_exp.license_valid);
        assert_eq!(res_exp.edition, "community");
        assert!(res_exp
            .verification_error
            .as_deref()
            .unwrap_or("")
            .contains("expired"));

        // Missing file
        let missing = verifier.verify_file(Path::new("/nonexistent/evonet/license.key"));
        assert!(!missing.license_valid);
        assert_eq!(missing.edition, "community");
    }

    #[test]
    fn verifies_ed25519_v3_license_file() {
        let seed = "edition-test-seed-edv3";
        let keys = test_signer::derive_test_keys(seed);
        let verifier = SecurityLicenseVerifier::with_keys(&keys.ed25519_pub_hex, None, None);

        let doc = test_signer::sign_test_ed25519_v3(
            seed,
            json!({
                "license_id": "LIC-ED3-01",
                "company_name": "Alpha Corp",
                "tier": "pro",
                "expiry_date": "2099-12-31T00:00:00Z",
                "features": ["security_shield", "security_threat_intel"]
            }),
        );
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), serde_json::to_string(&doc).unwrap()).unwrap();

        let ent = verifier.verify_file(tmp.path());
        assert!(ent.license_valid);
        assert_eq!(ent.edition, "pro");
        assert_eq!(ent.signature_scheme.as_deref(), Some("ed25519-v3"));
    }
}
