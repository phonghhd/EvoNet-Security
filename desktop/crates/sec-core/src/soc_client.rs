//! Portal PQC-Signed Threat Intelligence Client & Remote Cloudflare Edge SOC Client.
//!
//! - `fetch_and_verify_portal_threat_intel` / `load_and_verify_offline_threat_intel`:
//!   Strictly Verify-Only **PQC Hybrid v4** (`Ed25519` + NIST FIPS 204 `ML-DSA-65`) verifier
//!   over the `evonet-artifact-pqc-hybrid-v4:` domain with strict future UTC `expires_at_utc` check.
//! - `RemoteEdgeSocClient`:
//!   Validates HTTPS base URL (rejects SSRF metadata IPs, non-http(s), embedded credentials),
//!   queries public `/_evonet_sec/health` and Enterprise-gated (`security_edge_cf`) admin endpoints
//!   (`/_evonet_sec/admin/status`, `PUT /_evonet_sec/admin/policy`, `POST /_evonet_sec/admin/reset-actor`)
//!   authenticated via `X-EvoNet-Security-Token`.

use crate::edition::{
    parse_utc_timestamp, SecurityEntitlement, DEFAULT_PORTAL_ED25519_PUBLIC_KEY_HEX,
    DEFAULT_PORTAL_MLDSA65_FP_SHA256,
};
use crate::pqc_verify::{verify_pqc_hybrid_envelope, PqcHybridEnvelope};
use crate::scanner::ThreatIntelSnapshot;
use crate::{SecError, EVONET_SECURITY_SCHEMA};
use chrono::{DateTime, Utc};
use regex::Regex;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::OnceLock;
use std::time::Duration;
use url::Url;

pub const PORTAL_THREAT_INTEL_DEFAULT_URL: &str =
    "https://portal.evonetai.cloud/api/security/threat-intel/latest.json";

/// Public key pin set for verifying Portal-signed PQC Hybrid v4 Threat Intel Snapshots.
#[derive(Debug, Clone)]
pub struct ThreatIntelVerifierKeys {
    pub ed25519_pub_hex: String,
    pub mldsa65_pub_b64: Option<String>,
    pub mldsa65_fp_sha256: Option<String>,
}

impl ThreatIntelVerifierKeys {
    pub fn default_portal_keys() -> Self {
        Self {
            ed25519_pub_hex: DEFAULT_PORTAL_ED25519_PUBLIC_KEY_HEX.to_string(),
            mldsa65_pub_b64: None,
            mldsa65_fp_sha256: Some(DEFAULT_PORTAL_MLDSA65_FP_SHA256.to_string()),
        }
    }

    pub fn custom(
        ed25519_pub_hex: impl Into<String>,
        mldsa65_pub_b64: Option<String>,
        mldsa65_fp_sha256: Option<String>,
    ) -> Self {
        Self {
            ed25519_pub_hex: ed25519_pub_hex.into(),
            mldsa65_pub_b64,
            mldsa65_fp_sha256,
        }
    }
}

fn is_loopback_host(host: &str) -> bool {
    let clean = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    matches!(clean.as_str(), "127.0.0.1" | "localhost" | "::1")
}

fn is_forbidden_ssrf_host(host: &str) -> bool {
    let clean = host
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty()
        || clean == "metadata.google.internal"
        || clean == "metadata.goog"
        || clean == "instance-data"
        || clean == "example.invalid"
        || clean.ends_with(".invalid")
    {
        return true;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                let oct = v4.octets();
                // Reject 169.254.0.0/16 (cloud metadata & link-local) and 0.0.0.0/8
                if (oct[0] == 169 && oct[1] == 254) || oct[0] == 0 {
                    return true;
                }
            }
            IpAddr::V6(v6) => {
                let segs = v6.segments();
                // Reject unspecified :: and link-local fe80::/10
                if v6.is_unspecified() || (segs[0] & 0xffc0) == 0xfe80 {
                    return true;
                }
            }
        }
    }
    false
}

/// Validate remote HTTPS URL (rejects SSRF metadata, non-http(s), credentials, cleartext http unless loopback allowed).
pub fn validate_remote_url(raw_url: &str, allow_loopback_http: bool) -> Result<Url, SecError> {
    let parsed = Url::parse(raw_url.trim())
        .map_err(|e| SecError::InvalidInput(format!("Invalid remote URL '{}': {}", raw_url, e)))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SecError::SecurityBlocked(
            "Embedded credentials in remote URL are forbidden.".to_string(),
        ));
    }

    let host = parsed.host_str().ok_or_else(|| {
        SecError::InvalidInput("Remote URL is missing a valid hostname.".to_string())
    })?;

    if is_forbidden_ssrf_host(host) {
        return Err(SecError::SecurityBlocked(format!(
            "Blocked forbidden SSRF/metadata target host '{}'.",
            host
        )));
    }

    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if allow_loopback_http && is_loopback_host(host) => Ok(parsed),
        "http" => Err(SecError::SecurityBlocked(format!(
            "Cleartext http:// is forbidden for remote target '{}' (HTTPS required).",
            host
        ))),
        other => Err(SecError::SecurityBlocked(format!(
            "Unsupported URL scheme '{}': only https:// is permitted.",
            other
        ))),
    }
}

/// Strictly Verify-Only verification of a PQC Hybrid v4 (`artifact` domain) Threat Intel Snapshot JSON.
pub fn verify_threat_intel_envelope_text(
    raw_text: &str,
    keys: &ThreatIntelVerifierKeys,
    now_utc: DateTime<Utc>,
) -> Result<ThreatIntelSnapshot, SecError> {
    let cleaned = raw_text.trim();
    if cleaned.is_empty() {
        return Err(SecError::Verification(
            "Threat Intel snapshot JSON is empty.".to_string(),
        ));
    }

    let envelope: PqcHybridEnvelope = serde_json::from_str(cleaned).map_err(|e| {
        SecError::Verification(format!("Invalid pqc-hybrid-v4 Threat Intel envelope: {}", e))
    })?;

    // 1. Cryptographically verify BOTH Ed25519 + ML-DSA-65 over `evonet-artifact-pqc-hybrid-v4:`
    let payload = verify_pqc_hybrid_envelope(
        &envelope,
        "artifact",
        &keys.ed25519_pub_hex,
        keys.mldsa65_pub_b64.as_deref(),
        keys.mldsa65_fp_sha256.as_deref(),
    )?;

    // 2. Validate payload contract & prevent cross-artifact confusion
    let obj = payload.as_object().ok_or_else(|| {
        SecError::Verification("Threat Intel payload must be a JSON object.".to_string())
    })?;

    let schema = obj.get("schema").and_then(|v| v.as_str()).unwrap_or("");
    if schema != EVONET_SECURITY_SCHEMA {
        return Err(SecError::Verification(format!(
            "Invalid Threat Intel payload schema: expected '{}', got '{}'",
            EVONET_SECURITY_SCHEMA, schema
        )));
    }
    if obj.contains_key("revoked_licenses")
        || obj.contains_key("revoked_license_ids")
        || obj
            .get("tier")
            .and_then(|v| v.as_str())
            .map(|t| t.eq_ignore_ascii_case("crl"))
            .unwrap_or(false)
    {
        return Err(SecError::Verification(
            "CRL or license payload rejected as Threat Intel snapshot.".to_string(),
        ));
    }
    if !obj
        .get("radar_cves")
        .map(|v| v.is_array())
        .unwrap_or(false)
    {
        return Err(SecError::Verification(
            "Missing or malformed 'radar_cves' array in Threat Intel snapshot.".to_string(),
        ));
    }

    let snapshot: ThreatIntelSnapshot = serde_json::from_value(payload).map_err(|e| {
        SecError::Verification(format!("Malformed ThreatIntelSnapshot payload: {}", e))
    })?;

    if snapshot.snapshot_id.trim().is_empty() {
        return Err(SecError::Verification(
            "Missing required 'snapshot_id' in Threat Intel snapshot.".to_string(),
        ));
    }

    // 3. Enforce strict future UTC expiry (`expires_at_utc`)
    let exp_dt = parse_utc_timestamp(&snapshot.expires_at_utc).map_err(|e| {
        SecError::Verification(format!("Invalid 'expires_at_utc' timestamp: {}", e))
    })?;
    if exp_dt <= now_utc {
        return Err(SecError::Verification(format!(
            "Threat Intel snapshot expired at {}.",
            exp_dt.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        )));
    }

    Ok(snapshot)
}

/// Load a signed Threat Intel Snapshot from local disk and strictly verify its PQC Hybrid v4 signature + expiry.
pub fn load_and_verify_offline_threat_intel(
    path: &Path,
    keys: &ThreatIntelVerifierKeys,
) -> Result<ThreatIntelSnapshot, SecError> {
    let raw = fs::read_to_string(path)?;
    verify_threat_intel_envelope_text(&raw, keys, Utc::now())
}

/// Fetch a PQC-signed Threat Intel Snapshot from EvoNet Portal (or authorized loopback mirror) and verify strictly.
pub async fn fetch_and_verify_portal_threat_intel(
    url: &str,
    keys: &ThreatIntelVerifierKeys,
) -> Result<ThreatIntelSnapshot, SecError> {
    let validated = validate_remote_url(url, true)?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent("EvoNet-Security-Desktop/0.1.0")
        .build()
        .map_err(|e| SecError::Network(format!("HTTP client init failed: {}", e)))?;

    let resp = client
        .get(validated)
        .header("Accept", "application/json")
        .send()
        .await
        .map_err(|e| SecError::Network(format!("Failed to fetch Portal threat intel: {}", e)))?;

    if !resp.status().is_success() {
        return Err(SecError::Network(format!(
            "Portal threat intel endpoint returned HTTP {}",
            resp.status().as_u16()
        )));
    }

    let body = resp
        .text()
        .await
        .map_err(|e| SecError::Network(format!("Failed to read threat intel body: {}", e)))?;

    verify_threat_intel_envelope_text(&body, keys, Utc::now())
}

// ---------------------------------------------------------------------------
// Remote Cloudflare Edge SOC Client (`/_evonet_sec/*`)
// ---------------------------------------------------------------------------

fn validate_actor_hash(actor_hash: &str) -> Result<String, SecError> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^[a-f0-9_-]{8,128}$").unwrap());
    let norm = actor_hash.trim().to_ascii_lowercase();
    if !re.is_match(&norm) {
        return Err(SecError::InvalidInput(
            "Invalid actor_hash: must match ^[a-f0-9_-]{8,128}$".to_string(),
        ));
    }
    Ok(norm)
}

/// Authenticated client for remote `evonet-security` Cloudflare Workers Edge Control Plane.
#[derive(Debug, Clone)]
pub struct RemoteEdgeSocClient {
    base_url: String,
    admin_token: Option<String>,
    http_client: reqwest::Client,
}

impl RemoteEdgeSocClient {
    /// Construct a production Remote Edge SOC Client enforcing strict HTTPS & anti-SSRF validation.
    pub fn new(base_url: &str, admin_token: Option<String>) -> Result<Self, SecError> {
        Self::new_with_options(base_url, admin_token, false)
    }

    /// Construct with explicit loopback HTTP allowance (for local Wrangler dev / integration tests).
    pub fn new_with_options(
        base_url: &str,
        admin_token: Option<String>,
        allow_loopback_http: bool,
    ) -> Result<Self, SecError> {
        let parsed = validate_remote_url(base_url, allow_loopback_http)?;
        let clean_base = parsed.as_str().trim_end_matches('/').to_string();
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent("EvoNet-Security-Desktop-SOC/0.1.0");
        if allow_loopback_http {
            builder = builder.no_proxy();
        }
        let http_client = builder
            .build()
            .map_err(|e| SecError::Network(format!("Failed to initialize SOC HTTP client: {}", e)))?;

        Ok(Self {
            base_url: clean_base,
            admin_token: admin_token.map(|t| t.trim().to_string()).filter(|t| !t.is_empty()),
            http_client,
        })
    }

    fn require_admin_token(&self) -> Result<&str, SecError> {
        self.admin_token.as_deref().ok_or_else(|| {
            SecError::InvalidInput(
                "Remote Edge SOC admin operations require X-EvoNet-Security-Token.".to_string(),
            )
        })
    }

    /// Public safe health check (`GET /_evonet_sec/health`).
    pub async fn health(&self) -> Result<serde_json::Value, SecError> {
        let url = format!("{}/_evonet_sec/health", self.base_url);
        let resp = self
            .http_client
            .get(&url)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| SecError::Network(format!("Edge health request failed: {}", e)))?;
        if !resp.status().is_success() {
            return Err(SecError::Network(format!(
                "Edge health returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        resp.json::<serde_json::Value>()
            .await
            .map_err(|e| SecError::Network(format!("Invalid Edge health JSON: {}", e)))
    }

    /// Query Edge admin status & optional actor telemetry (`GET /_evonet_sec/admin/status`).
    /// Strictly gated by Enterprise `security_edge_cf` entitlement.
    pub async fn admin_status(
        &self,
        entitlement: &SecurityEntitlement,
        actor_hash: Option<&str>,
    ) -> Result<serde_json::Value, SecError> {
        entitlement.require_feature("security_edge_cf")?;
        let token = self.require_admin_token()?;
        let url = if let Some(raw_ah) = actor_hash.filter(|s| !s.trim().is_empty()) {
            let ah = validate_actor_hash(raw_ah)?;
            format!("{}/_evonet_sec/admin/status?actor_hash={}", self.base_url, ah)
        } else {
            format!("{}/_evonet_sec/admin/status", self.base_url)
        };

        let resp = self
            .http_client
            .get(&url)
            .header("Accept", "application/json")
            .header("X-EvoNet-Security-Token", token)
            .send()
            .await
            .map_err(|e| SecError::Network(format!("Edge admin status failed: {}", e)))?;
        if !resp.status().is_success() {
            return Err(SecError::Network(format!(
                "Edge admin status returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        resp.json::<serde_json::Value>()
            .await
            .map_err(|e| SecError::Network(format!("Invalid Edge admin status JSON: {}", e)))
    }

    /// Push defense policy update (`PUT /_evonet_sec/admin/policy`).
    /// Strictly gated by Enterprise `security_edge_cf` entitlement.
    pub async fn update_policy(
        &self,
        entitlement: &SecurityEntitlement,
        policy_patch: &serde_json::Value,
    ) -> Result<serde_json::Value, SecError> {
        entitlement.require_feature("security_edge_cf")?;
        if !policy_patch.is_object() {
            return Err(SecError::InvalidInput(
                "Policy update payload must be a JSON object.".to_string(),
            ));
        }
        let token = self.require_admin_token()?;
        let url = format!("{}/_evonet_sec/admin/policy", self.base_url);
        let resp = self
            .http_client
            .put(&url)
            .header("Accept", "application/json")
            .header("X-EvoNet-Security-Token", token)
            .json(policy_patch)
            .send()
            .await
            .map_err(|e| SecError::Network(format!("Edge policy update failed: {}", e)))?;
        if !resp.status().is_success() {
            return Err(SecError::Network(format!(
                "Edge policy update returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        resp.json::<serde_json::Value>()
            .await
            .map_err(|e| SecError::Network(format!("Invalid Edge policy response JSON: {}", e)))
    }

    /// Reset a blocked/scored actor (`POST /_evonet_sec/admin/reset-actor`).
    /// Strictly gated by Enterprise `security_edge_cf` entitlement.
    pub async fn reset_actor(
        &self,
        entitlement: &SecurityEntitlement,
        actor_hash: &str,
    ) -> Result<serde_json::Value, SecError> {
        entitlement.require_feature("security_edge_cf")?;
        let ah = validate_actor_hash(actor_hash)?;
        let token = self.require_admin_token()?;
        let url = format!("{}/_evonet_sec/admin/reset-actor", self.base_url);
        let resp = self
            .http_client
            .post(&url)
            .header("Accept", "application/json")
            .header("X-EvoNet-Security-Token", token)
            .json(&serde_json::json!({ "actor_hash": ah }))
            .send()
            .await
            .map_err(|e| SecError::Network(format!("Edge reset-actor failed: {}", e)))?;
        if !resp.status().is_success() {
            return Err(SecError::Network(format!(
                "Edge reset-actor returned HTTP {}",
                resp.status().as_u16()
            )));
        }
        resp.json::<serde_json::Value>()
            .await
            .map_err(|e| SecError::Network(format!("Invalid Edge reset-actor JSON: {}", e)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pqc_verify::test_signer;
    use serde_json::json;

    #[test]
    fn verifies_signed_threat_intel_artifact_and_rejects_tamper_expired_or_wrong_domain() {
        let seed = "soc-client-ti-seed-001";
        let keys_bundle = test_signer::derive_test_keys(seed);
        let keys = ThreatIntelVerifierKeys::custom(
            &keys_bundle.ed25519_pub_hex,
            None,
            Some(keys_bundle.mldsa65_fp_sha256.clone()),
        );

        let payload = json!({
            "schema": EVONET_SECURITY_SCHEMA,
            "snapshot_id": "ti-20990101T000000Z-abcd1234",
            "generated_at_utc": "2026-12-01T00:00:00Z",
            "expires_at_utc": "2099-12-31T23:59:59Z",
            "source_mode": "cloudflare_radar_live",
            "kid": "portal-v4",
            "radar_cves": [{
                "cve_id": "CVE-2025-12345",
                "description": "Sample KEV",
                "cvss": 9.8,
                "epss": 0.91,
                "kev": true,
                "affected_products": ["openssl"]
            }],
            "l7_attack_trends": {},
            "ai_bot_trends": {},
            "recommended_canary_additions": ["/.aws/credentials"]
        });

        let env = test_signer::sign_test_pqc_hybrid(seed, payload.clone(), "artifact");
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), serde_json::to_string(&env).unwrap()).unwrap();

        let snap = load_and_verify_offline_threat_intel(tmp.path(), &keys)
            .expect("valid signed Threat Intel snapshot must verify");
        assert_eq!(snap.snapshot_id, "ti-20990101T000000Z-abcd1234");
        assert_eq!(snap.radar_cves.len(), 1);
        assert!(snap.radar_cves[0].kev);

        // Tampered payload MUST fail closed
        let mut tampered = env.clone();
        tampered.payload["snapshot_id"] = json!("ti-tampered");
        assert!(verify_threat_intel_envelope_text(
            &serde_json::to_string(&tampered).unwrap(),
            &keys,
            Utc::now()
        )
        .is_err());

        // Wrong domain (`license` instead of `artifact`) MUST fail closed
        let wrong_domain = test_signer::sign_test_pqc_hybrid(seed, payload, "license");
        assert!(verify_threat_intel_envelope_text(
            &serde_json::to_string(&wrong_domain).unwrap(),
            &keys,
            Utc::now()
        )
        .is_err());

        // Expired snapshot MUST fail closed
        let exp_env = test_signer::sign_test_pqc_hybrid(
            seed,
            json!({
                "schema": EVONET_SECURITY_SCHEMA,
                "snapshot_id": "ti-expired",
                "generated_at_utc": "2020-01-01T00:00:00Z",
                "expires_at_utc": "2020-01-02T00:00:00Z",
                "radar_cves": []
            }),
            "artifact",
        );
        assert!(verify_threat_intel_envelope_text(
            &serde_json::to_string(&exp_env).unwrap(),
            &keys,
            Utc::now()
        )
        .is_err());
    }

    #[tokio::test]
    async fn remote_edge_soc_client_validates_https_ssrf_and_gates_admin_calls() {
        // SSRF & cleartext HTTP rejections
        assert!(RemoteEdgeSocClient::new("http://169.254.169.254", None).is_err());
        assert!(RemoteEdgeSocClient::new("https://169.254.169.254", None).is_err());
        assert!(RemoteEdgeSocClient::new("https://metadata.google.internal", None).is_err());
        assert!(RemoteEdgeSocClient::new("file:///etc/passwd", None).is_err());
        assert!(RemoteEdgeSocClient::new("http://edge.evonetai.cloud", None).is_err());
        assert!(RemoteEdgeSocClient::new("https://user:pass@edge.evonetai.cloud", None).is_err());

        // Valid HTTPS succeeds construction
        let client = RemoteEdgeSocClient::new(
            "https://edge.evonetai.cloud",
            Some("test-soc-token-value".to_string()),
        )
        .expect("valid https url");

        // Admin call fails closed without Enterprise `security_edge_cf` entitlement BEFORE hitting network
        let comm = SecurityEntitlement::default();
        let err = client
            .admin_status(&comm, None)
            .await
            .expect_err("admin_status must require security_edge_cf");
        assert!(matches!(err, SecError::Entitlement(_)));
    }
}
