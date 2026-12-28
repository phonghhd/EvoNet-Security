//! EvoNet-Security Desktop Pure-Rust Core Engine (`sec-core`).
//!
//! Strictly **Verify-Only** security engine implementing the canonical `evonet-security/v1` contract:
//! - Post-Quantum Hybrid (`pqc-hybrid-v4`: Ed25519 + NIST FIPS 204 ML-DSA-65) & `ed25519-v3` verification
//! - Unified 1-License Open-Core entitlement gate (`community` / `pro` / `enterprise`)
//! - Sub-millisecond Decree 13 DLP + Secret + Indirect Prompt Injection / Unicode Smuggling scanner
//! - Cross-platform MCP Config Auditor & Runtime MCP Tool-Chain Guard
//! - Local Project Secret Scanner + CycloneDX 1.5 SBOM Generator + KEV/EPSS/OSV.dev Correlator
//! - Loopback (`127.0.0.1`) async AI & MCP Firewall Reverse Proxy with Decree 13 safe telemetry
//! - Automated Purple-Team Adversarial Auditor (Lite 3 / Full 8 scenarios)
//! - Portal Signed Threat Intel & Remote Cloudflare Edge SOC Client

pub mod dlp_injection;
pub mod edition;
pub mod local_proxy;
pub mod mcp_guard;
pub mod pqc_verify;
pub mod purple_audit;
pub mod scanner;
pub mod soc_client;

use thiserror::Error;

pub const EVONET_SECURITY_SCHEMA: &str = "evonet-security/v1";
pub const UPGRADE_URL: &str = "https://portal.evonetai.cloud/#pricing";
pub const PQC_HYBRID_SCHEME: &str = "pqc-hybrid-v4";
pub const ED25519_V3_SCHEME: &str = "ed25519-v3";

/// Unified error type across `sec-core`.
#[derive(Debug, Error)]
pub enum SecError {
    #[error("Cryptographic verification failed: {0}")]
    Verification(String),

    #[error("Entitlement required: {0}")]
    Entitlement(#[from] edition::EntitlementError),

    #[error("Invalid configuration or input: {0}")]
    InvalidInput(String),

    #[error("Security policy violation: {0}")]
    SecurityBlocked(String),

    #[error("Network/HTTP error: {0}")]
    Network(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

pub use dlp_injection::{
    scan_and_sanitize_json_value, scan_text, DlpActionDecision, DlpFinding, DlpPolicyConfig,
    DlpScanReport, ScanMode,
};
pub use edition::{
    EntitlementError, SecurityEntitlement, SecurityLicenseVerifier,
    DEFAULT_PORTAL_ED25519_PUBLIC_KEY_HEX, DEFAULT_PORTAL_MLDSA65_FP_SHA256, ENTERPRISE_FEATURES,
    PRO_FEATURES,
};
pub use local_proxy::{
    FirewallConfig, FirewallStats, FirewallStatsSnapshot, LocalFirewallProxy, LocalProxyHandle,
    SecurityEventV1, DEFAULT_CANARY_PATHS,
};
pub use mcp_guard::{
    audit_mcp_config_file, audit_mcp_config_json, discover_local_mcp_config_paths,
    DiscoveredMcpConfig, McpAuditFinding, McpAuditReport, McpToolChainGuard, McpToolGuardDecision,
};
pub use pqc_verify::{
    canonical_json_string, compute_mldsa65_fingerprint_sha256, constant_time_eq,
    verify_ed25519_v3_license, verify_pqc_hybrid_envelope, PqcHybridEnvelope,
    PqcHybridSignatureBlock,
};
pub use purple_audit::{
    render_purple_report_html, run_purple_audit, PurpleAuditMode, PurpleAuditReport,
    PurpleScenarioResult,
};
pub use scanner::{
    compute_risk_priority, scan_project_directory, scan_project_directory_with_osv_url,
    CorrelatedVulnerability, CycloneDxBom, ProjectScanReport, RadarCveEntry, SbomComponent,
    SecretFinding, ThreatIntelSnapshot,
};
pub use soc_client::{
    fetch_and_verify_portal_threat_intel, load_and_verify_offline_threat_intel,
    verify_threat_intel_envelope_text, RemoteEdgeSocClient, ThreatIntelVerifierKeys,
};
