//! Persistent Desktop Configuration & Runtime `AppState` for EvoNet Security Desktop.
//!
//! Stores ONLY non-secret preferences in `dirs::config_dir()/evonet-security/config.json`
//! (mode `0600` on Unix). All sensitive tokens live strictly in `SecretStore` (OS Keychain).

use crate::secret_store::SecretStore;
use chrono::Utc;
use sec_core::{
    FirewallConfig, FirewallStatsSnapshot, LocalFirewallProxy, LocalProxyHandle, ScanMode,
    SecurityEntitlement, SecurityLicenseVerifier, ThreatIntelSnapshot, EVONET_SECURITY_SCHEMA,
};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::RwLock;
use tokio::sync::Mutex as AsyncMutex;
use url::Url;

pub const DEFAULT_PROXY_PORT: u16 = 8090;
pub const DEFAULT_UPSTREAM_URL: &str = "https://api.openai.com";
pub const DEFAULT_PORTAL_THREAT_INTEL_URL: &str =
    "https://portal.evonetai.cloud/api/security/threat-intel/latest.json";
pub const DEFAULT_REMOTE_EDGE_URL: &str = "https://security.evonetai.cloud";

fn default_proxy_port() -> u16 {
    DEFAULT_PROXY_PORT
}

fn default_upstream_url() -> String {
    DEFAULT_UPSTREAM_URL.to_string()
}

fn default_proxy_autostart() -> bool {
    true
}

fn default_dlp_mode() -> String {
    "sanitize".to_string()
}

fn default_portal_threat_intel_url() -> String {
    DEFAULT_PORTAL_THREAT_INTEL_URL.to_string()
}

fn default_remote_edge_url() -> String {
    DEFAULT_REMOTE_EDGE_URL.to_string()
}

/// Strictly non-secret persistent desktop configuration stored in `config.json` (`0600` on Unix).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DesktopSecurityConfig {
    #[serde(default = "default_proxy_port")]
    pub proxy_port: u16,
    #[serde(default = "default_upstream_url")]
    pub upstream_url: String,
    #[serde(default = "default_proxy_autostart")]
    pub proxy_autostart: bool,
    #[serde(default = "default_dlp_mode")]
    pub dlp_mode: String,
    #[serde(default)]
    pub license_path: Option<String>,
    #[serde(default = "default_portal_threat_intel_url")]
    pub portal_threat_intel_url: String,
    #[serde(default = "default_remote_edge_url")]
    pub remote_edge_url: String,
}

impl Default for DesktopSecurityConfig {
    fn default() -> Self {
        Self {
            proxy_port: DEFAULT_PROXY_PORT,
            upstream_url: DEFAULT_UPSTREAM_URL.to_string(),
            proxy_autostart: true,
            dlp_mode: "sanitize".to_string(),
            license_path: None,
            portal_threat_intel_url: DEFAULT_PORTAL_THREAT_INTEL_URL.to_string(),
            remote_edge_url: DEFAULT_REMOTE_EDGE_URL.to_string(),
        }
    }
}

pub fn default_config_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("evonet-security")
        .join("config.json")
}

pub fn normalize_dlp_mode(raw: &str) -> Result<String, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "sanitize" => Ok("sanitize".to_string()),
        "block" => Ok("block".to_string()),
        other => Err(format!(
            "Invalid dlp_mode '{}': expected 'sanitize' or 'block'.",
            other
        )),
    }
}

pub fn validate_proxy_port(port: u16) -> Result<u16, String> {
    if port == 0 {
        return Err("Proxy port must be between 1 and 65535.".to_string());
    }
    Ok(port)
}

/// Validate AI/MCP upstream URL (allows HTTPS remote endpoints and HTTP loopback for Ollama/LiteLLM,
/// while rejecting embedded credentials and cloud metadata / link-local SSRF targets).
pub fn validate_upstream_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Upstream URL cannot be empty.".to_string());
    }
    let parsed = Url::parse(trimmed)
        .map_err(|e| format!("Invalid upstream URL '{}': {}", trimmed, e))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Embedded credentials in upstream URL are forbidden.".to_string());
    }

    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "Unsupported upstream URL scheme '{}': expected http:// or https://.",
            parsed.scheme()
        ));
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| "Upstream URL must contain a valid hostname.".to_string())?;
    let clean_host = host
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if clean_host.is_empty()
        || clean_host == "metadata.google.internal"
        || clean_host == "metadata.goog"
        || clean_host == "instance-data"
        || clean_host.ends_with(".invalid")
    {
        return Err(format!(
            "Blocked forbidden SSRF/metadata upstream host '{}'.",
            host
        ));
    }

    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                let oct = v4.octets();
                if (oct[0] == 169 && oct[1] == 254) || oct[0] == 0 {
                    return Err(format!(
                        "Blocked link-local or unspecified upstream IP '{}'.",
                        v4
                    ));
                }
            }
            IpAddr::V6(v6) => {
                let segs = v6.segments();
                if v6.is_unspecified() || (segs[0] & 0xffc0) == 0xfe80 {
                    return Err(format!(
                        "Blocked link-local or unspecified IPv6 upstream '{}'.",
                        v6
                    ));
                }
            }
        }
    }

    Ok(trimmed.trim_end_matches('/').to_string())
}

pub fn load_config_from_path(path: &Path) -> DesktopSecurityConfig {
    let Ok(raw) = fs::read_to_string(path) else {
        return DesktopSecurityConfig::default();
    };
    let mut cfg: DesktopSecurityConfig = match serde_json::from_str(&raw) {
        Ok(c) => c,
        Err(_) => return DesktopSecurityConfig::default(),
    };
    if cfg.proxy_port == 0 {
        cfg.proxy_port = DEFAULT_PROXY_PORT;
    }
    if normalize_dlp_mode(&cfg.dlp_mode).is_err() {
        cfg.dlp_mode = "sanitize".to_string();
    } else {
        cfg.dlp_mode = cfg.dlp_mode.trim().to_ascii_lowercase();
    }
    if validate_upstream_url(&cfg.upstream_url).is_err() {
        cfg.upstream_url = DEFAULT_UPSTREAM_URL.to_string();
    }
    if cfg.portal_threat_intel_url.trim().is_empty() {
        cfg.portal_threat_intel_url = DEFAULT_PORTAL_THREAT_INTEL_URL.to_string();
    }
    if cfg.remote_edge_url.trim().is_empty() {
        cfg.remote_edge_url = DEFAULT_REMOTE_EDGE_URL.to_string();
    }
    cfg
}

pub fn save_config_to_path(path: &Path, config: &DesktopSecurityConfig) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create config directory: {}", e))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
    }

    let serialized = serde_json::to_string_pretty(config)
        .map_err(|e| format!("Failed to serialize desktop config: {}", e))?;

    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("config.json"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("Failed to open temp config file: {}", e))?;
    file.write_all(serialized.as_bytes())
        .and_then(|_| file.write_all(b"\n"))
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("Failed to write desktop config: {}", e))?;
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("Failed to set 0600 permissions on config file: {}", e))?;
    }

    fs::rename(&tmp_path, path)
        .map_err(|e| format!("Failed to persist desktop config: {}", e))?;

    Ok(())
}

/// Live local loopback AI/MCP firewall proxy process state.
pub struct RunningProxy {
    pub port: u16,
    pub bind_addr: String,
    pub upstream_url: String,
    pub dlp_mode: String,
    pub started_at_utc: String,
    pub handle: LocalProxyHandle,
}

/// Cached PQC-verified Cloudflare Radar / offline Threat Intel snapshot.
#[derive(Debug, Clone)]
pub struct VerifiedThreatIntel {
    pub snapshot: ThreatIntelSnapshot,
    pub source_origin: String,
    pub loaded_at_utc: String,
    pub kev_count: usize,
    pub cve_count: usize,
}

impl VerifiedThreatIntel {
    pub fn from_snapshot(snapshot: ThreatIntelSnapshot, source_origin: impl Into<String>) -> Self {
        let kev_count = snapshot.radar_cves.iter().filter(|c| c.kev).count();
        let cve_count = snapshot.radar_cves.len();
        Self {
            snapshot,
            source_origin: source_origin.into(),
            loaded_at_utc: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            kev_count,
            cve_count,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyStatusDto {
    pub running: bool,
    pub port: u16,
    pub bind_addr: Option<String>,
    pub base_url: Option<String>,
    pub upstream_url: String,
    pub dlp_mode: String,
    pub started_at_utc: Option<String>,
    pub stats: FirewallStatsSnapshot,
    pub dlp_redactions_total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatIntelSummaryDto {
    pub loaded: bool,
    pub source_origin: Option<String>,
    pub source_mode: Option<String>,
    pub snapshot_id: Option<String>,
    pub generated_at_utc: Option<String>,
    pub expires_at_utc: Option<String>,
    pub loaded_at_utc: Option<String>,
    pub kev_count: usize,
    pub cve_count: usize,
    pub recommended_canary_count: usize,
    pub portal_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardSummaryDto {
    pub schema: String,
    pub protection_active_24_7: bool,
    pub proxy: ProxyStatusDto,
    pub entitlement: SecurityEntitlement,
    pub threat_intel: ThreatIntelSummaryDto,
    pub config: DesktopSecurityConfig,
    pub os_platform: String,
    pub os_arch: String,
    pub autostart_enabled: bool,
    pub remote_edge_token_configured: bool,
    pub has_last_purple_report: bool,
}

fn empty_stats() -> FirewallStatsSnapshot {
    FirewallStatsSnapshot {
        requests_total: 0,
        forwarded_total: 0,
        blocks_total: 0,
        tarpits_total: 0,
        canary_hits_total: 0,
        dlp_sanitized_total: 0,
        dlp_blocked_total: 0,
        mcp_blocks_total: 0,
        dow_413_total: 0,
        scanner_probes_total: 0,
        recon_bursts_total: 0,
    }
}

fn load_startup_entitlement(config: &DesktopSecurityConfig) -> SecurityEntitlement {
    let candidate = config
        .license_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("EVONET_LICENSE_FILE")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        });

    let Some(path) = candidate else {
        return SecurityEntitlement::community(None);
    };

    let verifier = SecurityLicenseVerifier::new_default();
    verifier.verify_file(&path)
}

/// Shared Tauri managed application state.
pub struct AppState {
    pub config_path: PathBuf,
    pub config: RwLock<DesktopSecurityConfig>,
    pub entitlement: RwLock<SecurityEntitlement>,
    pub proxy_handle: AsyncMutex<Option<RunningProxy>>,
    pub threat_intel_cache: RwLock<Option<VerifiedThreatIntel>>,
    pub last_purple_report: RwLock<Option<serde_json::Value>>,
    pub secret_store: SecretStore,
    pub is_quitting: AtomicBool,
}

impl AppState {
    /// Initialize production state from OS config directory, native OS Keychain, and Verify-Only license.
    pub fn init() -> Self {
        let config_path = default_config_path();
        let config = load_config_from_path(&config_path);
        let entitlement = load_startup_entitlement(&config);
        Self {
            config_path,
            config: RwLock::new(config),
            entitlement: RwLock::new(entitlement),
            proxy_handle: AsyncMutex::new(None),
            threat_intel_cache: RwLock::new(None),
            last_purple_report: RwLock::new(None),
            secret_store: SecretStore::new(),
            is_quitting: AtomicBool::new(false),
        }
    }

    /// Deterministic isolated state for unit/integration tests.
    #[cfg(test)]
    pub fn init_for_test(config_path: PathBuf) -> Self {
        let config = load_config_from_path(&config_path);
        Self {
            config_path,
            config: RwLock::new(config),
            entitlement: RwLock::new(SecurityEntitlement::community(None)),
            proxy_handle: AsyncMutex::new(None),
            threat_intel_cache: RwLock::new(None),
            last_purple_report: RwLock::new(None),
            secret_store: SecretStore::new_memory_only(),
            is_quitting: AtomicBool::new(false),
        }
    }

    pub fn current_config(&self) -> DesktopSecurityConfig {
        self.config
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|p| p.into_inner().clone())
    }

    pub fn current_entitlement(&self) -> SecurityEntitlement {
        self.entitlement
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|p| p.into_inner().clone())
    }

    pub fn persist_config(&self, cfg: &DesktopSecurityConfig) -> Result<(), String> {
        save_config_to_path(&self.config_path, cfg)?;
        if let Ok(mut guard) = self.config.write() {
            *guard = cfg.clone();
        }
        Ok(())
    }

    pub fn build_firewall_config(
        &self,
        cfg: &DesktopSecurityConfig,
        ent: &SecurityEntitlement,
    ) -> FirewallConfig {
        let mut fw = FirewallConfig::with_upstream(cfg.upstream_url.clone());
        let effective_block =
            cfg.dlp_mode.eq_ignore_ascii_case("block") && ent.security_shield_pro;
        fw.dlp_policy.mode = if effective_block {
            ScanMode::Block
        } else {
            ScanMode::Sanitize
        };
        fw.dlp_policy.vn_pii_full_mode = ent.security_shield_pro;

        // Merge any verified Threat Intel recommended canary paths (defense-in-depth)
        if let Ok(ti_guard) = self.threat_intel_cache.read() {
            if let Some(ti) = ti_guard.as_ref() {
                for raw_path in &ti.snapshot.recommended_canary_additions {
                    let trimmed = raw_path.trim();
                    if trimmed.starts_with('/')
                        && trimmed.len() <= 160
                        && !fw.canary_paths.iter().any(|existing| existing == trimmed)
                    {
                        fw.canary_paths.push(trimmed.to_string());
                    }
                }
            }
        }

        fw
    }

    /// Start (or restart) the loopback `LocalFirewallProxy` bound strictly to `127.0.0.1:<port>`.
    pub async fn start_proxy(
        &self,
        port: u16,
        upstream_url: String,
        dlp_mode: String,
        enforce_entitlement: bool,
    ) -> Result<ProxyStatusDto, String> {
        let valid_port = validate_proxy_port(port)?;
        let valid_upstream = validate_upstream_url(&upstream_url)?;
        let mut valid_mode = normalize_dlp_mode(&dlp_mode)?;

        let ent = self.current_entitlement();
        if valid_mode == "block" && !ent.security_shield_pro {
            if enforce_entitlement {
                return Err(ent
                    .require_feature("security_shield")
                    .err()
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| {
                        "DLP block mode requires EvoNet-Security Pro or Enterprise license."
                            .to_string()
                    }));
            }
            valid_mode = "sanitize".to_string();
        }

        let mut next_cfg = self.current_config();
        next_cfg.proxy_port = valid_port;
        next_cfg.upstream_url = valid_upstream.clone();
        next_cfg.dlp_mode = valid_mode.clone();

        let fw_cfg = self.build_firewall_config(&next_cfg, &ent);

        let mut proxy_guard = self.proxy_handle.lock().await;
        if let Some(prev) = proxy_guard.take() {
            prev.handle.shutdown().await;
        }

        let handle = LocalFirewallProxy::start(valid_port, fw_cfg, ent)
            .await
            .map_err(|e| format!("Failed to start Local AI Firewall on 127.0.0.1:{}: {}", valid_port, e))?;

        let actual_addr = handle.addr();
        let started_at_utc = Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let stats = handle.stats();
        let bind_addr = actual_addr.to_string();
        let base_url = handle.base_url();

        *proxy_guard = Some(RunningProxy {
            port: actual_addr.port(),
            bind_addr: bind_addr.clone(),
            upstream_url: valid_upstream.clone(),
            dlp_mode: valid_mode.clone(),
            started_at_utc: started_at_utc.clone(),
            handle,
        });
        drop(proxy_guard);

        let _ = self.persist_config(&next_cfg);

        Ok(ProxyStatusDto {
            running: true,
            port: actual_addr.port(),
            bind_addr: Some(bind_addr),
            base_url: Some(base_url),
            upstream_url: valid_upstream,
            dlp_mode: valid_mode,
            started_at_utc: Some(started_at_utc),
            dlp_redactions_total: stats.dlp_sanitized_total + stats.dlp_blocked_total,
            stats,
        })
    }

    pub async fn stop_proxy(&self) -> ProxyStatusDto {
        let mut guard = self.proxy_handle.lock().await;
        if let Some(running) = guard.take() {
            running.handle.shutdown().await;
        }
        drop(guard);

        let cfg = self.current_config();
        ProxyStatusDto {
            running: false,
            port: cfg.proxy_port,
            bind_addr: None,
            base_url: None,
            upstream_url: cfg.upstream_url,
            dlp_mode: cfg.dlp_mode,
            started_at_utc: None,
            stats: empty_stats(),
            dlp_redactions_total: 0,
        }
    }

    /// Hot-reload live proxy config and entitlement without dropping the listener.
    pub async fn reload_running_proxy_from_state(&self) -> Result<(), String> {
        let cfg = self.current_config();
        let ent = self.current_entitlement();
        let fw_cfg = self.build_firewall_config(&cfg, &ent);
        let effective_mode = if cfg.dlp_mode == "block" && ent.security_shield_pro {
            "block".to_string()
        } else {
            "sanitize".to_string()
        };

        let mut guard = self.proxy_handle.lock().await;
        if let Some(running) = guard.as_mut() {
            running.handle.update_entitlement(ent);
            running
                .handle
                .update_config(fw_cfg)
                .map_err(|e| format!("Failed to hot-reload firewall config: {}", e))?;
            running.upstream_url = cfg.upstream_url;
            running.dlp_mode = effective_mode;
        }
        Ok(())
    }

    pub async fn proxy_status(&self) -> ProxyStatusDto {
        let guard = self.proxy_handle.lock().await;
        if let Some(running) = guard.as_ref() {
            let stats = running.handle.stats();
            return ProxyStatusDto {
                running: true,
                port: running.port,
                bind_addr: Some(running.bind_addr.clone()),
                base_url: Some(running.handle.base_url()),
                upstream_url: running.upstream_url.clone(),
                dlp_mode: running.dlp_mode.clone(),
                started_at_utc: Some(running.started_at_utc.clone()),
                dlp_redactions_total: stats.dlp_sanitized_total + stats.dlp_blocked_total,
                stats,
            };
        }
        drop(guard);

        let cfg = self.current_config();
        ProxyStatusDto {
            running: false,
            port: cfg.proxy_port,
            bind_addr: None,
            base_url: None,
            upstream_url: cfg.upstream_url,
            dlp_mode: cfg.dlp_mode,
            started_at_utc: None,
            stats: empty_stats(),
            dlp_redactions_total: 0,
        }
    }

    pub fn threat_intel_summary(&self) -> ThreatIntelSummaryDto {
        let portal_url = self.current_config().portal_threat_intel_url;
        if let Ok(guard) = self.threat_intel_cache.read() {
            if let Some(ti) = guard.as_ref() {
                return ThreatIntelSummaryDto {
                    loaded: true,
                    source_origin: Some(ti.source_origin.clone()),
                    source_mode: Some(ti.snapshot.source_mode.clone()),
                    snapshot_id: Some(ti.snapshot.snapshot_id.clone()),
                    generated_at_utc: Some(ti.snapshot.generated_at_utc.clone()),
                    expires_at_utc: Some(ti.snapshot.expires_at_utc.clone()),
                    loaded_at_utc: Some(ti.loaded_at_utc.clone()),
                    kev_count: ti.kev_count,
                    cve_count: ti.cve_count,
                    recommended_canary_count: ti.snapshot.recommended_canary_additions.len(),
                    portal_url,
                };
            }
        }
        ThreatIntelSummaryDto {
            loaded: false,
            source_origin: None,
            source_mode: None,
            snapshot_id: None,
            generated_at_utc: None,
            expires_at_utc: None,
            loaded_at_utc: None,
            kev_count: 0,
            cve_count: 0,
            recommended_canary_count: 0,
            portal_url,
        }
    }

    pub async fn dashboard_summary(&self, autostart_enabled: bool) -> DashboardSummaryDto {
        let proxy = self.proxy_status().await;
        let entitlement = self.current_entitlement();
        let threat_intel = self.threat_intel_summary();
        let config = self.current_config();
        let has_last_purple_report = self
            .last_purple_report
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false);

        DashboardSummaryDto {
            schema: EVONET_SECURITY_SCHEMA.to_string(),
            protection_active_24_7: proxy.running,
            proxy,
            entitlement,
            threat_intel,
            config,
            os_platform: std::env::consts::OS.to_string(),
            os_arch: std::env::consts::ARCH.to_string(),
            autostart_enabled,
            remote_edge_token_configured: self.secret_store.has_remote_edge_admin_token(),
            has_last_purple_report,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_persists_with_0600_unix_permissions_and_zero_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("evonet-security").join("config.json");
        let cfg = DesktopSecurityConfig {
            proxy_port: 8199,
            upstream_url: "http://127.0.0.1:11434".to_string(),
            proxy_autostart: false,
            dlp_mode: "sanitize".to_string(),
            license_path: Some("/opt/evonet/license.key".to_string()),
            portal_threat_intel_url: DEFAULT_PORTAL_THREAT_INTEL_URL.to_string(),
            remote_edge_url: "https://security.evonetai.cloud".to_string(),
        };

        save_config_to_path(&cfg_path, &cfg).expect("save config");
        let loaded = load_config_from_path(&cfg_path);
        assert_eq!(loaded, cfg);

        let raw = fs::read_to_string(&cfg_path).unwrap();
        assert!(!raw.contains("admin_token"));
        assert!(!raw.contains("secret"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "config.json must be strictly 0600 on Unix");
        }
    }

    #[test]
    fn upstream_url_validator_allows_https_and_loopback_and_blocks_ssrf() {
        assert!(validate_upstream_url("https://api.openai.com").is_ok());
        assert!(validate_upstream_url("https://api.anthropic.com/").is_ok());
        assert!(validate_upstream_url("http://127.0.0.1:11434").is_ok());
        assert!(validate_upstream_url("http://localhost:4000").is_ok());

        assert!(validate_upstream_url("http://169.254.169.254/latest").is_err());
        assert!(validate_upstream_url("https://metadata.google.internal").is_err());
        assert!(validate_upstream_url("file:///etc/passwd").is_err());
        assert!(validate_upstream_url("https://user:pass@api.openai.com").is_err());
        assert!(validate_upstream_url("").is_err());
    }
}
