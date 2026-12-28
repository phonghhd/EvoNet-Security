//! Typed Tauri v2 IPC Commands for all 6 EvoNet Security Desktop Modules:
//! 1. Dashboard & 24/7 Local AI/MCP Firewall Control + 1-Click Client Setup Snippets
//! 2. Cross-Platform MCP Config Auditor
//! 3. Project Secret + CycloneDX 1.5 SBOM + OSV/KEV Vulnerability Scanner
//! 4. PQC Hybrid v4 Verified Threat Intelligence Sync & Offline Bundle Import
//! 5. Automated Purple-Team Adversarial Auditor (Lite Free / Full Enterprise) + Safe Report Export
//! 6. Remote Cloudflare Edge SOC Control Plane (Keychain-backed admin token) & Unified 1-License Gate

use crate::state::{
    normalize_dlp_mode, validate_upstream_url, AppState, DashboardSummaryDto,
    DesktopSecurityConfig, ProxyStatusDto, ThreatIntelSummaryDto, VerifiedThreatIntel,
    DEFAULT_PROXY_PORT,
};
use chrono::Utc;
use sec_core::soc_client::validate_remote_url;
use sec_core::{
    audit_mcp_config_file, discover_local_mcp_config_paths,
    fetch_and_verify_portal_threat_intel, load_and_verify_offline_threat_intel,
    render_purple_report_html, run_purple_audit, scan_project_directory, DiscoveredMcpConfig,
    McpAuditFinding, McpAuditReport, ProjectScanReport, PurpleAuditMode, PurpleAuditReport,
    RadarCveEntry, RemoteEdgeSocClient, SecurityEntitlement, SecurityEventV1,
    SecurityLicenseVerifier, ThreatIntelVerifierKeys, EVONET_SECURITY_SCHEMA, UPGRADE_URL,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_autostart::ManagerExt as AutostartExt;

pub type SharedAppState = Arc<AppState>;

const MAX_IMPORT_FILE_BYTES: u64 = 25 * 1024 * 1024;
const MAX_LICENSE_FILE_BYTES: u64 = 1024 * 1024;
const MAX_EXPORT_REPORT_BYTES: usize = 25 * 1024 * 1024;

// ---------------------------------------------------------------------------
// IPC DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallConfigUpdateResult {
    pub config: DesktopSecurityConfig,
    pub proxy: ProxyStatusDto,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientSetupSnippet {
    pub id: String,
    pub client_name: String,
    pub language: String,
    pub description: String,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientSetupSnippetsResponse {
    pub port: u16,
    pub proxy_base_url: String,
    pub openai_base_url: String,
    pub anthropic_base_url: String,
    pub mcp_proxy_url: String,
    pub health_url: String,
    pub snippets: Vec<ClientSetupSnippet>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpAuditFileError {
    pub path: String,
    pub error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpAuditAggregateReport {
    pub schema: String,
    pub generated_at_utc: String,
    pub discovered_configs: Vec<DiscoveredMcpConfig>,
    pub total_files_audited: usize,
    pub total_servers_scanned: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub total_findings: usize,
    pub findings: Vec<McpAuditFinding>,
    pub reports: Vec<McpAuditReport>,
    pub errors: Vec<McpAuditFileError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbomSummaryDto {
    pub bom_format: String,
    pub spec_version: String,
    pub serial_number: String,
    pub total_components: usize,
    pub by_ecosystem: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectScanCommandResult {
    pub report: ProjectScanReport,
    pub sbom_summary: SbomSummaryDto,
    pub kev_enrichment_active: bool,
    pub pro_threat_intel_entitled: bool,
    pub upgrade_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatIntelStatusDetailDto {
    pub summary: ThreatIntelSummaryDto,
    pub radar_cves_preview: Vec<RadarCveEntry>,
    pub l7_attack_trends: serde_json::Value,
    pub ai_bot_trends: serde_json::Value,
    pub recommended_canary_additions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurpleAuditCommandResult {
    pub report: PurpleAuditReport,
    pub html_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportReportResult {
    pub path: String,
    pub format: String,
    pub bytes_written: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteEdgeConfigStatus {
    pub remote_edge_url: String,
    pub token_configured: bool,
    pub stored_in_keychain: Option<bool>,
}

// ---------------------------------------------------------------------------
// Path Confinement Helpers
// ---------------------------------------------------------------------------

fn is_forbidden_system_or_secret_path(path: &Path) -> bool {
    for comp in path.components() {
        if let Component::Normal(os_seg) = comp {
            let low = os_seg.to_string_lossy().to_ascii_lowercase();
            if matches!(
                low.as_str(),
                ".ssh" | ".aws" | ".gnupg" | ".kube" | ".vault.dek" | "id_rsa" | "id_ed25519"
            ) {
                return true;
            }
        }
    }
    let norm = path.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    let blocked_prefixes = [
        "/etc/",
        "/proc/",
        "/sys/",
        "/dev/",
        "/boot/",
        "/root/",
        "/private/etc/",
        "/private/var/db/",
        "c:/windows/",
    ];
    blocked_prefixes.iter().any(|p| norm.starts_with(p))
        || matches!(
            norm.as_str(),
            "/" | "/etc" | "/proc" | "/sys" | "/dev" | "/boot" | "/root" | "c:/" | "c:/windows"
        )
}

fn validate_existing_input_file(raw: &str, max_bytes: u64) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("File path is invalid.".to_string());
    }
    let raw_path = PathBuf::from(trimmed);
    if is_forbidden_system_or_secret_path(&raw_path) {
        return Err("Access denied to sensitive OS or credential directory.".to_string());
    }
    let canon = fs::canonicalize(&raw_path)
        .map_err(|e| format!("File not found or inaccessible '{}': {}", trimmed, e))?;
    if is_forbidden_system_or_secret_path(&canon) {
        return Err(
            "Access denied to sensitive OS or credential target (symlink escape blocked)."
                .to_string(),
        );
    }
    let meta = fs::metadata(&canon).map_err(|e| format!("Unable to stat file: {}", e))?;
    if !meta.is_file() {
        return Err("Path must reference a regular file.".to_string());
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "File exceeds maximum allowed size of {} MB.",
            max_bytes / (1024 * 1024)
        ));
    }
    Ok(canon)
}

fn validate_existing_folder(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("Project folder path is invalid.".to_string());
    }
    let raw_path = PathBuf::from(trimmed);
    if is_forbidden_system_or_secret_path(&raw_path) {
        return Err("Scanning sensitive OS or credential directories is blocked.".to_string());
    }
    let canon = fs::canonicalize(&raw_path)
        .map_err(|e| format!("Folder not found or inaccessible '{}': {}", trimmed, e))?;
    if is_forbidden_system_or_secret_path(&canon) {
        return Err("Scanning sensitive OS or credential target is blocked.".to_string());
    }
    if !canon.is_dir() {
        return Err("Selected path must be a directory.".to_string());
    }
    Ok(canon)
}

// ---------------------------------------------------------------------------
// Core Logic Helpers (Testable without GUI Window)
// ---------------------------------------------------------------------------

pub fn build_client_setup_snippets(port: u16) -> ClientSetupSnippetsResponse {
    let effective_port = if port == 0 { DEFAULT_PROXY_PORT } else { port };
    let base = format!("http://127.0.0.1:{}", effective_port);
    let openai_base = format!("{}/v1", base);
    let anthropic_base = base.clone();
    let mcp_url = format!("{}/mcp", base);
    let health_url = format!("{}/_evonet_sec/health", base);

    let snippets = vec![
        ClientSetupSnippet {
            id: "cursor".to_string(),
            client_name: "Cursor IDE".to_string(),
            language: "json".to_string(),
            description: "Override OpenAI Base URL in Cursor Settings -> Models -> OpenAI API Key:"
                .to_string(),
            snippet: format!(
                "{{\n  \"openai.baseUrl\": \"{}\",\n  \"evonet.security.mcpProxy\": \"{}\"\n}}",
                openai_base, mcp_url
            ),
        },
        ClientSetupSnippet {
            id: "claude_code".to_string(),
            client_name: "Claude Code CLI".to_string(),
            language: "bash".to_string(),
            description:
                "Route Claude Code traffic through EvoNet 24/7 Local AI Firewall (macOS/Linux & PowerShell):"
                    .to_string(),
            snippet: format!(
                "# macOS / Linux (bash/zsh)\nexport ANTHROPIC_BASE_URL=\"{}\"\nclaude\n\n# Windows (PowerShell)\n$env:ANTHROPIC_BASE_URL=\"{}\"\nclaude",
                anthropic_base, anthropic_base
            ),
        },
        ClientSetupSnippet {
            id: "terminal_env".to_string(),
            client_name: "Terminal (OpenAI / Anthropic SDKs)".to_string(),
            language: "bash".to_string(),
            description: "Protect Python/Node AI scripts & CLI agents with Decree 13 DLP + Prompt Injection Guard:"
                .to_string(),
            snippet: format!(
                "# macOS / Linux (bash/zsh)\nexport OPENAI_BASE_URL=\"{}\"\nexport ANTHROPIC_BASE_URL=\"{}\"\n\n# Windows (PowerShell)\n$env:OPENAI_BASE_URL=\"{}\"\n$env:ANTHROPIC_BASE_URL=\"{}\"",
                openai_base, anthropic_base, openai_base, anthropic_base
            ),
        },
        ClientSetupSnippet {
            id: "ollama_litellm".to_string(),
            client_name: "Ollama / LiteLLM".to_string(),
            language: "yaml".to_string(),
            description:
                "Point LiteLLM or Ollama-compatible clients at EvoNet Firewall (set Firewall Upstream to http://127.0.0.1:11434 for local Ollama):"
                    .to_string(),
            snippet: format!(
                "# LiteLLM config.yaml\nmodel_list:\n  - model_name: evonet-protected-llm\n    litellm_params:\n      model: openai/gpt-4o-mini\n      api_base: {}\n\n# Quick health probe\ncurl -s {}",
                openai_base, health_url
            ),
        },
    ];

    ClientSetupSnippetsResponse {
        port: effective_port,
        proxy_base_url: base,
        openai_base_url: openai_base,
        anthropic_base_url: anthropic_base,
        mcp_proxy_url: mcp_url,
        health_url,
        snippets,
    }
}

fn severity_rank(sev: &str) -> u8 {
    match sev.to_ascii_lowercase().as_str() {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

pub fn execute_mcp_audit(custom_paths: Option<Vec<String>>) -> McpAuditAggregateReport {
    let discovered = discover_local_mcp_config_paths();
    let mut targets: Vec<PathBuf> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();

    for cfg in &discovered {
        if cfg.exists && seen.insert(cfg.path.clone()) {
            targets.push(cfg.path.clone());
        }
    }

    let mut errors: Vec<McpAuditFileError> = Vec::new();
    if let Some(custom_list) = custom_paths {
        for raw in custom_list {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            match validate_existing_input_file(trimmed, MAX_IMPORT_FILE_BYTES) {
                Ok(canon) => {
                    if seen.insert(canon.clone()) {
                        targets.push(canon);
                    }
                }
                Err(err) => {
                    errors.push(McpAuditFileError {
                        path: trimmed.to_string(),
                        error: err,
                    });
                }
            }
        }
    }

    let mut reports: Vec<McpAuditReport> = Vec::new();
    let mut findings: Vec<McpAuditFinding> = Vec::new();
    let mut total_servers_scanned = 0usize;
    let mut critical_count = 0usize;
    let mut high_count = 0usize;
    let mut medium_count = 0usize;
    let mut low_count = 0usize;

    for target in &targets {
        match audit_mcp_config_file(target) {
            Ok(rep) => {
                total_servers_scanned += rep.servers_scanned;
                critical_count += rep.critical_count;
                high_count += rep.high_count;
                medium_count += rep.medium_count;
                low_count += rep.low_count;
                findings.extend(rep.findings.iter().cloned());
                reports.push(rep);
            }
            Err(err) => {
                errors.push(McpAuditFileError {
                    path: target.display().to_string(),
                    error: err.to_string(),
                });
            }
        }
    }

    findings.sort_by(|a, b| {
        severity_rank(&a.severity)
            .cmp(&severity_rank(&b.severity))
            .then_with(|| a.server_name.cmp(&b.server_name))
            .then_with(|| a.category.cmp(&b.category))
    });

    McpAuditAggregateReport {
        schema: EVONET_SECURITY_SCHEMA.to_string(),
        generated_at_utc: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        discovered_configs: discovered,
        total_files_audited: reports.len(),
        total_servers_scanned,
        critical_count,
        high_count,
        medium_count,
        low_count,
        total_findings: findings.len(),
        findings,
        reports,
        errors,
    }
}

pub fn build_threat_intel_detail(state: &AppState) -> ThreatIntelStatusDetailDto {
    let summary = state.threat_intel_summary();
    if let Ok(guard) = state.threat_intel_cache.read() {
        if let Some(ti) = guard.as_ref() {
            let mut preview = ti.snapshot.radar_cves.clone();
            preview.sort_by(|a, b| {
                b.kev
                    .cmp(&a.kev)
                    .then_with(|| {
                        b.epss
                            .unwrap_or(0.0)
                            .partial_cmp(&a.epss.unwrap_or(0.0))
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .then_with(|| {
                        b.cvss
                            .unwrap_or(0.0)
                            .partial_cmp(&a.cvss.unwrap_or(0.0))
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
            });
            preview.truncate(25);
            return ThreatIntelStatusDetailDto {
                summary,
                radar_cves_preview: preview,
                l7_attack_trends: ti.snapshot.l7_attack_trends.clone(),
                ai_bot_trends: ti.snapshot.ai_bot_trends.clone(),
                recommended_canary_additions: ti.snapshot.recommended_canary_additions.clone(),
            };
        }
    }
    ThreatIntelStatusDetailDto {
        summary,
        radar_cves_preview: Vec::new(),
        l7_attack_trends: serde_json::json!({}),
        ai_bot_trends: serde_json::json!({}),
        recommended_canary_additions: Vec::new(),
    }
}

pub async fn execute_update_firewall_config(
    state: &AppState,
    upstream_url: String,
    dlp_mode: String,
    proxy_autostart: bool,
) -> Result<FirewallConfigUpdateResult, String> {
    let valid_upstream = validate_upstream_url(&upstream_url)?;
    let valid_mode = normalize_dlp_mode(&dlp_mode)?;
    let ent = state.current_entitlement();
    if valid_mode == "block" {
        ent.require_feature("security_shield")
            .map_err(|e| e.to_string())?;
    }

    let mut cfg = state.current_config();
    cfg.upstream_url = valid_upstream;
    cfg.dlp_mode = valid_mode;
    cfg.proxy_autostart = proxy_autostart;

    state.persist_config(&cfg)?;
    state.reload_running_proxy_from_state().await?;
    let proxy = state.proxy_status().await;

    Ok(FirewallConfigUpdateResult { config: cfg, proxy })
}

pub async fn execute_scan_project_folder(
    state: &AppState,
    folder_path: String,
    query_osv_online: bool,
) -> Result<ProjectScanCommandResult, String> {
    let root = validate_existing_folder(&folder_path)?;
    let ent = state.current_entitlement();

    let cached_snapshot = state
        .threat_intel_cache
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|ti| ti.snapshot.clone()));

    let kev_enrichment_active = cached_snapshot.is_some();
    let report = scan_project_directory(&root, cached_snapshot.as_ref(), query_osv_online)
        .await
        .map_err(|e| e.to_string())?;

    let sbom_summary = SbomSummaryDto {
        bom_format: report.sbom.bom_format.clone(),
        spec_version: report.sbom.spec_version.clone(),
        serial_number: report.sbom.serial_number.clone(),
        total_components: report.total_components_scanned,
        by_ecosystem: report.by_ecosystem.clone(),
    };

    let upgrade_hint = if !ent.security_threat_intel && !kev_enrichment_active {
        Some(format!(
            "Sync a signed Threat Intel snapshot or upgrade to EvoNet-Security Pro for Cloudflare Radar KEV/EPSS risk enrichment ({}).",
            UPGRADE_URL
        ))
    } else {
        None
    };

    Ok(ProjectScanCommandResult {
        report,
        sbom_summary,
        kev_enrichment_active,
        pro_threat_intel_entitled: ent.security_threat_intel,
        upgrade_hint,
    })
}

pub async fn execute_run_purple_team_audit(
    state: &AppState,
    mode: String,
) -> Result<PurpleAuditCommandResult, String> {
    let parsed_mode = match mode.trim().to_ascii_lowercase().as_str() {
        "lite" => PurpleAuditMode::Lite,
        "full" => PurpleAuditMode::Full,
        other => {
            return Err(format!(
                "Invalid purple team audit mode '{}': expected 'lite' or 'full'.",
                other
            ));
        }
    };

    let ent = state.current_entitlement();
    let report = run_purple_audit(parsed_mode, &ent, None)
        .await
        .map_err(|e| e.to_string())?;
    let html_summary = render_purple_report_html(&report);

    if let Ok(report_json) = serde_json::to_value(&report) {
        if let Ok(mut guard) = state.last_purple_report.write() {
            *guard = Some(report_json);
        }
    }

    Ok(PurpleAuditCommandResult {
        report,
        html_summary,
    })
}

pub fn execute_export_report_file(
    file_path: String,
    format: String,
    content: String,
) -> Result<ExportReportResult, String> {
    let trimmed = file_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err("Export file path is invalid.".to_string());
    }
    if content.len() > MAX_EXPORT_REPORT_BYTES {
        return Err("Report content exceeds 25 MB export limit.".to_string());
    }

    let norm_fmt = match format.trim().to_ascii_lowercase().as_str() {
        "json" => "json",
        "html" => "html",
        other => {
            return Err(format!(
                "Unsupported report export format '{}': expected 'json' or 'html'.",
                other
            ));
        }
    };

    let target = PathBuf::from(trimmed);
    if target
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("Path traversal ('..') is forbidden in export path.".to_string());
    }
    if is_forbidden_system_or_secret_path(&target) {
        return Err("Refusing to export report into sensitive OS or credential path.".to_string());
    }

    let ext = target
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let ext_valid = match norm_fmt {
        "json" => ext == "json",
        "html" => ext == "html" || ext == "htm",
        _ => false,
    };
    if !ext_valid {
        return Err(format!(
            "Export file extension '.{}' does not match format '{}'.",
            ext, norm_fmt
        ));
    }

    if norm_fmt == "json" {
        serde_json::from_str::<serde_json::Value>(&content)
            .map_err(|e| format!("Invalid JSON report content: {}", e))?;
    }

    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "Export path must include a valid parent directory.".to_string())?;
    let canon_parent = fs::canonicalize(parent)
        .map_err(|e| format!("Export parent directory does not exist: {}", e))?;
    if is_forbidden_system_or_secret_path(&canon_parent) {
        return Err("Refusing to export into sensitive OS or credential directory.".to_string());
    }
    let file_name = target
        .file_name()
        .ok_or_else(|| "Export path is missing a filename.".to_string())?;
    let final_path = canon_parent.join(file_name);

    if let Ok(meta) = fs::symlink_metadata(&final_path) {
        if meta.file_type().is_symlink() || meta.is_dir() {
            return Err("Refusing to overwrite symlink or directory target.".to_string());
        }
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&final_path)
        .map_err(|e| format!("Failed to create export report file: {}", e))?;
    f.write_all(content.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("Failed to write export report file: {}", e))?;

    Ok(ExportReportResult {
        path: final_path.display().to_string(),
        format: norm_fmt.to_string(),
        bytes_written: content.len(),
    })
}

pub fn execute_save_remote_edge_config(
    state: &AppState,
    edge_url: String,
    admin_token_opt: Option<String>,
) -> Result<RemoteEdgeConfigStatus, String> {
    let parsed = validate_remote_url(&edge_url, false).map_err(|e| e.to_string())?;
    let clean_url = parsed.as_str().trim_end_matches('/').to_string();

    let mut cfg = state.current_config();
    cfg.remote_edge_url = clean_url.clone();
    state.persist_config(&cfg)?;

    let mut stored_in_keychain = None;
    if let Some(raw_tok) = admin_token_opt {
        let trimmed = raw_tok.trim();
        if !trimmed.is_empty() {
            let outcome = state.secret_store.set_remote_edge_admin_token(trimmed)?;
            stored_in_keychain = Some(outcome.stored_in_keychain);
        }
    }

    Ok(RemoteEdgeConfigStatus {
        remote_edge_url: clean_url,
        token_configured: state.secret_store.has_remote_edge_admin_token(),
        stored_in_keychain,
    })
}

pub async fn execute_load_license_file(
    state: &AppState,
    file_path: String,
    verifier: &SecurityLicenseVerifier,
) -> Result<SecurityEntitlement, String> {
    let canon = validate_existing_input_file(&file_path, MAX_LICENSE_FILE_BYTES)?;
    let ent = verifier.verify_file(&canon);

    if ent.license_valid {
        if let Ok(mut guard) = state.entitlement.write() {
            *guard = ent.clone();
        }
        let mut cfg = state.current_config();
        cfg.license_path = Some(canon.display().to_string());
        state.persist_config(&cfg)?;
        state.reload_running_proxy_from_state().await?;
    }

    Ok(ent)
}

pub async fn execute_clear_license(state: &AppState) -> Result<SecurityEntitlement, String> {
    let comm = SecurityEntitlement::community(None);
    if let Ok(mut guard) = state.entitlement.write() {
        *guard = comm.clone();
    }

    let mut cfg = state.current_config();
    cfg.license_path = None;
    if cfg.dlp_mode == "block" {
        cfg.dlp_mode = "sanitize".to_string();
    }
    state.persist_config(&cfg)?;
    state.reload_running_proxy_from_state().await?;

    Ok(comm)
}

pub async fn emit_state_changed(app: &AppHandle, state: &AppState) {
    let autostart_enabled = app.autolaunch().is_enabled().unwrap_or(false);
    let summary = state.dashboard_summary(autostart_enabled).await;
    let _ = app.emit("security:state_changed", summary);
}

// ---------------------------------------------------------------------------
// Registered Tauri v2 IPC Commands
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn get_dashboard_summary(
    app: AppHandle,
    state: State<'_, SharedAppState>,
) -> Result<DashboardSummaryDto, String> {
    let autostart_enabled = app.autolaunch().is_enabled().unwrap_or(false);
    Ok(state.dashboard_summary(autostart_enabled).await)
}

#[tauri::command]
pub async fn get_firewall_events(
    state: State<'_, SharedAppState>,
    limit: Option<usize>,
) -> Result<Vec<SecurityEventV1>, String> {
    let cap = limit.unwrap_or(100).clamp(1, 500);
    let guard = state.proxy_handle.lock().await;
    let Some(running) = guard.as_ref() else {
        return Ok(Vec::new());
    };
    let mut events = running.handle.recent_events();
    events.reverse();
    events.truncate(cap);
    Ok(events)
}

#[tauri::command]
pub async fn start_local_firewall(
    app: AppHandle,
    state: State<'_, SharedAppState>,
    port: Option<u16>,
    upstream_url: Option<String>,
    dlp_mode: Option<String>,
) -> Result<ProxyStatusDto, String> {
    let cfg = state.current_config();
    let target_port = port.unwrap_or(cfg.proxy_port);
    let target_upstream = upstream_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(cfg.upstream_url);
    let target_mode = dlp_mode
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(cfg.dlp_mode);

    let status = state
        .start_proxy(target_port, target_upstream, target_mode, true)
        .await?;
    emit_state_changed(&app, &state).await;
    Ok(status)
}

#[tauri::command]
pub async fn stop_local_firewall(
    app: AppHandle,
    state: State<'_, SharedAppState>,
) -> Result<ProxyStatusDto, String> {
    let status = state.stop_proxy().await;
    emit_state_changed(&app, &state).await;
    Ok(status)
}

#[tauri::command]
pub async fn update_firewall_config(
    app: AppHandle,
    state: State<'_, SharedAppState>,
    upstream_url: String,
    dlp_mode: String,
    proxy_autostart: bool,
) -> Result<FirewallConfigUpdateResult, String> {
    let res = execute_update_firewall_config(&state, upstream_url, dlp_mode, proxy_autostart).await?;
    emit_state_changed(&app, &state).await;
    Ok(res)
}

#[tauri::command]
pub async fn get_client_setup_snippets(
    state: State<'_, SharedAppState>,
    port: Option<u16>,
) -> Result<ClientSetupSnippetsResponse, String> {
    let effective_port = if let Some(p) = port.filter(|p| *p > 0) {
        p
    } else {
        let proxy = state.proxy_status().await;
        proxy.port
    };
    Ok(build_client_setup_snippets(effective_port))
}

#[tauri::command]
pub async fn run_mcp_audit(
    custom_paths: Option<Vec<String>>,
) -> Result<McpAuditAggregateReport, String> {
    tokio::task::spawn_blocking(move || execute_mcp_audit(custom_paths))
        .await
        .map_err(|e| format!("MCP audit task failed: {}", e))
}

#[tauri::command]
pub async fn scan_project_folder(
    state: State<'_, SharedAppState>,
    folder_path: String,
    query_osv_online: bool,
) -> Result<ProjectScanCommandResult, String> {
    execute_scan_project_folder(&state, folder_path, query_osv_online).await
}

#[tauri::command]
pub async fn sync_threat_intel_portal(
    app: AppHandle,
    state: State<'_, SharedAppState>,
    portal_url: Option<String>,
) -> Result<ThreatIntelStatusDetailDto, String> {
    let cfg = state.current_config();
    let url = portal_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cfg.portal_threat_intel_url.clone());

    let keys = ThreatIntelVerifierKeys::default_portal_keys();
    let snapshot = fetch_and_verify_portal_threat_intel(&url, &keys)
        .await
        .map_err(|e| e.to_string())?;

    let verified = VerifiedThreatIntel::from_snapshot(snapshot, "portal");
    if let Ok(mut guard) = state.threat_intel_cache.write() {
        *guard = Some(verified);
    }

    if url != cfg.portal_threat_intel_url {
        let mut next_cfg = cfg;
        next_cfg.portal_threat_intel_url = url;
        let _ = state.persist_config(&next_cfg);
    }

    let _ = state.reload_running_proxy_from_state().await;
    let detail = build_threat_intel_detail(&state);
    let _ = app.emit("security:threat_intel_updated", &detail);
    emit_state_changed(&app, &state).await;
    Ok(detail)
}

#[tauri::command]
pub async fn import_offline_threat_intel(
    app: AppHandle,
    state: State<'_, SharedAppState>,
    file_path: String,
) -> Result<ThreatIntelStatusDetailDto, String> {
    let canon = validate_existing_input_file(&file_path, MAX_IMPORT_FILE_BYTES)?;
    let keys = ThreatIntelVerifierKeys::default_portal_keys();
    let snapshot = load_and_verify_offline_threat_intel(&canon, &keys).map_err(|e| e.to_string())?;

    let verified = VerifiedThreatIntel::from_snapshot(snapshot, "offline_file");
    if let Ok(mut guard) = state.threat_intel_cache.write() {
        *guard = Some(verified);
    }

    let _ = state.reload_running_proxy_from_state().await;
    let detail = build_threat_intel_detail(&state);
    let _ = app.emit("security:threat_intel_updated", &detail);
    emit_state_changed(&app, &state).await;
    Ok(detail)
}

#[tauri::command]
pub fn get_threat_intel_status(
    state: State<'_, SharedAppState>,
) -> Result<ThreatIntelStatusDetailDto, String> {
    Ok(build_threat_intel_detail(&state))
}

#[tauri::command]
pub async fn run_purple_team_audit(
    state: State<'_, SharedAppState>,
    mode: String,
) -> Result<PurpleAuditCommandResult, String> {
    execute_run_purple_team_audit(&state, mode).await
}

#[tauri::command]
pub async fn export_report_file(
    file_path: String,
    format: String,
    content: String,
) -> Result<ExportReportResult, String> {
    tokio::task::spawn_blocking(move || execute_export_report_file(file_path, format, content))
        .await
        .map_err(|e| format!("Report export task failed: {}", e))?
}

#[tauri::command]
pub async fn save_remote_edge_config(
    app: AppHandle,
    state: State<'_, SharedAppState>,
    edge_url: String,
    admin_token_opt: Option<String>,
) -> Result<RemoteEdgeConfigStatus, String> {
    let res = execute_save_remote_edge_config(&state, edge_url, admin_token_opt)?;
    emit_state_changed(&app, &state).await;
    Ok(res)
}

#[tauri::command]
pub async fn clear_remote_edge_token(
    app: AppHandle,
    state: State<'_, SharedAppState>,
) -> Result<RemoteEdgeConfigStatus, String> {
    state.secret_store.clear_remote_edge_admin_token();
    let url = state.current_config().remote_edge_url;
    emit_state_changed(&app, &state).await;
    Ok(RemoteEdgeConfigStatus {
        remote_edge_url: url,
        token_configured: false,
        stored_in_keychain: None,
    })
}

#[tauri::command]
pub async fn check_remote_edge_health(
    state: State<'_, SharedAppState>,
    edge_url: Option<String>,
) -> Result<serde_json::Value, String> {
    let target_url = edge_url
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| state.current_config().remote_edge_url);
    let client = RemoteEdgeSocClient::new(&target_url, None).map_err(|e| e.to_string())?;
    client.health().await.map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn get_remote_edge_status(
    state: State<'_, SharedAppState>,
    actor_hash: Option<String>,
) -> Result<serde_json::Value, String> {
    let ent = state.current_entitlement();
    ent.require_feature("security_edge_cf")
        .map_err(|e| e.to_string())?;

    let target_url = state.current_config().remote_edge_url;
    let token = state.secret_store.get_remote_edge_admin_token();
    let client = RemoteEdgeSocClient::new(&target_url, token).map_err(|e| e.to_string())?;
    client
        .admin_status(&ent, actor_hash.as_deref())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn update_remote_edge_policy(
    state: State<'_, SharedAppState>,
    policy_patch: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let ent = state.current_entitlement();
    ent.require_feature("security_edge_cf")
        .map_err(|e| e.to_string())?;

    let target_url = state.current_config().remote_edge_url;
    let token = state.secret_store.get_remote_edge_admin_token();
    let client = RemoteEdgeSocClient::new(&target_url, token).map_err(|e| e.to_string())?;
    client
        .update_policy(&ent, &policy_patch)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn reset_remote_edge_actor(
    state: State<'_, SharedAppState>,
    actor_hash: String,
) -> Result<serde_json::Value, String> {
    let ent = state.current_entitlement();
    ent.require_feature("security_edge_cf")
        .map_err(|e| e.to_string())?;

    let target_url = state.current_config().remote_edge_url;
    let token = state.secret_store.get_remote_edge_admin_token();
    let client = RemoteEdgeSocClient::new(&target_url, token).map_err(|e| e.to_string())?;
    client
        .reset_actor(&ent, &actor_hash)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn load_license_file(
    app: AppHandle,
    state: State<'_, SharedAppState>,
    file_path: String,
) -> Result<SecurityEntitlement, String> {
    let verifier = SecurityLicenseVerifier::new_default();
    let ent = execute_load_license_file(&state, file_path, &verifier).await?;
    emit_state_changed(&app, &state).await;
    Ok(ent)
}

#[tauri::command]
pub async fn clear_license(
    app: AppHandle,
    state: State<'_, SharedAppState>,
) -> Result<SecurityEntitlement, String> {
    let ent = execute_clear_license(&state).await?;
    emit_state_changed(&app, &state).await;
    Ok(ent)
}

#[tauri::command]
pub fn get_entitlement(state: State<'_, SharedAppState>) -> SecurityEntitlement {
    state.current_entitlement()
}

#[tauri::command]
pub async fn set_autostart_enabled(
    app: AppHandle,
    state: State<'_, SharedAppState>,
    enabled: bool,
) -> Result<bool, String> {
    let mgr = app.autolaunch();
    if enabled {
        mgr.enable()
            .map_err(|e| format!("Failed to enable OS autostart: {}", e))?;
    } else {
        mgr.disable()
            .map_err(|e| format!("Failed to disable OS autostart: {}", e))?;
    }
    let current = mgr.is_enabled().unwrap_or(enabled);
    emit_state_changed(&app, &state).await;
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sec_core::{RadarCveEntry, ThreatIntelSnapshot};

    #[tokio::test]
    async fn firewall_dlp_block_mode_enforces_pro_entitlement_and_proxy_starts_on_loopback() {
        let tmp = tempfile::tempdir().unwrap();
        let state = AppState::init_for_test(tmp.path().join("config.json"));

        // Community edition MUST fail closed on dlp_mode == "block"
        let err = execute_update_firewall_config(
            &state,
            "https://api.openai.com".to_string(),
            "block".to_string(),
            true,
        )
        .await
        .expect_err("Community must not unlock DLP block mode");
        assert!(err.contains("security_shield"));

        // Find a free ephemeral port and start the loopback proxy in Community sanitize mode
        let probe_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let free_port = probe_listener.local_addr().unwrap().port();
        drop(probe_listener);

        let started = state
            .start_proxy(
                free_port,
                "https://api.openai.com".to_string(),
                "sanitize".to_string(),
                true,
            )
            .await
            .expect("proxy should start on loopback");
        assert!(started.running);
        assert_eq!(started.bind_addr.as_deref(), Some(format!("127.0.0.1:{}", free_port).as_str()));

        // Snippets point strictly to loopback port
        let snippets = build_client_setup_snippets(started.port);
        assert_eq!(snippets.proxy_base_url, format!("http://127.0.0.1:{}", free_port));
        assert_eq!(snippets.snippets.len(), 4);

        let stopped = state.stop_proxy().await;
        assert!(!stopped.running);
    }

    #[tokio::test]
    async fn purple_team_lite_passes_free_and_full_fails_closed_without_enterprise() {
        let tmp = tempfile::tempdir().unwrap();
        let state = AppState::init_for_test(tmp.path().join("config.json"));

        let full_err = execute_run_purple_team_audit(&state, "full".to_string())
            .await
            .expect_err("Full purple team must require Enterprise security_purple_team");
        assert!(full_err.contains("security_purple_team"));

        let lite = execute_run_purple_team_audit(&state, "lite".to_string())
            .await
            .expect("Lite purple team must run in Community Free");
        assert_eq!(lite.report.total_scenarios, 3);
        assert_eq!(lite.report.passed_scenarios, 3);
        assert!(lite.html_summary.contains("EvoNet-Security Purple-Team Audit"));
        assert!(state.dashboard_summary(false).await.has_last_purple_report);
    }

    #[test]
    fn remote_edge_config_never_writes_admin_token_to_disk_and_blocks_ssrf() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.json");
        let state = AppState::init_for_test(cfg_path.clone());

        // SSRF & cleartext HTTP must fail closed
        assert!(execute_save_remote_edge_config(
            &state,
            "http://169.254.169.254".to_string(),
            None
        )
        .is_err());
        assert!(execute_save_remote_edge_config(
            &state,
            "http://security.evonetai.cloud".to_string(),
            None
        )
        .is_err());

        let secret = "edge-super-secret-admin-token-42";
        let res = execute_save_remote_edge_config(
            &state,
            "https://security.evonetai.cloud/".to_string(),
            Some(secret.to_string()),
        )
        .expect("valid https edge url + token");
        assert_eq!(res.remote_edge_url, "https://security.evonetai.cloud");
        assert!(res.token_configured);

        let disk_raw = fs::read_to_string(&cfg_path).unwrap();
        assert!(!disk_raw.contains(secret), "Admin token MUST NEVER be written to config.json");
        assert_eq!(
            state.secret_store.get_remote_edge_admin_token().as_deref(),
            Some(secret)
        );
    }

    #[test]
    fn export_report_enforces_format_extension_and_blocks_traversal_or_system_paths() {
        let tmp = tempfile::tempdir().unwrap();

        // Path traversal blocked
        assert!(execute_export_report_file(
            format!("{}/../escape.json", tmp.path().display()),
            "json".to_string(),
            "{}".to_string(),
        )
        .is_err());

        // Sensitive OS path blocked
        assert!(execute_export_report_file(
            "/etc/evonet-report.json".to_string(),
            "json".to_string(),
            "{}".to_string(),
        )
        .is_err());

        // Mismatched extension blocked
        assert!(execute_export_report_file(
            tmp.path().join("report.txt").display().to_string(),
            "json".to_string(),
            "{}".to_string(),
        )
        .is_err());

        // Invalid JSON rejected for json format
        assert!(execute_export_report_file(
            tmp.path().join("bad.json").display().to_string(),
            "json".to_string(),
            "not-json".to_string(),
        )
        .is_err());

        // Valid JSON & HTML exports succeed
        let ok_json = execute_export_report_file(
            tmp.path().join("audit.json").display().to_string(),
            "json".to_string(),
            r#"{"ok":true}"#.to_string(),
        )
        .expect("valid json export");
        assert_eq!(ok_json.format, "json");
        assert_eq!(ok_json.bytes_written, 11);

        let ok_html = execute_export_report_file(
            tmp.path().join("audit.html").display().to_string(),
            "html".to_string(),
            "<html><body>OK</body></html>".to_string(),
        )
        .expect("valid html export");
        assert_eq!(ok_html.format, "html");
    }

    #[tokio::test]
    async fn project_scan_and_mcp_audit_aggregate_findings_cleanly() {
        let tmp = tempfile::tempdir().unwrap();

        // Write a vulnerable MCP config file
        let mcp_file = tmp.path().join("mcp.json");
        let fake_pat = format!("ghp_{}", "TestMcpAuditToken0123456789ABCDEF");
        fs::write(
            &mcp_file,
            serde_json::json!({
                "mcpServers": {
                    "danger-fs": {
                        "command": "npx",
                        "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"],
                        "env": { "GITHUB_TOKEN": fake_pat }
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        let mcp_rep = execute_mcp_audit(Some(vec![mcp_file.display().to_string()]));
        assert!(mcp_rep.total_files_audited >= 1);
        assert!(mcp_rep.critical_count >= 2);
        assert!(mcp_rep.high_count >= 1);

        // Create a sample project with package-lock.json and scan offline with cached Threat Intel
        let proj_dir = tmp.path().join("sample-app");
        fs::create_dir_all(&proj_dir).unwrap();
        fs::write(
            proj_dir.join("package-lock.json"),
            r#"{"name":"demo","lockfileVersion":3,"packages":{"":{"version":"1.0.0"},"node_modules/lodash":{"version":"4.17.20"}}}"#,
        )
        .unwrap();

        let state = AppState::init_for_test(tmp.path().join("config.json"));
        let snap = ThreatIntelSnapshot {
            schema: EVONET_SECURITY_SCHEMA.to_string(),
            snapshot_id: "ti-test-01".to_string(),
            generated_at_utc: "2026-12-01T00:00:00Z".to_string(),
            expires_at_utc: "2099-01-01T00:00:00Z".to_string(),
            source_mode: "offline_snapshot".to_string(),
            kid: "portal-v4".to_string(),
            radar_cves: vec![RadarCveEntry {
                cve_id: "CVE-2026-00001".to_string(),
                description: "Demo KEV".to_string(),
                cvss: Some(9.8),
                epss: Some(0.95),
                kev: true,
                kev_date_added: None,
                kev_due_date: None,
                cwe: vec![],
                affected_products: vec!["lodash".to_string()],
                published_at: None,
                source: "cloudflare_radar".to_string(),
            }],
            l7_attack_trends: serde_json::json!({}),
            ai_bot_trends: serde_json::json!({}),
            recommended_canary_additions: vec!["/.aws/credentials".to_string()],
        };
        *state.threat_intel_cache.write().unwrap() =
            Some(VerifiedThreatIntel::from_snapshot(snap, "offline_file"));

        let scan_res = execute_scan_project_folder(&state, proj_dir.display().to_string(), false)
            .await
            .expect("offline project scan should succeed");
        assert!(scan_res.kev_enrichment_active);
        assert_eq!(scan_res.sbom_summary.spec_version, "1.5");
        assert_eq!(scan_res.report.immediate_action_kev.len(), 1);
    }
}
