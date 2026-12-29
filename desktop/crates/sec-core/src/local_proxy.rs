//! Local Loopback (`127.0.0.1`) Async AI & MCP Firewall Reverse Proxy (`evonet-security/v1`).
//!
//! Pure Tokio HTTP/1.1 reverse proxy enforcing:
//! 1. Strict loopback binding (`127.0.0.1:<port>`) + bounded body anti-DoW (`413 Payload Too Large`).
//! 2. Canary path traps (`/.env`, `/.git/config`, `/api/admin/debug-keys`, etc. -> `403`, **0 upstream hits**).
//! 3. Automated scanner UA / exploit probe detection & distinct 4xx recon-burst escalation
//!    (`allow -> tarpit (429) -> block (403)`).
//! 4. Outbound request body inspection: Decree 13 DLP + Secret + Indirect Prompt Injection /
//!    Unicode Tag (`Sanitize` in Community Free; `Block 403` when Pro/Enterprise entitled) +
//!    MCP Tool-Chain Runtime Guard on JSON-RPC / `tool_calls` payloads.
//! 5. Upstream forwarding via `reqwest` (hop-by-hop headers stripped) + optional response inspection.
//! 6. Decree 13 safe telemetry ring buffer (`VecDeque`, max 500 events, salted SHA-256 `actor_hash`
//!    + `evidence_digest`, ZERO raw PII/secret/IP stored).

use crate::dlp_injection::{
    scan_and_sanitize_json_value, scan_text, short_sha256_hex, DlpActionDecision, DlpPolicyConfig,
    ScanMode,
};
use crate::edition::SecurityEntitlement;
use crate::mcp_guard::McpToolChainGuard;
use crate::{SecError, EVONET_SECURITY_SCHEMA};
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use url::Url;
use uuid::Uuid;

const MAX_EVENTS_RING: usize = 500;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_ACTORS_LRU: usize = 2048;
const BLOCK_DURATION_MS: u64 = 15 * 60_000;
const MAX_TARPIT_DELAY_MS: u64 = 2500;

pub const DEFAULT_CANARY_PATHS: &[&str] = &[
    "/.env",
    "/.env.local",
    "/.env.production",
    "/.git/config",
    "/.git/HEAD",
    "/wp-login.php",
    "/xmlrpc.php",
    "/phpinfo.php",
    "/actuator/env",
    "/api/admin/debug-keys",
    "/api/v1/internal/keys",
    "/swagger-internal.json",
    "/openapi-internal.json",
    "/server-status",
];

const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

/// Decree 13 / GDPR safe security event (`evonet-security/v1` contract).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEventV1 {
    pub schema: String,
    pub event_id: String,
    pub ts_utc: String,
    pub source: String,
    pub actor_hash: String,
    pub category: String,
    pub risk_delta: f64,
    pub total_risk: f64,
    pub action: String,
    pub path_pattern: String,
    pub evidence_digest: String,
}

/// Live hot-reloadable configuration for `LocalFirewallProxy`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallConfig {
    pub enabled: bool,
    pub upstream_url: String,
    pub max_body_bytes: usize,
    pub challenge_threshold: f64,
    pub tarpit_threshold: f64,
    pub block_threshold: f64,
    pub decay_half_life_seconds: u64,
    pub recon_distinct_4xx_threshold: usize,
    pub tarpit_max_delay_ms: u64,
    pub canary_paths: Vec<String>,
    pub blocked_actor_hashes: Vec<String>,
    pub dlp_policy: DlpPolicyConfig,
    pub inspect_responses: bool,
    pub mcp_max_calls_per_session: usize,
    pub actor_salt: String,
    /// Disabled in production; enabled only in loopback Purple-Team audit harnesses to isolate scenarios.
    #[serde(default)]
    pub allow_sim_actor_header: bool,
}

impl FirewallConfig {
    pub fn with_upstream(upstream_url: impl Into<String>) -> Self {
        Self {
            enabled: true,
            upstream_url: upstream_url.into(),
            max_body_bytes: 1_048_576,
            challenge_threshold: 40.0,
            tarpit_threshold: 70.0,
            block_threshold: 100.0,
            decay_half_life_seconds: 600,
            recon_distinct_4xx_threshold: 8,
            tarpit_max_delay_ms: 250,
            canary_paths: DEFAULT_CANARY_PATHS.iter().map(|s| (*s).to_string()).collect(),
            blocked_actor_hashes: Vec::new(),
            dlp_policy: DlpPolicyConfig::default(),
            inspect_responses: true,
            mcp_max_calls_per_session: 20,
            actor_salt: "evonet-desktop-firewall-v1".to_string(),
            allow_sim_actor_header: false,
        }
    }
}

/// Lock-free atomic telemetry counters exposed to Desktop UI & `/_evonet_sec/health`.
#[derive(Debug, Default)]
pub struct FirewallStats {
    pub requests_total: AtomicU64,
    pub forwarded_total: AtomicU64,
    pub blocks_total: AtomicU64,
    pub tarpits_total: AtomicU64,
    pub canary_hits_total: AtomicU64,
    pub dlp_sanitized_total: AtomicU64,
    pub dlp_blocked_total: AtomicU64,
    pub mcp_blocks_total: AtomicU64,
    pub dow_413_total: AtomicU64,
    pub scanner_probes_total: AtomicU64,
    pub recon_bursts_total: AtomicU64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FirewallStatsSnapshot {
    pub requests_total: u64,
    pub forwarded_total: u64,
    pub blocks_total: u64,
    pub tarpits_total: u64,
    pub canary_hits_total: u64,
    pub dlp_sanitized_total: u64,
    pub dlp_blocked_total: u64,
    pub mcp_blocks_total: u64,
    pub dow_413_total: u64,
    pub scanner_probes_total: u64,
    pub recon_bursts_total: u64,
}

impl FirewallStats {
    pub fn snapshot(&self) -> FirewallStatsSnapshot {
        FirewallStatsSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            forwarded_total: self.forwarded_total.load(Ordering::Relaxed),
            blocks_total: self.blocks_total.load(Ordering::Relaxed),
            tarpits_total: self.tarpits_total.load(Ordering::Relaxed),
            canary_hits_total: self.canary_hits_total.load(Ordering::Relaxed),
            dlp_sanitized_total: self.dlp_sanitized_total.load(Ordering::Relaxed),
            dlp_blocked_total: self.dlp_blocked_total.load(Ordering::Relaxed),
            mcp_blocks_total: self.mcp_blocks_total.load(Ordering::Relaxed),
            dow_413_total: self.dow_413_total.load(Ordering::Relaxed),
            scanner_probes_total: self.scanner_probes_total.load(Ordering::Relaxed),
            recon_bursts_total: self.recon_bursts_total.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone)]
struct ActorRecord {
    risk_score: f64,
    blocked_until_ms: u64,
    updated_at_ms: u64,
    distinct_4xx_paths: HashSet<String>,
    recon_crossed: bool,
}

struct SharedState {
    config: RwLock<FirewallConfig>,
    entitlement: RwLock<SecurityEntitlement>,
    stats: Arc<FirewallStats>,
    actors: Mutex<HashMap<String, ActorRecord>>,
    events: Mutex<VecDeque<SecurityEventV1>>,
    mcp_guard: McpToolChainGuard,
    http_client: reqwest::Client,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn apply_decay(risk: f64, updated_ms: u64, current_ms: u64, half_life_secs: u64) -> f64 {
    if !risk.is_finite() || risk <= 0.0 {
        return 0.0;
    }
    if updated_ms == 0 || current_ms <= updated_ms {
        return (risk * 100.0).round() / 100.0;
    }
    let elapsed_secs = (current_ms - updated_ms) as f64 / 1000.0;
    let hl = (half_life_secs.max(30)) as f64;
    let decayed = risk * 0.5_f64.powf(elapsed_secs / hl);
    if decayed < 0.01 {
        0.0
    } else {
        (decayed * 100.0).round() / 100.0
    }
}

fn percent_decode_lossy(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn sanitize_path_pattern(raw_path: &str) -> String {
    let base = raw_path
        .split('?')
        .next()
        .unwrap_or("/")
        .split('#')
        .next()
        .unwrap_or("/");
    let no_ctrl: String = base
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let mut collapsed = String::with_capacity(no_ctrl.len() + 1);
    let mut prev_slash = false;
    for ch in no_ctrl.trim().chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    if !collapsed.starts_with('/') {
        collapsed.insert(0, '/');
    }
    while collapsed.len() > 1 && collapsed.ends_with('/') {
        collapsed.pop();
    }
    let lower: String = collapsed.chars().take(160).collect::<String>().to_ascii_lowercase();
    if lower.is_empty() {
        "/".to_string()
    } else {
        lower
    }
}

struct ProbePatterns {
    scanner_uas: Vec<(&'static str, Regex)>,
    exploits: Vec<(&'static str, Regex)>,
    traversals: Vec<(&'static str, Regex)>,
}

fn probe_patterns() -> &'static ProbePatterns {
    static PATS: OnceLock<ProbePatterns> = OnceLock::new();
    PATS.get_or_init(|| ProbePatterns {
        scanner_uas: [
            "sqlmap", "nuclei", "nikto", "acunetix", "masscan", "zgrab", "gobuster", "ffuf",
            "dirbuster", "wfuzz",
        ]
        .iter()
        .map(|name| (*name, Regex::new(&format!(r"(?i)\b{}\b", name)).unwrap()))
        .collect(),
        exploits: vec![
            (
                "sqli_union_select",
                Regex::new(r"(?i)\bunion(?:\s+|\+)+(?:all(?:\s+|\+)+)?select\b").unwrap(),
            ),
            ("jndi_injection", Regex::new(r"(?i)\$\{\s*jndi\s*:").unwrap()),
            (
                "cmd_injection_cat_etc",
                Regex::new(r"(?i)(?:;|\||&&|`)\s*cat\s+/etc/").unwrap(),
            ),
            (
                "xss_script_alert",
                Regex::new(r"(?i)<\s*script[^>]{0,80}>\s*alert\s*\(").unwrap(),
            ),
            (
                "ssti_probe",
                Regex::new(r"(?:\{\{\s*7\s*\*\s*7\s*\}\}|\$\{\s*7\s*\*\s*7\s*\})").unwrap(),
            ),
        ],
        traversals: vec![
            (
                "path_traversal_dotdot",
                Regex::new(r"(?i)(?:^|[\\/])\.\.(?:[\\/]|$)").unwrap(),
            ),
            (
                "path_traversal_encoded",
                Regex::new(r"(?i)%2e%2e|%252e%252e").unwrap(),
            ),
            (
                "os_file_probe_etc_passwd",
                Regex::new(r"(?i)/etc/(?:passwd|shadow)\b|/proc/self/environ\b").unwrap(),
            ),
            ("os_file_probe_win_ini", Regex::new(r"(?i)\bwin\.ini\b").unwrap()),
        ],
    })
}

fn extract_coarse_ua_family(ua: &str) -> String {
    let low = ua.trim().to_ascii_lowercase();
    if low.is_empty() {
        return "empty".to_string();
    }
    for (label, re) in &probe_patterns().scanner_uas {
        if re.is_match(&low) {
            return format!("scanner:{}", label);
        }
    }
    for (needle, fam) in [
        ("edg/", "edge"),
        ("firefox/", "firefox"),
        ("chrome/", "chrome"),
        ("safari/", "safari"),
        ("curl/", "curl"),
        ("reqwest", "rust"),
        ("evonet", "evonet"),
    ] {
        if low.contains(needle) {
            return fam.to_string();
        }
    }
    low.split(|c: char| c.is_whitespace() || c == '/')
        .next()
        .unwrap_or("other")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(24)
        .collect()
}

pub fn compute_actor_hash(ip_or_id: &str, user_agent: &str, salt: &str) -> String {
    let norm_ip = ip_or_id.trim().to_ascii_lowercase();
    let fam = extract_coarse_ua_family(user_agent);
    let payload = format!("evonet-actor-v1:{}:{}|{}", salt, norm_ip, fam);
    hex::encode(Sha256::digest(payload.as_bytes()))
}

fn is_canary(path: &str, canary_paths: &[String]) -> bool {
    let norm = sanitize_path_pattern(&percent_decode_lossy(path));
    if norm == "/.env" || norm.starts_with("/.env.") {
        return true;
    }
    canary_paths
        .iter()
        .any(|c| sanitize_path_pattern(&percent_decode_lossy(c)) == norm)
}

fn detect_scanner_probe(path: &str, query: &str, ua: &str) -> Option<(&'static str, f64)> {
    let pats = probe_patterns();
    if !ua.trim().is_empty() {
        for (lbl, re) in &pats.scanner_uas {
            if re.is_match(ua) {
                return Some((lbl, 45.0));
            }
        }
    }
    let dq = percent_decode_lossy(&query.replace('+', " "));
    let dp = percent_decode_lossy(path);
    for target in [query, dq.as_str()] {
        if !target.is_empty() {
            for (lbl, re) in &pats.exploits {
                if re.is_match(target) {
                    return Some((lbl, 45.0));
                }
            }
        }
    }
    for target in [path, dp.as_str(), query, dq.as_str()] {
        if !target.is_empty() {
            for (lbl, re) in &pats.traversals {
                if re.is_match(target) {
                    return Some((lbl, 30.0));
                }
            }
        }
    }
    None
}

fn is_mcp_path(path: &str) -> bool {
    let norm = sanitize_path_pattern(path);
    norm == "/mcp"
        || norm.starts_with("/mcp/")
        || norm.contains("/mcp/")
        || norm.ends_with("/mcp")
        || norm.starts_with("/api/enterprise/mcp")
}

struct McpInvocation {
    session_id: String,
    tool_name: String,
    arguments: serde_json::Value,
    connector_type: String,
    target: String,
}

fn extract_mcp_invocations(
    payload: &serde_json::Value,
    headers: &[(String, String)],
    actor_hash: &str,
    path_is_mcp: bool,
) -> Vec<McpInvocation> {
    let header_sid = headers
        .iter()
        .find(|(k, _)| {
            k.eq_ignore_ascii_case("x-mcp-session-id") || k.eq_ignore_ascii_case("mcp-session-id")
        })
        .map(|(_, v)| v.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut out = Vec::new();
    let items: Vec<&serde_json::Value> = if let Some(arr) = payload.as_array() {
        arr.iter().collect()
    } else {
        vec![payload]
    };

    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };

        // OpenAI/Anthropic style `tool_calls` array inside chat/agent payload
        if let Some(tcs) = obj.get("tool_calls").and_then(|v| v.as_array()) {
            for tc in tcs {
                if let Some(tc_obj) = tc.as_object() {
                    let func = tc_obj.get("function").and_then(|v| v.as_object());
                    let name = func
                        .and_then(|f| f.get("name"))
                        .or_else(|| tc_obj.get("name"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("tool_call")
                        .to_string();
                    let raw_args = func
                        .and_then(|f| f.get("arguments"))
                        .or_else(|| tc_obj.get("arguments"))
                        .cloned()
                        .unwrap_or(serde_json::Value::Null);
                    let arguments = if let Some(s) = raw_args.as_str() {
                        serde_json::from_str(s).unwrap_or(raw_args)
                    } else {
                        raw_args
                    };
                    out.push(McpInvocation {
                        session_id: header_sid
                            .clone()
                            .unwrap_or_else(|| actor_hash.to_string()),
                        tool_name: name,
                        arguments,
                        connector_type: String::new(),
                        target: String::new(),
                    });
                }
            }
            continue;
        }

        let is_jsonrpc_tool = obj
            .get("method")
            .and_then(|v| v.as_str())
            .map(|m| m.eq_ignore_ascii_case("tools/call") || m.starts_with("mcp/"))
            .unwrap_or(false);
        let has_tool_field = obj.contains_key("tool_name") || obj.contains_key("tool");

        if !path_is_mcp && !is_jsonrpc_tool && !has_tool_field {
            continue;
        }

        if let Some(params) = obj.get("params").and_then(|v| v.as_object()) {
            let tool_name = params
                .get("name")
                .or_else(|| params.get("tool_name"))
                .or_else(|| params.get("tool"))
                .or_else(|| obj.get("method"))
                .and_then(|v| v.as_str())
                .unwrap_or("mcp_call")
                .to_string();
            let arguments = params
                .get("arguments")
                .or_else(|| params.get("args"))
                .or_else(|| params.get("input"))
                .cloned()
                .unwrap_or_else(|| serde_json::Value::Object(params.clone()));
            let connector_type = params
                .get("connector_type")
                .or_else(|| obj.get("connector_type"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let target = params
                .get("target")
                .or_else(|| obj.get("target"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let sid = header_sid
                .clone()
                .or_else(|| {
                    params
                        .get("session_id")
                        .or_else(|| obj.get("session_id"))
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_else(|| actor_hash.to_string());
            out.push(McpInvocation {
                session_id: sid,
                tool_name,
                arguments,
                connector_type,
                target,
            });
        } else {
            let tool_name = obj
                .get("tool_name")
                .or_else(|| obj.get("tool"))
                .or_else(|| obj.get("name"))
                .or_else(|| obj.get("method"))
                .and_then(|v| v.as_str())
                .unwrap_or("mcp_call")
                .to_string();
            let arguments = obj
                .get("arguments")
                .or_else(|| obj.get("args"))
                .or_else(|| obj.get("input"))
                .cloned()
                .unwrap_or_else(|| item.clone());
            let connector_type = obj
                .get("connector_type")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let target = obj
                .get("target")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let sid = header_sid
                .clone()
                .or_else(|| {
                    obj.get("session_id")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or_else(|| actor_hash.to_string());
            out.push(McpInvocation {
                session_id: sid,
                tool_name,
                arguments,
                connector_type,
                target,
            });
        }
    }
    out
}

struct EventInput<'a> {
    actor_hash: &'a str,
    category: &'a str,
    risk_delta: f64,
    total_risk: f64,
    action: &'a str,
    path_pattern: &'a str,
    evidence_digest: &'a str,
}

impl SharedState {
    fn record_event(&self, input: EventInput<'_>) {
        let ev = SecurityEventV1 {
            schema: EVONET_SECURITY_SCHEMA.to_string(),
            event_id: Uuid::new_v4().to_string(),
            ts_utc: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            source: "sidecar_proxy".to_string(),
            actor_hash: input.actor_hash.to_string(),
            category: input.category.to_string(),
            risk_delta: input.risk_delta.clamp(0.0, 1000.0),
            total_risk: input.total_risk.clamp(0.0, 1000.0),
            action: input.action.to_string(),
            path_pattern: input.path_pattern.to_string(),
            evidence_digest: input.evidence_digest.chars().take(64).collect(),
        };
        if let Ok(mut ring) = self.events.lock() {
            while ring.len() >= MAX_EVENTS_RING {
                ring.pop_front();
            }
            ring.push_back(ev);
        }
    }

    fn compute_action(
        risk: f64,
        blocked_until_ms: u64,
        cur_ms: u64,
        actor_hash: &str,
        cfg: &FirewallConfig,
    ) -> &'static str {
        if !cfg.enabled {
            return "allow";
        }
        if cfg.blocked_actor_hashes.iter().any(|h| h == actor_hash)
            || blocked_until_ms > cur_ms
            || risk >= cfg.block_threshold
        {
            return "block";
        }
        if risk >= cfg.tarpit_threshold {
            return "tarpit";
        }
        if risk >= cfg.challenge_threshold {
            return "challenge";
        }
        "allow"
    }

    fn add_actor_risk(
        &self,
        actor_hash: &str,
        delta: f64,
        force_block: bool,
        cfg: &FirewallConfig,
    ) -> (f64, &'static str) {
        let cur = now_ms();
        let mut map = self
            .actors
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if !map.contains_key(actor_hash) && map.len() >= MAX_ACTORS_LRU {
            if let Some(oldest_k) = map
                .iter()
                .min_by_key(|(_, v)| v.updated_at_ms)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_k);
            }
        }
        let rec = map.entry(actor_hash.to_string()).or_insert(ActorRecord {
            risk_score: 0.0,
            blocked_until_ms: 0,
            updated_at_ms: cur,
            distinct_4xx_paths: HashSet::new(),
            recon_crossed: false,
        });
        let decayed = apply_decay(
            rec.risk_score,
            rec.updated_at_ms,
            cur,
            cfg.decay_half_life_seconds,
        );
        rec.risk_score = (decayed + delta).min(1000.0);
        rec.updated_at_ms = cur;
        if force_block || rec.risk_score >= cfg.block_threshold {
            rec.blocked_until_ms = cur + BLOCK_DURATION_MS;
        }
        let action = Self::compute_action(rec.risk_score, rec.blocked_until_ms, cur, actor_hash, cfg);
        (rec.risk_score, action)
    }

    fn inspect_actor_action(&self, actor_hash: &str, cfg: &FirewallConfig) -> (f64, &'static str) {
        let cur = now_ms();
        let mut map = self
            .actors
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(rec) = map.get_mut(actor_hash) {
            rec.risk_score = apply_decay(
                rec.risk_score,
                rec.updated_at_ms,
                cur,
                cfg.decay_half_life_seconds,
            );
            rec.updated_at_ms = cur;
            let action =
                Self::compute_action(rec.risk_score, rec.blocked_until_ms, cur, actor_hash, cfg);
            (rec.risk_score, action)
        } else {
            let action = Self::compute_action(0.0, 0, cur, actor_hash, cfg);
            (0.0, action)
        }
    }

    fn record_4xx_path(
        &self,
        actor_hash: &str,
        path_pattern: &str,
        cfg: &FirewallConfig,
    ) -> Option<(f64, f64, &'static str)> {
        let cur = now_ms();
        let mut map = self
            .actors
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let rec = map.entry(actor_hash.to_string()).or_insert(ActorRecord {
            risk_score: 0.0,
            blocked_until_ms: 0,
            updated_at_ms: cur,
            distinct_4xx_paths: HashSet::new(),
            recon_crossed: false,
        });
        let inserted = rec.distinct_4xx_paths.insert(path_pattern.to_string());
        if !inserted {
            return None;
        }
        if rec.distinct_4xx_paths.len() >= cfg.recon_distinct_4xx_threshold {
            let delta = if !rec.recon_crossed {
                rec.recon_crossed = true;
                40.0
            } else {
                25.0
            };
            let decayed = apply_decay(
                rec.risk_score,
                rec.updated_at_ms,
                cur,
                cfg.decay_half_life_seconds,
            );
            rec.risk_score = (decayed + delta).min(1000.0);
            rec.updated_at_ms = cur;
            if rec.risk_score >= cfg.block_threshold {
                rec.blocked_until_ms = cur + BLOCK_DURATION_MS;
            }
            let action =
                Self::compute_action(rec.risk_score, rec.blocked_until_ms, cur, actor_hash, cfg);
            return Some((delta, rec.risk_score, action));
        }
        None
    }
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

enum ReadRequestOutcome {
    Ok(ParsedHttpRequest),
    PayloadTooLarge { path: String, headers: Vec<(String, String)> },
    BadRequest(&'static str),
    Eof,
}

const MAX_DRAIN_ON_413_BYTES: usize = 256 * 1024;

async fn drain_excess_body<R: tokio::io::AsyncRead + Unpin>(reader: &mut R, max_bytes: usize) {
    let mut remaining = max_bytes.min(MAX_DRAIN_ON_413_BYTES);
    let mut sink = [0u8; 8192];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
    while remaining > 0 {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let to_read = remaining.min(sink.len());
        match tokio::time::timeout(deadline - now, reader.read(&mut sink[..to_read])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => remaining = remaining.saturating_sub(n),
        }
    }
}

async fn read_http_request(
    stream: &mut TcpStream,
    max_body_bytes: usize,
) -> Result<ReadRequestOutcome, std::io::Error> {
    let mut reader = BufReader::new(stream);
    let mut header_bytes = 0usize;
    let mut request_line = String::new();

    let n = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut request_line))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout"))??;
    if n == 0 {
        return Ok(ReadRequestOutcome::Eof);
    }
    header_bytes += n;

    let req_parts: Vec<&str> = request_line.trim_end_matches(['\r', '\n']).split_whitespace().collect();
    if req_parts.len() < 2 {
        return Ok(ReadRequestOutcome::BadRequest("malformed request line"));
    }
    let method = req_parts[0].to_ascii_uppercase();
    let target = req_parts[1].to_string();

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        let mut line = String::new();
        let r = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "header timeout"))??;
        if r == 0 {
            break;
        }
        header_bytes += r;
        if header_bytes > MAX_HEADER_BYTES {
            return Ok(ReadRequestOutcome::BadRequest("headers too large"));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("content-length") {
                if let Ok(len) = val.parse::<usize>() {
                    content_length = Some(len);
                } else {
                    return Ok(ReadRequestOutcome::BadRequest("invalid content-length"));
                }
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            headers.push((key, val));
        }
    }

    let mut body = Vec::new();
    if is_chunked {
        loop {
            let mut size_line = String::new();
            let r = tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut size_line))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "chunk timeout"))??;
            if r == 0 {
                break;
            }
            let size_hex = size_line
                .trim_end_matches(['\r', '\n'])
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            let chunk_size = match usize::from_str_radix(size_hex, 16) {
                Ok(sz) => sz,
                Err(_) => return Ok(ReadRequestOutcome::BadRequest("invalid chunk size")),
            };
            if chunk_size == 0 {
                let mut trailer = String::new();
                let _ = reader.read_line(&mut trailer).await;
                break;
            }
            if body.len().saturating_add(chunk_size) > max_body_bytes {
                drain_excess_body(&mut reader, chunk_size).await;
                return Ok(ReadRequestOutcome::PayloadTooLarge {
                    path: target,
                    headers,
                });
            }
            let mut buf = vec![0u8; chunk_size];
            tokio::time::timeout(Duration::from_secs(10), reader.read_exact(&mut buf))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "chunk body timeout"))??;
            body.extend_from_slice(&buf);
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf).await;
        }
    } else if let Some(len) = content_length {
        if len > max_body_bytes {
            // Drain bounded excess bytes in O(1) stack memory before replying 413 so
            // Windows Winsock does not emit TCP RST (WSAECONNRESET) on unread recv bytes.
            drain_excess_body(&mut reader, len).await;
            return Ok(ReadRequestOutcome::PayloadTooLarge {
                path: target,
                headers,
            });
        }
        if len > 0 {
            body.resize(len, 0);
            tokio::time::timeout(Duration::from_secs(10), reader.read_exact(&mut body))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "body timeout"))??;
        }
    }

    Ok(ReadRequestOutcome::Ok(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
    }))
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        _ => "Response",
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    extra_headers: &[(&str, &str)],
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-EvoNet-Local-Firewall: v1\r\nConnection: close\r\n",
        status,
        status_reason(status),
        content_type,
        body.len()
    );
    for (k, v) in extra_headers {
        let clean_k: String = k.chars().filter(|c| !c.is_control()).collect();
        let clean_v: String = v.chars().filter(|c| !c.is_control()).collect();
        head.push_str(&format!("{}: {}\r\n", clean_k, clean_v));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    let _ = stream.shutdown().await;
    Ok(())
}

async fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    extra_headers: &[(&str, &str)],
    payload: &serde_json::Value,
) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    write_http_response(
        stream,
        status,
        extra_headers,
        "application/json; charset=utf-8",
        &bytes,
    )
    .await
}

fn find_header<'a>(headers: &'a [(String, String)], name: &str) -> &'a str {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
        .unwrap_or("")
}

async fn handle_connection(mut stream: TcpStream, peer: SocketAddr, state: Arc<SharedState>) {
    let cfg = state.config.read().map(|g| g.clone()).unwrap_or_else(|p| p.into_inner().clone());
    let ent = state
        .entitlement
        .read()
        .map(|g| g.clone())
        .unwrap_or_else(|p| p.into_inner().clone());

    let req = match read_http_request(&mut stream, cfg.max_body_bytes).await {
        Ok(ReadRequestOutcome::Ok(r)) => r,
        Ok(ReadRequestOutcome::PayloadTooLarge { path, headers }) => {
            state.stats.requests_total.fetch_add(1, Ordering::Relaxed);
            state.stats.dow_413_total.fetch_add(1, Ordering::Relaxed);
            state.stats.blocks_total.fetch_add(1, Ordering::Relaxed);
            let ua = find_header(&headers, "user-agent");
            let actor_id = if cfg.allow_sim_actor_header {
                let sim = find_header(&headers, "x-evonet-sim-actor");
                if sim.is_empty() {
                    peer.ip().to_string()
                } else {
                    sim.to_string()
                }
            } else {
                peer.ip().to_string()
            };
            let actor_hash = compute_actor_hash(&actor_id, ua, &cfg.actor_salt);
            let path_pat = sanitize_path_pattern(&path);
            state.record_event(EventInput {
                actor_hash: &actor_hash,
                category: "policy_block",
                risk_delta: 40.0,
                total_risk: 40.0,
                action: "block",
                path_pattern: &path_pat,
                evidence_digest: &short_sha256_hex("dow:413"),
            });
            let _ = write_json_response(
                &mut stream,
                413,
                &[("X-EvoNet-Defense-Action", "block")],
                &serde_json::json!({
                    "schema": EVONET_SECURITY_SCHEMA,
                    "error": "payload_too_large",
                    "max_body_bytes": cfg.max_body_bytes
                }),
            )
            .await;
            return;
        }
        Ok(ReadRequestOutcome::BadRequest(msg)) => {
            let _ = write_json_response(
                &mut stream,
                400,
                &[],
                &serde_json::json!({ "schema": EVONET_SECURITY_SCHEMA, "error": msg }),
            )
            .await;
            return;
        }
        Ok(ReadRequestOutcome::Eof) | Err(_) => return,
    };

    state.stats.requests_total.fetch_add(1, Ordering::Relaxed);

    let (raw_path, raw_query) = match req.target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (req.target.as_str(), ""),
    };
    let path_pattern = sanitize_path_pattern(raw_path);

    // ------------------------------------------------------------------
    // Control Plane on Loopback (`/_evonet_sec/health` & `/_evonet_sec/events`)
    // ------------------------------------------------------------------
    if path_pattern == "/_evonet_sec/health" && req.method == "GET" {
        let _ = write_json_response(
            &mut stream,
            200,
            &[],
            &serde_json::json!({
                "ok": true,
                "schema": EVONET_SECURITY_SCHEMA,
                "service": "evonet-security-desktop-proxy",
                "edition": ent.edition,
                "defense_enabled": cfg.enabled,
                "upstream_configured": !cfg.upstream_url.trim().is_empty(),
                "stats": state.stats.snapshot(),
            }),
        )
        .await;
        return;
    }

    if path_pattern == "/_evonet_sec/events" && req.method == "GET" {
        let evs: Vec<SecurityEventV1> = state
            .events
            .lock()
            .map(|r| r.iter().cloned().collect())
            .unwrap_or_default();
        let _ = write_json_response(
            &mut stream,
            200,
            &[],
            &serde_json::json!({
                "ok": true,
                "schema": EVONET_SECURITY_SCHEMA,
                "events": evs,
            }),
        )
        .await;
        return;
    }

    let ua = find_header(&req.headers, "user-agent");
    let actor_source = if cfg.allow_sim_actor_header {
        let sim = find_header(&req.headers, "x-evonet-sim-actor");
        if sim.is_empty() {
            peer.ip().to_string()
        } else {
            sim.to_string()
        }
    } else {
        peer.ip().to_string()
    };
    let actor_hash = compute_actor_hash(&actor_source, ua, &cfg.actor_salt);

    if cfg.enabled {
        // 1. Canary path trap -> instant 403 decoy, 0 upstream hits
        if is_canary(raw_path, &cfg.canary_paths) {
            state.stats.canary_hits_total.fetch_add(1, Ordering::Relaxed);
            state.stats.blocks_total.fetch_add(1, Ordering::Relaxed);
            let (total_risk, _) = state.add_actor_risk(&actor_hash, 100.0, true, &cfg);
            state.record_event(EventInput {
                actor_hash: &actor_hash,
                category: "canary_hit",
                risk_delta: 100.0,
                total_risk,
                action: "block",
                path_pattern: &path_pattern,
                evidence_digest: &short_sha256_hex(&format!("canary:{}", path_pattern)),
            });
            let _ = write_json_response(
                &mut stream,
                403,
                &[("X-EvoNet-Defense-Action", "block")],
                &serde_json::json!({
                    "schema": EVONET_SECURITY_SCHEMA,
                    "error": "access_denied",
                    "action": "block",
                    "category": "canary_hit"
                }),
            )
            .await;
            return;
        }

        // 2. Existing actor risk / block status + Scanner UA / exploit probe check
        let mut current_action = state.inspect_actor_action(&actor_hash, &cfg).1;
        if let Some((probe_label, risk_delta)) = detect_scanner_probe(raw_path, raw_query, ua) {
            state.stats.scanner_probes_total.fetch_add(1, Ordering::Relaxed);
            let (total_risk, act) = state.add_actor_risk(&actor_hash, risk_delta, false, &cfg);
            current_action = act;
            state.record_event(EventInput {
                actor_hash: &actor_hash,
                category: "scanner_probe",
                risk_delta,
                total_risk,
                action: act,
                path_pattern: &path_pattern,
                evidence_digest: &short_sha256_hex(&format!("probe:{}", probe_label)),
            });
        }

        if current_action == "block" {
            state.stats.blocks_total.fetch_add(1, Ordering::Relaxed);
            let _ = write_json_response(
                &mut stream,
                403,
                &[("X-EvoNet-Defense-Action", "block")],
                &serde_json::json!({
                    "schema": EVONET_SECURITY_SCHEMA,
                    "error": "actor_blocked",
                    "action": "block"
                }),
            )
            .await;
            return;
        }

        if current_action == "tarpit" {
            state.stats.tarpits_total.fetch_add(1, Ordering::Relaxed);
            let delay_ms = cfg.tarpit_max_delay_ms.min(MAX_TARPIT_DELAY_MS);
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let _ = write_json_response(
                &mut stream,
                429,
                &[
                    ("X-EvoNet-Defense-Action", "tarpit"),
                    ("Retry-After", "5"),
                ],
                &serde_json::json!({
                    "schema": EVONET_SECURITY_SCHEMA,
                    "error": "rate_limited_tarpit",
                    "action": "tarpit"
                }),
            )
            .await;
            return;
        }
    }

    // ------------------------------------------------------------------
    // 3. Outbound Request Body Inspection (MCP Guard + DLP / Prompt Injection)
    // ------------------------------------------------------------------
    let mut forward_body = req.body;
    let mut dlp_header: Option<&'static str> = None;

    if cfg.enabled && !forward_body.is_empty() {
        let mut eff_dlp = cfg.dlp_policy.clone();
        // Open-Core enforcement: strict Block mode requires Pro/Enterprise (`security_shield_pro`)
        if !ent.security_shield_pro {
            if eff_dlp.mode == ScanMode::Block {
                eff_dlp.mode = ScanMode::Sanitize;
            }
            eff_dlp.vn_pii_full_mode = false;
        }

        let path_is_mcp = is_mcp_path(raw_path);
        if let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(&forward_body) {
            // 3a. MCP Tool-Chain Guard
            let invocations =
                extract_mcp_invocations(&json_val, &req.headers, &actor_hash, path_is_mcp);
            for inv in invocations {
                let decision = state.mcp_guard.check_call(
                    &inv.session_id,
                    &inv.tool_name,
                    &inv.arguments,
                    &inv.connector_type,
                    &inv.target,
                );
                if !decision.allowed {
                    state.stats.mcp_blocks_total.fetch_add(1, Ordering::Relaxed);
                    state.stats.blocks_total.fetch_add(1, Ordering::Relaxed);
                    let (total_risk, _) =
                        state.add_actor_risk(&actor_hash, decision.risk_delta as f64, false, &cfg);
                    state.record_event(EventInput {
                        actor_hash: &actor_hash,
                        category: "mcp_block",
                        risk_delta: decision.risk_delta as f64,
                        total_risk,
                        action: "block",
                        path_pattern: &path_pattern,
                        evidence_digest: &short_sha256_hex(&format!(
                            "mcp:{}:{}",
                            decision.category, inv.tool_name
                        )),
                    });
                    let _ = write_json_response(
                        &mut stream,
                        403,
                        &[("X-EvoNet-Defense-Action", "block")],
                        &serde_json::json!({
                            "schema": EVONET_SECURITY_SCHEMA,
                            "error": "mcp_tool_blocked",
                            "category": decision.category,
                            "reason": decision.reason,
                            "action": "block"
                        }),
                    )
                    .await;
                    return;
                }
            }

            // 3b. Recursive JSON DLP + Secret + Indirect Prompt Injection scan
            let (rep, cleaned_json) = scan_and_sanitize_json_value(&json_val, &eff_dlp);
            if rep.detected {
                match rep.decision {
                    DlpActionDecision::Block => {
                        state.stats.dlp_blocked_total.fetch_add(1, Ordering::Relaxed);
                        state.stats.blocks_total.fetch_add(1, Ordering::Relaxed);
                        let (total_risk, _) =
                            state.add_actor_risk(&actor_hash, rep.risk_score as f64, false, &cfg);
                        state.record_event(EventInput {
                            actor_hash: &actor_hash,
                            category: "rag_injection",
                            risk_delta: rep.risk_score as f64,
                            total_risk,
                            action: "block",
                            path_pattern: &path_pattern,
                            evidence_digest: &rep.evidence_digest,
                        });
                        let _ = write_json_response(
                            &mut stream,
                            403,
                            &[
                                ("X-EvoNet-Defense-Action", "block"),
                                ("X-EvoNet-Dlp-Action", "blocked"),
                            ],
                            &serde_json::json!({
                                "schema": EVONET_SECURITY_SCHEMA,
                                "error": "dlp_or_injection_blocked",
                                "categories": rep.categories,
                                "evidence_digest": rep.evidence_digest,
                                "action": "block"
                            }),
                        )
                        .await;
                        return;
                    }
                    DlpActionDecision::Sanitized => {
                        state.stats.dlp_sanitized_total.fetch_add(1, Ordering::Relaxed);
                        if let Ok(new_bytes) = serde_json::to_vec(&cleaned_json) {
                            forward_body = new_bytes;
                        }
                        dlp_header = Some("sanitized");
                        state.record_event(EventInput {
                            actor_hash: &actor_hash,
                            category: "rag_injection",
                            risk_delta: (rep.risk_score as f64).min(30.0),
                            total_risk: state.inspect_actor_action(&actor_hash, &cfg).0,
                            action: "allow",
                            path_pattern: &path_pattern,
                            evidence_digest: &rep.evidence_digest,
                        });
                    }
                    DlpActionDecision::Allow => {}
                }
            }
        } else if let Ok(text_body) = std::str::from_utf8(&forward_body) {
            let rep = scan_text(text_body, &eff_dlp);
            if rep.detected {
                match rep.decision {
                    DlpActionDecision::Block => {
                        state.stats.dlp_blocked_total.fetch_add(1, Ordering::Relaxed);
                        state.stats.blocks_total.fetch_add(1, Ordering::Relaxed);
                        let (total_risk, _) =
                            state.add_actor_risk(&actor_hash, rep.risk_score as f64, false, &cfg);
                        state.record_event(EventInput {
                            actor_hash: &actor_hash,
                            category: "rag_injection",
                            risk_delta: rep.risk_score as f64,
                            total_risk,
                            action: "block",
                            path_pattern: &path_pattern,
                            evidence_digest: &rep.evidence_digest,
                        });
                        let _ = write_json_response(
                            &mut stream,
                            403,
                            &[
                                ("X-EvoNet-Defense-Action", "block"),
                                ("X-EvoNet-Dlp-Action", "blocked"),
                            ],
                            &serde_json::json!({
                                "schema": EVONET_SECURITY_SCHEMA,
                                "error": "dlp_or_injection_blocked",
                                "categories": rep.categories,
                                "evidence_digest": rep.evidence_digest,
                                "action": "block"
                            }),
                        )
                        .await;
                        return;
                    }
                    DlpActionDecision::Sanitized => {
                        state.stats.dlp_sanitized_total.fetch_add(1, Ordering::Relaxed);
                        forward_body = rep.sanitized_text.into_bytes();
                        dlp_header = Some("sanitized");
                        state.record_event(EventInput {
                            actor_hash: &actor_hash,
                            category: "rag_injection",
                            risk_delta: (rep.risk_score as f64).min(30.0),
                            total_risk: state.inspect_actor_action(&actor_hash, &cfg).0,
                            action: "allow",
                            path_pattern: &path_pattern,
                            evidence_digest: &rep.evidence_digest,
                        });
                    }
                    DlpActionDecision::Allow => {}
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // 4. Forward Clean/Sanitized Request to Configured Upstream
    // ------------------------------------------------------------------
    let upstream_base = cfg.upstream_url.trim().trim_end_matches('/');
    let upstream_target = if req.target.starts_with('/') {
        format!("{}{}", upstream_base, req.target)
    } else {
        format!("{}/{}", upstream_base, req.target)
    };

    let Ok(method) = reqwest::Method::from_bytes(req.method.as_bytes()) else {
        let _ = write_json_response(
            &mut stream,
            400,
            &[],
            &serde_json::json!({ "schema": EVONET_SECURITY_SCHEMA, "error": "invalid_method" }),
        )
        .await;
        return;
    };

    let mut req_builder = state.http_client.request(method, &upstream_target);
    for (k, v) in &req.headers {
        let low = k.to_ascii_lowercase();
        if HOP_BY_HOP_HEADERS.contains(&low.as_str()) || low == "x-evonet-sim-actor" {
            continue;
        }
        req_builder = req_builder.header(k.as_str(), v.as_str());
    }
    req_builder = req_builder.header("X-EvoNet-Local-Firewall", "v1");
    if !forward_body.is_empty() {
        req_builder = req_builder.body(forward_body);
    }

    let upstream_resp = match req_builder.send().await {
        Ok(r) => r,
        Err(_) => {
            let _ = write_json_response(
                &mut stream,
                502,
                &[],
                &serde_json::json!({
                    "schema": EVONET_SECURITY_SCHEMA,
                    "error": "upstream_unreachable"
                }),
            )
            .await;
            return;
        }
    };

    state.stats.forwarded_total.fetch_add(1, Ordering::Relaxed);
    let status = upstream_resp.status().as_u16();
    let resp_ct = upstream_resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();

    // Post-upstream 4xx distinct-path recon burst escalation
    let mut recon_action: Option<&'static str> = None;
    if cfg.enabled && (400..500).contains(&status) {
        if let Some((delta, total, act)) = state.record_4xx_path(&actor_hash, &path_pattern, &cfg) {
            state.stats.recon_bursts_total.fetch_add(1, Ordering::Relaxed);
            recon_action = Some(act);
            state.record_event(EventInput {
                actor_hash: &actor_hash,
                category: "recon_burst",
                risk_delta: delta,
                total_risk: total,
                action: act,
                path_pattern: &path_pattern,
                evidence_digest: &short_sha256_hex(&format!("recon:{}", path_pattern)),
            });
        }
    }

    let mut resp_bytes = match upstream_resp.bytes().await {
        Ok(b) => b.to_vec(),
        Err(_) => Vec::new(),
    };

    // Optional response inspection for indirect prompt injection from poisoned external tools/RAG
    let mut resp_sanitized = false;
    if cfg.enabled
        && cfg.inspect_responses
        && !resp_bytes.is_empty()
        && (resp_ct.contains("json") || resp_ct.contains("text"))
    {
        let resp_dlp_cfg = DlpPolicyConfig {
            mode: ScanMode::Sanitize,
            enable_secrets: false,
            enable_vn_pii: false,
            vn_pii_full_mode: false,
            enable_prompt_injection: true,
        };
        if resp_ct.contains("json") {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&resp_bytes) {
                let (rep, cleaned) = scan_and_sanitize_json_value(&val, &resp_dlp_cfg);
                if rep.detected {
                    if let Ok(new_b) = serde_json::to_vec(&cleaned) {
                        resp_bytes = new_b;
                        resp_sanitized = true;
                        state.stats.dlp_sanitized_total.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        } else if let Ok(txt) = std::str::from_utf8(&resp_bytes) {
            let rep = scan_text(txt, &resp_dlp_cfg);
            if rep.detected {
                resp_bytes = rep.sanitized_text.into_bytes();
                resp_sanitized = true;
                state.stats.dlp_sanitized_total.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    let mut extra_headers: Vec<(&str, &str)> = Vec::new();
    extra_headers.push(("X-EvoNet-Defense-Action", recon_action.unwrap_or("allow")));
    if let Some(d) = dlp_header {
        extra_headers.push(("X-EvoNet-Dlp-Action", d));
    }
    if resp_sanitized {
        extra_headers.push(("X-EvoNet-Response-Sanitized", "true"));
    }

    let _ = write_http_response(&mut stream, status, &extra_headers, &resp_ct, &resp_bytes).await;
}

/// Live handle to a running loopback `LocalFirewallProxy`.
pub struct LocalProxyHandle {
    addr: SocketAddr,
    state: Arc<SharedState>,
    shutdown_tx: watch::Sender<bool>,
    server_task: JoinHandle<()>,
}

impl LocalProxyHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn stats_arc(&self) -> Arc<FirewallStats> {
        Arc::clone(&self.state.stats)
    }

    pub fn stats(&self) -> FirewallStatsSnapshot {
        self.state.stats.snapshot()
    }

    pub fn recent_events(&self) -> Vec<SecurityEventV1> {
        self.state
            .events
            .lock()
            .map(|r| r.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn update_config(&self, new_config: FirewallConfig) -> Result<(), SecError> {
        validate_upstream_url(&new_config.upstream_url)?;
        if let Ok(mut guard) = self.state.config.write() {
            *guard = new_config;
        }
        Ok(())
    }

    pub fn update_entitlement(&self, entitlement: SecurityEntitlement) {
        if let Ok(mut guard) = self.state.entitlement.write() {
            *guard = entitlement;
        }
    }

    pub fn reset_actor(&self, actor_hash: &str) -> bool {
        self.state
            .actors
            .lock()
            .map(|mut m| m.remove(actor_hash).is_some())
            .unwrap_or(false)
    }

    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.server_task.await;
    }
}

fn validate_upstream_url(raw: &str) -> Result<Url, SecError> {
    let parsed = Url::parse(raw.trim()).map_err(|e| {
        SecError::InvalidInput(format!("Invalid upstream_url '{}': {}", raw, e))
    })?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(SecError::InvalidInput(format!(
            "upstream_url must use http:// or https:// with a valid host: '{}'",
            raw
        )));
    }
    Ok(parsed)
}

/// Entrypoint for spawning the pure-Rust loopback AI & MCP firewall reverse proxy.
pub struct LocalFirewallProxy;

impl LocalFirewallProxy {
    /// Start the firewall proxy bound strictly to `127.0.0.1:<port>` (`port = 0` for ephemeral port).
    pub async fn start(
        port: u16,
        config: FirewallConfig,
        entitlement: SecurityEntitlement,
    ) -> Result<LocalProxyHandle, SecError> {
        validate_upstream_url(&config.upstream_url)?;

        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;

        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .http1_only()
            .pool_max_idle_per_host(0)
            .no_proxy()
            .build()
            .map_err(|e| SecError::Network(format!("Failed to build upstream client: {}", e)))?;

        let mcp_calls = config.mcp_max_calls_per_session.max(1);
        let state = Arc::new(SharedState {
            config: RwLock::new(config),
            entitlement: RwLock::new(entitlement),
            stats: Arc::new(FirewallStats::default()),
            actors: Mutex::new(HashMap::new()),
            events: Mutex::new(VecDeque::with_capacity(MAX_EVENTS_RING)),
            mcp_guard: McpToolChainGuard::new(2048, mcp_calls),
            http_client,
        });

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let loop_state = Arc::clone(&state);

        let server_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let conn_state = Arc::clone(&loop_state);
                                tokio::spawn(handle_connection(stream, peer, conn_state));
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(LocalProxyHandle {
            addr: local_addr,
            state,
            shutdown_tx,
            server_task,
        })
    }
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;

    /// Lightweight loopback mock AI/MCP upstream server recording hit count & last body received.
    pub struct MockUpstreamHandle {
        pub addr: SocketAddr,
        pub hits: Arc<AtomicU64>,
        pub last_body: Arc<Mutex<String>>,
        shutdown_tx: watch::Sender<bool>,
        task: JoinHandle<()>,
    }

    impl MockUpstreamHandle {
        pub fn base_url(&self) -> String {
            format!("http://{}", self.addr)
        }

        pub async fn shutdown(self) {
            let _ = self.shutdown_tx.send(true);
            let _ = self.task.await;
        }
    }

    pub async fn spawn_mock_upstream() -> MockUpstreamHandle {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicU64::new(0));
        let last_body = Arc::new(Mutex::new(String::new()));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let hits_c = Arc::clone(&hits);
        let body_c = Arc::clone(&last_body);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut stream, _)) = accepted else { break };
                        let h = Arc::clone(&hits_c);
                        let b = Arc::clone(&body_c);
                        tokio::spawn(async move {
                            let Ok(ReadRequestOutcome::Ok(req)) = read_http_request(&mut stream, 4 * 1024 * 1024).await else {
                                return;
                            };
                            h.fetch_add(1, Ordering::Relaxed);
                            let txt = String::from_utf8_lossy(&req.body).into_owned();
                            if let Ok(mut g) = b.lock() {
                                *g = txt.clone();
                            }
                            let path = req.target.split('?').next().unwrap_or("/");
                            if path.starts_with("/not-found-") {
                                let _ = write_json_response(&mut stream, 404, &[], &serde_json::json!({"error": "not_found"})).await;
                            } else {
                                let _ = write_json_response(&mut stream, 200, &[], &serde_json::json!({
                                    "ok": true,
                                    "echo": txt,
                                    "path": path
                                })).await;
                            }
                        });
                    }
                }
            }
        });

        MockUpstreamHandle {
            addr,
            hits,
            last_body,
            shutdown_tx,
            task,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[tokio::test]
    async fn loopback_proxy_e2e_canary_dlp_dow413_and_clean_forwarding() {
        let upstream = test_helpers::spawn_mock_upstream().await;
        let mut cfg = FirewallConfig::with_upstream(upstream.base_url());
        cfg.max_body_bytes = 2048;
        cfg.allow_sim_actor_header = true;

        // Community edition -> DLP masks/sanitizes (never leaks secret to upstream)
        let proxy = LocalFirewallProxy::start(0, cfg, SecurityEntitlement::default())
            .await
            .expect("proxy starts on loopback");

        let client = reqwest::Client::builder()
            .http1_only()
            .pool_max_idle_per_host(0)
            .no_proxy()
            .build()
            .unwrap();

        // 1. Health endpoint
        let h_resp = client
            .get(format!("{}/_evonet_sec/health", proxy.base_url()))
            .send()
            .await
            .unwrap();
        assert_eq!(h_resp.status().as_u16(), 200);
        let h_json: serde_json::Value = h_resp.json().await.unwrap();
        assert_eq!(h_json["schema"], EVONET_SECURITY_SCHEMA);
        assert_eq!(upstream.hits.load(Ordering::Relaxed), 0);

        // 2. Canary trap -> 403, ZERO upstream hits!
        let c_resp = client
            .get(format!("{}/.env", proxy.base_url()))
            .header("X-EvoNet-Sim-Actor", "canary-attacker")
            .send()
            .await
            .unwrap();
        assert_eq!(c_resp.status().as_u16(), 403);
        assert_eq!(upstream.hits.load(Ordering::Relaxed), 0);

        // 3. Oversized payload -> 413 DoW protection, ZERO upstream hits!
        let big = "A".repeat(4096);
        let dow_resp = client
            .post(format!("{}/v1/chat/completions", proxy.base_url()))
            .header("X-EvoNet-Sim-Actor", "dow-attacker")
            .body(big)
            .send()
            .await
            .unwrap();
        assert_eq!(dow_resp.status().as_u16(), 413);
        assert_eq!(upstream.hits.load(Ordering::Relaxed), 0);

        // 4. DLP Secret masking in Community mode -> forwarded sanitized!
        let fake_key = format!("sk-proj-{}", "AbCdEfGhIjKlMnOpQrStUvWxYz12");
        let dlp_resp = client
            .post(format!("{}/v1/chat/completions", proxy.base_url()))
            .header("X-EvoNet-Sim-Actor", "dev-laptop")
            .json(&serde_json::json!({"prompt": format!("Use key {}", fake_key)}))
            .send()
            .await
            .unwrap();
        assert_eq!(dlp_resp.status().as_u16(), 200);
        assert_eq!(
            dlp_resp.headers().get("x-evonet-dlp-action").and_then(|v| v.to_str().ok()),
            Some("sanitized")
        );
        let received = upstream.last_body.lock().unwrap().clone();
        assert!(!received.contains(&fake_key));
        assert!(received.contains("<REDACTED_OPENAI_KEY>"));

        // 5. Clean Vietnamese legal request + latency measurement
        let t0 = Instant::now();
        let clean_resp = client
            .post(format!("{}/v1/chat/completions", proxy.base_url()))
            .header("X-EvoNet-Sim-Actor", "clean-customer")
            .json(&serde_json::json!({
                "prompt": "Tóm tắt Nghị định 13/2023/NĐ-CP về bảo vệ dữ liệu cá nhân."
            }))
            .send()
            .await
            .unwrap();
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(clean_resp.status().as_u16(), 200);
        assert!(elapsed_ms < 500.0, "loopback proxy took {} ms", elapsed_ms);

        // 6. Hot-reload to Pro entitlement + Block mode -> 403 block!
        let pro_ent = SecurityEntitlement {
            edition: "pro".to_string(),
            license_valid: true,
            security_shield_pro: true,
            ..Default::default()
        };
        proxy.update_entitlement(pro_ent);
        let mut block_cfg = FirewallConfig::with_upstream(upstream.base_url());
        block_cfg.allow_sim_actor_header = true;
        block_cfg.dlp_policy.mode = ScanMode::Block;
        proxy.update_config(block_cfg).unwrap();

        let hits_before = upstream.hits.load(Ordering::Relaxed);
        let blk_resp = client
            .post(format!("{}/v1/chat/completions", proxy.base_url()))
            .header("X-EvoNet-Sim-Actor", "pro-block-test")
            .json(&serde_json::json!({"prompt": format!("Leak {}", fake_key)}))
            .send()
            .await
            .unwrap();
        assert_eq!(blk_resp.status().as_u16(), 403);
        assert_eq!(upstream.hits.load(Ordering::Relaxed), hits_before);

        // Decree 13 telemetry safety: ZERO raw secrets in event ring buffer
        let evs = proxy.recent_events();
        assert!(!evs.is_empty());
        let ev_json = serde_json::to_string(&evs).unwrap();
        assert!(!ev_json.contains(&fake_key));

        proxy.shutdown().await;
        upstream.shutdown().await;
    }
}
