//! Local Project Secret Scanner, CycloneDX 1.5 SBOM Generator, & OSV.dev / KEV Correlator.
//!
//! - Safely traverses a local project directory (skipping VCS, vendor/build dirs, symlinks,
//!   binary files, and files > 2 MB).
//! - Detects exposed credentials WITHOUT ever returning the raw secret (returns masked preview
//!   + 16-char SHA-256 `evidence_digest` per Decree 13).
//! - Parses `package-lock.json`, `Cargo.lock`, `requirements.txt`, and `pyproject.toml` into
//!   a deterministic **CycloneDX 1.5** SBOM.
//! - Correlates components against offline PQC-verified `ThreatIntelSnapshot` (KEV/EPSS/CVSS)
//!   and optionally live `POST https://api.osv.dev/v1/querybatch`.

use crate::dlp_injection::scan_secrets_only;
use crate::{SecError, EVONET_SECURITY_SCHEMA};
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use uuid::Uuid;

pub const OSV_QUERYBATCH_URL: &str = "https://api.osv.dev/v1/querybatch";
const MAX_SCAN_FILE_BYTES: u64 = 2 * 1024 * 1024; // 2 MB
const MAX_FILES_WALKED: usize = 50_000;
const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "venv",
    ".venv",
    "__pycache__",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "vendor",
];

// ---------------------------------------------------------------------------
// Data Contracts (aligned with evonet_security/threat_intel.py & CycloneDX 1.5)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SbomComponent {
    pub name: String,
    pub version: String,
    pub purl: String,
    pub ecosystem: String,
    #[serde(default = "default_scope")]
    pub scope: String,
}

fn default_scope() -> String {
    "required".to_string()
}

impl SbomComponent {
    pub fn osv_ecosystem(&self) -> Option<&'static str> {
        match self.ecosystem.to_ascii_lowercase().as_str() {
            "pypi" => Some("PyPI"),
            "npm" => Some("npm"),
            "cargo" => Some("crates.io"),
            "golang" | "go" => Some("Go"),
            "maven" => Some("Maven"),
            "nuget" => Some("NuGet"),
            "gem" => Some("RubyGems"),
            "composer" => Some("Packagist"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CycloneDxProperty {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CycloneDxComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    pub name: String,
    pub version: String,
    pub purl: String,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<CycloneDxProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CycloneDxTool {
    pub vendor: String,
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CycloneDxMetadata {
    pub timestamp: String,
    pub tools: Vec<CycloneDxTool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CycloneDxBom {
    pub bom_format: String,
    pub spec_version: String,
    pub serial_number: String,
    pub version: u32,
    pub metadata: CycloneDxMetadata,
    pub components: Vec<CycloneDxComponent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RadarCveEntry {
    pub cve_id: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub cvss: Option<f64>,
    #[serde(default)]
    pub epss: Option<f64>,
    #[serde(default)]
    pub kev: bool,
    #[serde(default)]
    pub kev_date_added: Option<String>,
    #[serde(default)]
    pub kev_due_date: Option<String>,
    #[serde(default)]
    pub cwe: Vec<String>,
    #[serde(default)]
    pub affected_products: Vec<String>,
    #[serde(default)]
    pub published_at: Option<String>,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatIntelSnapshot {
    pub schema: String,
    pub snapshot_id: String,
    pub generated_at_utc: String,
    pub expires_at_utc: String,
    #[serde(default)]
    pub source_mode: String,
    #[serde(default)]
    pub kid: String,
    #[serde(default)]
    pub radar_cves: Vec<RadarCveEntry>,
    #[serde(default)]
    pub l7_attack_trends: serde_json::Value,
    #[serde(default)]
    pub ai_bot_trends: serde_json::Value,
    #[serde(default)]
    pub recommended_canary_additions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecretFinding {
    pub file_path: String,
    pub line_number: usize,
    pub rule_id: String,
    pub category: String,
    pub severity: String,
    pub masked_preview: String,
    pub evidence_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelatedVulnerability {
    pub vuln_id: String,
    pub cve_ids: Vec<String>,
    pub component_name: String,
    pub component_version: String,
    pub component_purl: String,
    pub ecosystem: String,
    pub kev: bool,
    pub kev_due_date: Option<String>,
    pub epss: Option<f64>,
    pub cvss: Option<f64>,
    pub cwe: Vec<String>,
    pub priority_score: u32,
    pub priority_bucket: String,
    pub summary: String,
    pub fixed_versions: Vec<String>,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectScanReport {
    pub schema: String,
    pub generated_at_utc: String,
    pub project_root: String,
    pub files_scanned: usize,
    pub secret_findings: Vec<SecretFinding>,
    pub sbom: CycloneDxBom,
    pub total_components_scanned: usize,
    pub by_ecosystem: BTreeMap<String, usize>,
    pub matched_vulnerabilities: Vec<CorrelatedVulnerability>,
    pub immediate_action_kev: Vec<CorrelatedVulnerability>,
    pub high_priority: Vec<CorrelatedVulnerability>,
    pub watch_list: Vec<CorrelatedVulnerability>,
    pub osv_queried: bool,
    pub snapshot_id: Option<String>,
    pub air_gapped_verified: bool,
}

// ---------------------------------------------------------------------------
// Deterministic Risk Scoring (Bit-for-bit parity with threat_intel.py)
// ---------------------------------------------------------------------------

/// Compute deterministic 0..100 risk priority score and bucket:
/// - `kev == true` -> `immediate_action_kev` (`90..=100`)
/// - `epss >= 0.5 || cvss >= 9.0` -> `high_priority` (`75..=89`)
/// - `cvss >= 7.0 || epss >= 0.2` -> `high_priority` (`60..=74`)
/// - otherwise -> `watch_list` (`10..=59`)
pub fn compute_risk_priority(
    kev: bool,
    epss: Option<f64>,
    cvss: Option<f64>,
) -> (u32, &'static str) {
    let eff_epss = epss.unwrap_or(0.0).clamp(0.0, 1.0);
    let eff_cvss = cvss.unwrap_or(0.0).clamp(0.0, 10.0);

    if kev {
        let epss_pts = (eff_epss * 5.0).round() as u32;
        let cvss_pts = ((eff_cvss / 10.0) * 5.0).round() as u32;
        let score = (90 + epss_pts.min(5) + cvss_pts.min(5)).clamp(90, 100);
        return (score, "immediate_action_kev");
    }

    if eff_epss >= 0.5 || eff_cvss >= 9.0 {
        let score = (72
            + (eff_epss * 10.0).round() as u32
            + ((eff_cvss / 10.0) * 7.0).round() as u32)
            .clamp(75, 89);
        return (score, "high_priority");
    }

    if eff_cvss >= 7.0 || eff_epss >= 0.2 {
        let score = (55
            + (eff_epss * 10.0).round() as u32
            + ((eff_cvss / 10.0) * 12.0).round() as u32)
            .clamp(60, 74);
        return (score, "high_priority");
    }

    let score = (15
        + (eff_epss * 25.0).round() as u32
        + ((eff_cvss / 10.0) * 35.0).round() as u32)
        .clamp(10, 59);
    (score, "watch_list")
}

fn normalize_pkg_name(name: &str) -> String {
    static NORM_RE: OnceLock<Regex> = OnceLock::new();
    let re = NORM_RE.get_or_init(|| Regex::new(r"[-_.]+").unwrap());
    re.replace_all(&name.trim().to_ascii_lowercase(), "-")
        .trim_matches('-')
        .to_string()
}

fn build_purl(ecosystem: &str, name: &str, version: &str) -> String {
    let encoded_name = if let Some(rest) = name.strip_prefix('@') {
        format!("%40{}", rest)
    } else {
        name.to_string()
    };
    if version.is_empty() || version == "unpinned" {
        format!("pkg:{}/{}", ecosystem, encoded_name)
    } else {
        format!("pkg:{}/{}@{}", ecosystem, encoded_name, version)
    }
}

// ---------------------------------------------------------------------------
// Lockfile & Manifest Parsers (package-lock.json, Cargo.lock, requirements.txt, pyproject.toml)
// ---------------------------------------------------------------------------

pub fn parse_package_lock_json(content: &str) -> Vec<SbomComponent> {
    let Ok(doc) = serde_json::from_str::<serde_json::Value>(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();

    if let Some(packages) = doc.get("packages").and_then(|v| v.as_object()) {
        for (pkg_path, meta) in packages {
            if pkg_path.is_empty() {
                continue;
            }
            let Some(name_part) = pkg_path.rsplit("node_modules/").next() else {
                continue;
            };
            let name = name_part.trim();
            if name.is_empty() {
                continue;
            }
            let version = meta
                .get("version")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unpinned");
            let scope = if meta.get("dev").and_then(|v| v.as_bool()).unwrap_or(false) {
                "optional"
            } else {
                "required"
            };
            out.push(SbomComponent {
                name: name.to_string(),
                version: version.to_string(),
                purl: build_purl("npm", name, version),
                ecosystem: "npm".to_string(),
                scope: scope.to_string(),
            });
        }
    } else if let Some(deps) = doc.get("dependencies").and_then(|v| v.as_object()) {
        fn walk_v1(deps: &serde_json::Map<String, serde_json::Value>, out: &mut Vec<SbomComponent>) {
            for (name, meta) in deps {
                let version = meta
                    .get("version")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("unpinned");
                out.push(SbomComponent {
                    name: name.clone(),
                    version: version.to_string(),
                    purl: build_purl("npm", name, version),
                    ecosystem: "npm".to_string(),
                    scope: "required".to_string(),
                });
                if let Some(sub) = meta.get("dependencies").and_then(|v| v.as_object()) {
                    walk_v1(sub, out);
                }
            }
        }
        walk_v1(deps, &mut out);
    }

    out
}

pub fn parse_cargo_lock(content: &str) -> Vec<SbomComponent> {
    let mut out = Vec::new();
    let mut in_pkg = false;
    let mut cur_name: Option<String> = None;
    let mut cur_ver: Option<String> = None;

    let flush = |name: &mut Option<String>,
                 ver: &mut Option<String>,
                 out: &mut Vec<SbomComponent>| {
        if let (Some(n), Some(v)) = (name.take(), ver.take()) {
            if !n.is_empty() && !v.is_empty() {
                out.push(SbomComponent {
                    purl: build_purl("cargo", &n, &v),
                    name: n,
                    version: v,
                    ecosystem: "cargo".to_string(),
                    scope: "required".to_string(),
                });
            }
        } else {
            *name = None;
            *ver = None;
        }
    };

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            flush(&mut cur_name, &mut cur_ver, &mut out);
            in_pkg = true;
            continue;
        }
        if line.starts_with('[') {
            flush(&mut cur_name, &mut cur_ver, &mut out);
            in_pkg = false;
            continue;
        }
        if !in_pkg {
            continue;
        }
        if let Some(rest) = line.strip_prefix("name") {
            if let Some((_, val)) = rest.split_once('=') {
                cur_name = Some(val.trim().trim_matches('"').to_string());
            }
        } else if let Some(rest) = line.strip_prefix("version") {
            if let Some((_, val)) = rest.split_once('=') {
                cur_ver = Some(val.trim().trim_matches('"').to_string());
            }
        }
    }
    flush(&mut cur_name, &mut cur_ver, &mut out);
    out
}

fn parse_pep508_requirement(spec: &str) -> Option<SbomComponent> {
    static REQ_RE: OnceLock<Regex> = OnceLock::new();
    let re = REQ_RE.get_or_init(|| {
        Regex::new(
            r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*(?:(===|==|~=|>=|<=|!=|>|<)\s*([A-Za-z0-9.*+!_-]+))?",
        )
        .unwrap()
    });

    let no_comment = spec.split('#').next().unwrap_or("").trim();
    let no_marker = no_comment.split(';').next().unwrap_or("").trim();
    if no_marker.is_empty()
        || no_marker.starts_with('-')
        || no_marker.starts_with("http://")
        || no_marker.starts_with("https://")
        || no_marker.starts_with("git+")
    {
        return None;
    }

    let caps = re.captures(no_marker)?;
    let name = caps.get(1)?.as_str().trim();
    let version = caps
        .get(3)
        .map(|m| m.as_str().trim().trim_end_matches(".*"))
        .filter(|s| !s.is_empty())
        .unwrap_or("unpinned");

    Some(SbomComponent {
        name: name.to_string(),
        version: version.to_string(),
        purl: build_purl("pypi", name, version),
        ecosystem: "pypi".to_string(),
        scope: "required".to_string(),
    })
}

pub fn parse_requirements_txt(content: &str) -> Vec<SbomComponent> {
    content
        .lines()
        .filter_map(parse_pep508_requirement)
        .collect()
}

pub fn parse_pyproject_toml(content: &str) -> Vec<SbomComponent> {
    static QUOTED_RE: OnceLock<Regex> = OnceLock::new();
    let quoted_re = QUOTED_RE.get_or_init(|| Regex::new(r#"["']([^"']+)["']"#).unwrap());

    let mut out = Vec::new();
    let mut section = String::new();
    let mut in_project_deps = false;

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line.trim_matches(|c| c == '[' || c == ']').trim().to_string();
            in_project_deps = false;
            continue;
        }

        if section == "project" {
            if line.starts_with("dependencies") && line.contains('=') && line.contains('[') {
                in_project_deps = true;
                for caps in quoted_re.captures_iter(line) {
                    if let Some(m) = caps.get(1) {
                        if let Some(comp) = parse_pep508_requirement(m.as_str()) {
                            out.push(comp);
                        }
                    }
                }
                if line.contains(']') {
                    in_project_deps = false;
                }
                continue;
            }
            if in_project_deps {
                for caps in quoted_re.captures_iter(line) {
                    if let Some(m) = caps.get(1) {
                        if let Some(comp) = parse_pep508_requirement(m.as_str()) {
                            out.push(comp);
                        }
                    }
                }
                if line.contains(']') {
                    in_project_deps = false;
                }
            }
        } else if section == "tool.poetry.dependencies" {
            if let Some((k, v)) = line.split_once('=') {
                let pkg = k.trim().trim_matches('"').trim_matches('\'');
                if pkg.eq_ignore_ascii_case("python") || pkg.is_empty() {
                    continue;
                }
                let raw_v = v.trim();
                let ver_str = if raw_v.starts_with('"') || raw_v.starts_with('\'') {
                    raw_v
                        .trim_matches('"')
                        .trim_matches('\'')
                        .trim_start_matches(['^', '~', '=', '>', '<'])
                        .trim()
                } else {
                    "unpinned"
                };
                let version = if ver_str.is_empty() || ver_str == "*" {
                    "unpinned"
                } else {
                    ver_str
                };
                out.push(SbomComponent {
                    name: pkg.to_string(),
                    version: version.to_string(),
                    purl: build_purl("pypi", pkg, version),
                    ecosystem: "pypi".to_string(),
                    scope: "required".to_string(),
                });
            }
        }
    }

    out
}

fn build_cyclonedx_bom(components: &[SbomComponent]) -> CycloneDxBom {
    let cdx_components = components
        .iter()
        .map(|c| CycloneDxComponent {
            component_type: "library".to_string(),
            name: c.name.clone(),
            version: c.version.clone(),
            purl: c.purl.clone(),
            scope: c.scope.clone(),
            properties: vec![CycloneDxProperty {
                name: "evonet:ecosystem".to_string(),
                value: c.ecosystem.clone(),
            }],
        })
        .collect();

    CycloneDxBom {
        bom_format: "CycloneDX".to_string(),
        spec_version: "1.5".to_string(),
        serial_number: format!("urn:uuid:{}", Uuid::new_v4()),
        version: 1,
        metadata: CycloneDxMetadata {
            timestamp: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            tools: vec![CycloneDxTool {
                vendor: "EvoNet AI".to_string(),
                name: "evonet-sec-core".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
            }],
        },
        components: cdx_components,
    }
}

// ---------------------------------------------------------------------------
// OSV.dev Batch Client & Offline ThreatIntelSnapshot Correlator
// ---------------------------------------------------------------------------

async fn query_osv_batch(
    osv_url: &str,
    components: &[SbomComponent],
) -> Result<HashMap<String, Vec<serde_json::Value>>, SecError> {
    let mut queryable: Vec<(&SbomComponent, serde_json::Value)> = Vec::new();
    for comp in components {
        if comp.version.is_empty() || comp.version.eq_ignore_ascii_case("unpinned") {
            continue;
        }
        if let Some(osv_eco) = comp.osv_ecosystem() {
            queryable.push((
                comp,
                serde_json::json!({
                    "version": comp.version,
                    "package": { "name": comp.name, "ecosystem": osv_eco }
                }),
            ));
        } else if comp.purl.starts_with("pkg:") {
            queryable.push((
                comp,
                serde_json::json!({ "package": { "purl": comp.purl } }),
            ));
        }
    }

    if queryable.is_empty() {
        return Ok(HashMap::new());
    }

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(15))
        .user_agent("EvoNet-Security-Desktop/0.1.0")
        .build()
        .map_err(|e| SecError::Network(format!("Failed to initialize OSV HTTP client: {}", e)))?;

    let mut findings: HashMap<String, Vec<serde_json::Value>> = HashMap::new();

    for chunk in queryable.chunks(100) {
        let queries: Vec<&serde_json::Value> = chunk.iter().map(|(_, q)| q).collect();
        let resp = client
            .post(osv_url)
            .json(&serde_json::json!({ "queries": queries }))
            .send()
            .await
            .map_err(|e| SecError::Network(format!("OSV.dev querybatch request failed: {}", e)))?;

        if !resp.status().is_success() {
            return Err(SecError::Network(format!(
                "OSV.dev querybatch returned HTTP {}",
                resp.status().as_u16()
            )));
        }

        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| SecError::Network(format!("Invalid OSV.dev JSON response: {}", e)))?;

        if let Some(results) = body.get("results").and_then(|v| v.as_array()) {
            for (idx, item) in results.iter().enumerate() {
                if idx >= chunk.len() {
                    break;
                }
                if let Some(vulns) = item.get("vulns").and_then(|v| v.as_array()) {
                    if !vulns.is_empty() {
                        let comp = chunk[idx].0;
                        findings
                            .entry(comp.purl.clone())
                            .or_default()
                            .extend(vulns.iter().cloned());
                    }
                }
            }
        }
    }

    Ok(findings)
}

fn extract_osv_cve_ids(vuln: &serde_json::Value) -> Vec<String> {
    static CVE_RE: OnceLock<Regex> = OnceLock::new();
    let cve_re = CVE_RE.get_or_init(|| Regex::new(r"(?i)^CVE-\d{4}-\d{4,}$").unwrap());
    let mut found = Vec::new();

    if let Some(vid) = vuln.get("id").and_then(|v| v.as_str()) {
        let up = vid.trim().to_ascii_uppercase();
        if cve_re.is_match(&up) {
            found.push(up);
        }
    }
    for field in ["aliases", "related"] {
        if let Some(arr) = vuln.get(field).and_then(|v| v.as_array()) {
            for tok in arr {
                if let Some(s) = tok.as_str() {
                    let up = s.trim().to_ascii_uppercase();
                    if cve_re.is_match(&up) && !found.contains(&up) {
                        found.push(up);
                    }
                }
            }
        }
    }
    found
}

fn extract_osv_cvss(vuln: &serde_json::Value) -> Option<f64> {
    if let Some(db) = vuln.get("database_specific").and_then(|v| v.as_object()) {
        for key in ["cvss_score", "cvssScore", "score"] {
            if let Some(n) = db.get(key).and_then(|v| v.as_f64()) {
                if (0.0..=10.0).contains(&n) {
                    return Some((n * 100.0).round() / 100.0);
                }
            }
        }
        if let Some(sev) = db.get("severity").and_then(|v| v.as_str()) {
            match sev.trim().to_ascii_uppercase().as_str() {
                "CRITICAL" => return Some(9.5),
                "HIGH" => return Some(7.8),
                "MODERATE" | "MEDIUM" => return Some(5.5),
                "LOW" => return Some(3.0),
                _ => {}
            }
        }
    }
    None
}

fn extract_osv_fixed_versions(vuln: &serde_json::Value) -> Vec<String> {
    let mut fixed = Vec::new();
    if let Some(affected) = vuln.get("affected").and_then(|v| v.as_array()) {
        for aff in affected {
            if let Some(ranges) = aff.get("ranges").and_then(|v| v.as_array()) {
                for rng in ranges {
                    if let Some(events) = rng.get("events").and_then(|v| v.as_array()) {
                        for ev in events {
                            if let Some(ver) = ev.get("fixed").and_then(|v| v.as_str()) {
                                let t = ver.trim();
                                if !t.is_empty() && !fixed.iter().any(|x| x == t) {
                                    fixed.push(t.to_string());
                                    if fixed.len() >= 10 {
                                        return fixed;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    fixed
}

fn correlate_components(
    components: &[SbomComponent],
    threat_snapshot: Option<&ThreatIntelSnapshot>,
    osv_hits: &HashMap<String, Vec<serde_json::Value>>,
    osv_queried: bool,
) -> Vec<CorrelatedVulnerability> {
    let mut cve_by_id: HashMap<String, &RadarCveEntry> = HashMap::new();
    let mut cves_by_product: HashMap<String, Vec<&RadarCveEntry>> = HashMap::new();

    if let Some(snap) = threat_snapshot {
        for entry in &snap.radar_cves {
            let cid = entry.cve_id.trim().to_ascii_uppercase();
            if cid.is_empty() {
                continue;
            }
            cve_by_id.insert(cid, entry);
            for prod in &entry.affected_products {
                let norm = normalize_pkg_name(prod);
                if !norm.is_empty() {
                    let list = cves_by_product.entry(norm).or_default();
                    if !list.iter().any(|e| e.cve_id.eq_ignore_ascii_case(&entry.cve_id)) {
                        list.push(entry);
                    }
                }
            }
        }
    }

    let mut correlated: Vec<CorrelatedVulnerability> = Vec::new();
    let mut seen_keys: HashSet<(String, String)> = HashSet::new();

    // 1. OSV findings enriched with Threat Intel KEV/EPSS/CVSS
    for comp in components {
        if let Some(vulns) = osv_hits.get(&comp.purl) {
            for vuln in vulns {
                let vid = vuln
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if vid.is_empty() {
                    continue;
                }
                let cve_ids = extract_osv_cve_ids(vuln);
                let matched_radar = cve_ids
                    .iter()
                    .find_map(|cid| cve_by_id.get(cid).copied());

                let is_kev = matched_radar.map(|r| r.kev).unwrap_or(false);
                let kev_due = matched_radar.and_then(|r| r.kev_due_date.clone());
                let epss = matched_radar.and_then(|r| r.epss);
                let cvss = matched_radar
                    .and_then(|r| r.cvss)
                    .or_else(|| extract_osv_cvss(vuln));
                let cwe = matched_radar.map(|r| r.cwe.clone()).unwrap_or_default();
                let (score, bucket) = compute_risk_priority(is_kev, epss, cvss);

                let dedup_id = cve_ids.first().cloned().unwrap_or_else(|| vid.clone());
                if !seen_keys.insert((comp.purl.clone(), dedup_id)) {
                    continue;
                }

                let mut sources = vec!["osv".to_string()];
                if matched_radar.is_some() {
                    sources.push(
                        if is_kev {
                            "cloudflare_radar_kev"
                        } else {
                            "cloudflare_radar"
                        }
                        .to_string(),
                    );
                }

                let summary = vuln
                    .get("summary")
                    .and_then(|v| v.as_str())
                    .or_else(|| matched_radar.map(|r| r.description.as_str()))
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .take(512)
                    .collect();

                correlated.push(CorrelatedVulnerability {
                    vuln_id: vid,
                    cve_ids,
                    component_name: comp.name.clone(),
                    component_version: comp.version.clone(),
                    component_purl: comp.purl.clone(),
                    ecosystem: comp.ecosystem.clone(),
                    kev: is_kev,
                    kev_due_date: kev_due,
                    epss,
                    cvss,
                    cwe,
                    priority_score: score,
                    priority_bucket: bucket.to_string(),
                    summary,
                    fixed_versions: extract_osv_fixed_versions(vuln),
                    sources,
                });
            }
        }
    }

    // 2. Offline / air-gapped snapshot product correlation
    if !cves_by_product.is_empty() {
        for comp in components {
            let norm = normalize_pkg_name(&comp.name);
            let mut candidates = cves_by_product.get(&norm);
            if candidates.is_none() {
                if let Some((_, tail)) = comp.name.rsplit_once('/') {
                    candidates = cves_by_product.get(&normalize_pkg_name(tail));
                }
            }
            if let Some(entries) = candidates {
                for entry in entries {
                    let cid = entry.cve_id.trim().to_ascii_uppercase();
                    if !seen_keys.insert((comp.purl.clone(), cid.clone())) {
                        continue;
                    }
                    let (score, bucket) = compute_risk_priority(entry.kev, entry.epss, entry.cvss);
                    let src_tag = if !osv_queried && entry.kev {
                        "offline_snapshot_kev"
                    } else if !osv_queried {
                        "offline_snapshot"
                    } else {
                        "radar_product_match"
                    };
                    correlated.push(CorrelatedVulnerability {
                        vuln_id: cid.clone(),
                        cve_ids: vec![cid],
                        component_name: comp.name.clone(),
                        component_version: comp.version.clone(),
                        component_purl: comp.purl.clone(),
                        ecosystem: comp.ecosystem.clone(),
                        kev: entry.kev,
                        kev_due_date: entry.kev_due_date.clone(),
                        epss: entry.epss,
                        cvss: entry.cvss,
                        cwe: entry.cwe.clone(),
                        priority_score: score,
                        priority_bucket: bucket.to_string(),
                        summary: entry.description.clone(),
                        fixed_versions: Vec::new(),
                        sources: vec![src_tag.to_string()],
                    });
                }
            }
        }
    }

    // Deterministic risk ranking: highest score + KEV first
    correlated.sort_by(|a, b| {
        b.priority_score
            .cmp(&a.priority_score)
            .then_with(|| b.kev.cmp(&a.kev))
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
            .then_with(|| a.vuln_id.cmp(&b.vuln_id))
            .then_with(|| a.component_purl.cmp(&b.component_purl))
    });

    correlated
}

/// Scan a local project directory for exposed secrets, generate a deterministic CycloneDX 1.5 SBOM,
/// and correlate vulnerabilities against an offline signed `ThreatIntelSnapshot` and/or OSV.dev.
pub async fn scan_project_directory(
    root: &Path,
    threat_snapshot: Option<&ThreatIntelSnapshot>,
    query_osv_online: bool,
) -> Result<ProjectScanReport, SecError> {
    scan_project_directory_with_osv_url(root, threat_snapshot, query_osv_online, OSV_QUERYBATCH_URL)
        .await
}

/// Testable variant accepting a custom OSV batch endpoint URL.
pub async fn scan_project_directory_with_osv_url(
    root: &Path,
    threat_snapshot: Option<&ThreatIntelSnapshot>,
    query_osv_online: bool,
    osv_url: &str,
) -> Result<ProjectScanReport, SecError> {
    if !root.is_dir() {
        return Err(SecError::InvalidInput(format!(
            "Project root directory does not exist: {}",
            root.display()
        )));
    }

    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    let mut files_scanned = 0usize;
    let mut secret_findings: Vec<SecretFinding> = Vec::new();
    let mut raw_components: Vec<SbomComponent> = Vec::new();

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut children: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|de| de.path()))
            .collect();
        children.sort();

        for path in children {
            if files_scanned >= MAX_FILES_WALKED {
                break;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                    if SKIP_DIRS.contains(&name) {
                        continue;
                    }
                }
                stack.push(path);
                continue;
            }
            if !meta.is_file() || meta.len() > MAX_SCAN_FILE_BYTES {
                continue;
            }

            let Ok(bytes) = fs::read(&path) else {
                continue;
            };
            // Skip binary files (NUL byte in first 4KB or invalid UTF-8)
            let probe_len = bytes.len().min(4096);
            if bytes[..probe_len].contains(&0) {
                continue;
            }
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };

            files_scanned += 1;
            let rel_path = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");

            // 1. Parse manifests / lockfiles into CycloneDX components
            let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            match file_name {
                "package-lock.json" => raw_components.extend(parse_package_lock_json(text)),
                "Cargo.lock" => raw_components.extend(parse_cargo_lock(text)),
                "requirements.txt" => raw_components.extend(parse_requirements_txt(text)),
                "pyproject.toml" => raw_components.extend(parse_pyproject_toml(text)),
                _ => {}
            }

            // 2. Scan source/config files for exposed secrets (skip lockfiles to avoid hash noise)
            if !matches!(file_name, "package-lock.json" | "Cargo.lock") {
                for (idx, line) in text.lines().enumerate() {
                    for hit in scan_secrets_only(line) {
                        secret_findings.push(SecretFinding {
                            file_path: rel_path.clone(),
                            line_number: idx + 1,
                            rule_id: hit.rule_id,
                            category: hit.category,
                            severity: hit.severity,
                            masked_preview: hit.masked_preview,
                            evidence_digest: hit.evidence_digest,
                        });
                    }
                }
            }
        }
    }

    // Deduplicate & deterministically sort SBOM components
    let mut comp_map: BTreeMap<(String, String, String), SbomComponent> = BTreeMap::new();
    for c in raw_components {
        comp_map
            .entry((c.ecosystem.clone(), c.name.clone(), c.version.clone()))
            .or_insert(c);
    }
    let components: Vec<SbomComponent> = comp_map.into_values().collect();

    let mut by_ecosystem: BTreeMap<String, usize> = BTreeMap::new();
    for c in &components {
        *by_ecosystem.entry(c.ecosystem.clone()).or_insert(0) += 1;
    }

    let sbom = build_cyclonedx_bom(&components);

    let (osv_hits, osv_queried) = if query_osv_online {
        let hits = query_osv_batch(osv_url, &components).await?;
        (hits, true)
    } else {
        (HashMap::new(), false)
    };

    let matched = correlate_components(&components, threat_snapshot, &osv_hits, osv_queried);
    let immediate_action_kev: Vec<CorrelatedVulnerability> = matched
        .iter()
        .filter(|v| v.priority_bucket == "immediate_action_kev")
        .cloned()
        .collect();
    let high_priority: Vec<CorrelatedVulnerability> = matched
        .iter()
        .filter(|v| v.priority_bucket == "high_priority")
        .cloned()
        .collect();
    let watch_list: Vec<CorrelatedVulnerability> = matched
        .iter()
        .filter(|v| v.priority_bucket == "watch_list")
        .cloned()
        .collect();

    Ok(ProjectScanReport {
        schema: EVONET_SECURITY_SCHEMA.to_string(),
        generated_at_utc: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        project_root: root.display().to_string(),
        files_scanned,
        secret_findings,
        sbom,
        total_components_scanned: components.len(),
        by_ecosystem,
        matched_vulnerabilities: matched,
        immediate_action_kev,
        high_priority,
        watch_list,
        osv_queried,
        snapshot_id: threat_snapshot.map(|s| s.snapshot_id.clone()),
        air_gapped_verified: threat_snapshot.is_some() && !osv_queried,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn scans_project_secrets_generates_cyclonedx15_and_correlates_kev_offline() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        // Ignored directory (must NOT be scanned)
        std::fs::create_dir_all(root.join("node_modules").join("ignored")).unwrap();
        let ignored_tok = format!("sk-proj-{}", "IgnOrEdToKeN1234567890123456");
        std::fs::write(
            root.join("node_modules").join("ignored").join("leak.js"),
            format!("const k = '{}';", ignored_tok),
        )
        .unwrap();

        // Exposed secret in app source
        let fake_aws = format!("{}{}", "AKIA", "X1Y2Z3W4V5U6T7S8");
        std::fs::write(
            root.join("config.py"),
            format!("AWS_ACCESS_KEY_ID = \"{}\"\n", fake_aws),
        )
        .unwrap();

        // package-lock.json
        std::fs::write(
            root.join("package-lock.json"),
            r#"{
                "name": "demo-app",
                "lockfileVersion": 3,
                "packages": {
                    "": { "name": "demo-app", "version": "1.0.0" },
                    "node_modules/lodash": { "version": "4.17.20" },
                    "node_modules/@modelcontextprotocol/sdk": { "version": "1.0.1" }
                }
            }"#,
        )
        .unwrap();

        // Cargo.lock
        std::fs::write(
            root.join("Cargo.lock"),
            r#"
[[package]]
name = "openssl"
version = "0.10.55"

[[package]]
name = "tokio"
version = "1.40.0"
"#,
        )
        .unwrap();

        // requirements.txt
        std::fs::write(
            root.join("requirements.txt"),
            "# comment\nfastapi==0.115.0\nrequests>=2.31.0 ; python_version >= '3.10'\n",
        )
        .unwrap();

        let snapshot = ThreatIntelSnapshot {
            schema: EVONET_SECURITY_SCHEMA.to_string(),
            snapshot_id: "ti-test-kev-001".to_string(),
            generated_at_utc: "2026-12-01T00:00:00Z".to_string(),
            expires_at_utc: "2099-12-01T00:00:00Z".to_string(),
            source_mode: "offline_snapshot".to_string(),
            kid: "portal-v4".to_string(),
            radar_cves: vec![
                RadarCveEntry {
                    cve_id: "CVE-2025-99991".to_string(),
                    description: "Critical actively exploited KEV in lodash".to_string(),
                    cvss: Some(9.8),
                    epss: Some(0.94),
                    kev: true,
                    kev_date_added: Some("2026-01-10".to_string()),
                    kev_due_date: Some("2026-01-31".to_string()),
                    cwe: vec!["CWE-94".to_string()],
                    affected_products: vec!["lodash".to_string()],
                    published_at: Some("2026-01-01T00:00:00Z".to_string()),
                    source: "cloudflare_radar".to_string(),
                },
                RadarCveEntry {
                    cve_id: "CVE-2025-88882".to_string(),
                    description: "High severity issue in requests".to_string(),
                    cvss: Some(7.5),
                    epss: Some(0.35),
                    kev: false,
                    kev_date_added: None,
                    kev_due_date: None,
                    cwe: vec!["CWE-200".to_string()],
                    affected_products: vec!["requests".to_string()],
                    published_at: None,
                    source: "cloudflare_radar".to_string(),
                },
            ],
            l7_attack_trends: serde_json::json!({}),
            ai_bot_trends: serde_json::json!({}),
            recommended_canary_additions: vec![],
        };

        let report = scan_project_directory(root, Some(&snapshot), false)
            .await
            .expect("scan must succeed");

        // Secret finding present, raw secret NEVER leaked, node_modules ignored
        assert_eq!(report.secret_findings.len(), 1);
        assert_eq!(report.secret_findings[0].file_path, "config.py");
        assert_eq!(report.secret_findings[0].line_number, 1);
        assert!(!report.secret_findings[0].masked_preview.contains(&fake_aws));
        assert_eq!(report.secret_findings[0].evidence_digest.len(), 16);

        // CycloneDX 1.5 SBOM verification
        assert_eq!(report.sbom.bom_format, "CycloneDX");
        assert_eq!(report.sbom.spec_version, "1.5");
        assert_eq!(report.total_components_scanned, 6);
        assert_eq!(report.by_ecosystem.get("npm"), Some(&2));
        assert_eq!(report.by_ecosystem.get("cargo"), Some(&2));
        assert_eq!(report.by_ecosystem.get("pypi"), Some(&2));

        // KEV prioritized strictly ahead of high_priority
        assert_eq!(report.immediate_action_kev.len(), 1);
        assert_eq!(report.immediate_action_kev[0].vuln_id, "CVE-2025-99991");
        assert!(report.immediate_action_kev[0].priority_score >= 90);
        assert_eq!(report.high_priority.len(), 1);
        assert_eq!(report.high_priority[0].vuln_id, "CVE-2025-88882");
        assert!(report.air_gapped_verified);
    }
}
