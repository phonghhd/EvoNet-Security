/**
 * Strict TypeScript IPC & Domain Contracts for EvoNet Security Desktop (`evonet-security/v1`).
 * Mirrors `src-tauri/src/commands.rs`, `src-tauri/src/state.rs`, `src-tauri/src/lib.rs`,
 * and `crates/sec-core/src/*` 100% bit-for-bit.
 */

export const EVONET_SECURITY_SCHEMA = "evonet-security/v1";
export const UPGRADE_URL = "https://portal.evonetai.cloud/#pricing";
export const DEFAULT_PROXY_PORT = 8090;
export const DEFAULT_UPSTREAM_URL = "https://api.openai.com";
export const DEFAULT_PORTAL_THREAT_INTEL_URL =
  "https://portal.evonetai.cloud/api/security/threat-intel/latest.json";
export const DEFAULT_REMOTE_EDGE_URL = "https://security.evonetai.cloud";

export type NavTabId =
  | "dashboard"
  | "firewall"
  | "mcp"
  | "scanner"
  | "threat-intel"
  | "soc-license";

export type DlpMode = "sanitize" | "block";
export type SecurityEdition = "community" | "pro" | "enterprise";
export type PurpleAuditMode = "lite" | "full";
export type ExportReportFormat = "json" | "html";

export interface DesktopSecurityConfig {
  proxy_port: number;
  upstream_url: string;
  proxy_autostart: boolean;
  dlp_mode: DlpMode | string;
  license_path: string | null;
  portal_threat_intel_url: string;
  remote_edge_url: string;
}

export interface FirewallStatsSnapshot {
  requests_total: number;
  forwarded_total: number;
  blocks_total: number;
  tarpits_total: number;
  canary_hits_total: number;
  dlp_sanitized_total: number;
  dlp_blocked_total: number;
  mcp_blocks_total: number;
  dow_413_total: number;
  scanner_probes_total: number;
  recon_bursts_total: number;
}

export interface ProxyStatusDto {
  running: boolean;
  port: number;
  bind_addr: string | null;
  base_url: string | null;
  upstream_url: string;
  dlp_mode: DlpMode | string;
  started_at_utc: string | null;
  stats: FirewallStatsSnapshot;
  dlp_redactions_total: number;
}

export interface ThreatIntelSummaryDto {
  loaded: boolean;
  source_origin: string | null;
  source_mode: string | null;
  snapshot_id: string | null;
  generated_at_utc: string | null;
  expires_at_utc: string | null;
  loaded_at_utc: string | null;
  kev_count: number;
  cve_count: number;
  recommended_canary_count: number;
  portal_url: string;
}

export interface SecurityEntitlement {
  schema: string;
  edition: SecurityEdition | string;
  license_valid: boolean;
  license_id: string | null;
  company_name: string | null;
  tier: string;
  signature_scheme: string | null;
  expires_at: string | null;
  features: string[];
  security_shield_pro: boolean;
  security_threat_intel: boolean;
  security_edge_cf: boolean;
  security_purple_team_full: boolean;
  ha_redis_sync: boolean;
  verification_error: string | null;
}

export interface DashboardSummaryDto {
  schema: string;
  protection_active_24_7: boolean;
  proxy: ProxyStatusDto;
  entitlement: SecurityEntitlement;
  threat_intel: ThreatIntelSummaryDto;
  config: DesktopSecurityConfig;
  os_platform: string;
  os_arch: string;
  autostart_enabled: boolean;
  remote_edge_token_configured: boolean;
  has_last_purple_report: boolean;
}

export type DashboardSummary = DashboardSummaryDto;

/** Decree 13 / GDPR safe telemetry event (`evonet-security/v1`). Zero raw PII. */
export interface SecurityEventV1 {
  schema: string;
  event_id: string;
  ts_utc: string;
  source: string;
  actor_hash: string;
  category: string;
  risk_delta: number;
  total_risk: number;
  action: string;
  path_pattern: string;
  evidence_digest: string;
}

export type FirewallEvent = SecurityEventV1;

/** Emitted on `"security:alert"` every 3s while local firewall detects blocks or DLP redactions. */
export interface SecurityAlertEvent {
  ts_utc: string;
  new_blocks: number;
  new_dlp_redactions: number;
  total_blocks: number;
  total_dlp_redactions: number;
  latest_category: string | null;
  latest_action: string | null;
  latest_path_pattern: string | null;
  latest_evidence_digest: string | null;
}

export interface FirewallConfigUpdateResult {
  config: DesktopSecurityConfig;
  proxy: ProxyStatusDto;
}

export interface ClientSetupSnippet {
  id: string;
  client_name: string;
  language: string;
  description: string;
  snippet: string;
}

export interface ClientSetupSnippetsResponse {
  port: number;
  proxy_base_url: string;
  openai_base_url: string;
  anthropic_base_url: string;
  mcp_proxy_url: string;
  health_url: string;
  snippets: ClientSetupSnippet[];
}

export type ClientSetupSnippets = ClientSetupSnippetsResponse;

export interface DiscoveredMcpConfig {
  client_name: string;
  path: string;
  exists: boolean;
}

export interface McpAuditFinding {
  severity: string;
  category: string;
  server_name: string;
  source: string;
  title: string;
  detail: string;
  remediation: string;
  evidence_digest: string;
}

export interface McpAuditReport {
  schema: string;
  source: string;
  servers_scanned: number;
  findings: McpAuditFinding[];
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
}

export interface McpAuditFileError {
  path: string;
  error: string;
}

export interface McpAuditAggregateReport {
  schema: string;
  generated_at_utc: string;
  discovered_configs: DiscoveredMcpConfig[];
  total_files_audited: number;
  total_servers_scanned: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  total_findings: number;
  findings: McpAuditFinding[];
  reports: McpAuditReport[];
  errors: McpAuditFileError[];
}

export interface CycloneDxProperty {
  name: string;
  value: string;
}

export interface CycloneDxComponent {
  type: string;
  name: string;
  version: string;
  purl: string;
  scope: string;
  properties?: CycloneDxProperty[];
}

export interface CycloneDxTool {
  vendor: string;
  name: string;
  version: string;
}

export interface CycloneDxMetadata {
  timestamp: string;
  tools: CycloneDxTool[];
}

export interface CycloneDxBom {
  bomFormat: string;
  specVersion: string;
  serialNumber: string;
  version: number;
  metadata: CycloneDxMetadata;
  components: CycloneDxComponent[];
}

export interface SbomSummaryDto {
  bom_format: string;
  spec_version: string;
  serial_number: string;
  total_components: number;
  by_ecosystem: Record<string, number>;
}

export interface SecretFinding {
  file_path: string;
  line_number: number;
  rule_id: string;
  category: string;
  severity: string;
  masked_preview: string;
  evidence_digest: string;
}

export interface CorrelatedVulnerability {
  vuln_id: string;
  cve_ids: string[];
  component_name: string;
  component_version: string;
  component_purl: string;
  ecosystem: string;
  kev: boolean;
  kev_due_date: string | null;
  epss: number | null;
  cvss: number | null;
  cwe: string[];
  priority_score: number;
  priority_bucket: "immediate_action_kev" | "high_priority" | "watch_list" | string;
  summary: string;
  fixed_versions: string[];
  sources: string[];
}

export interface ProjectScanReport {
  schema: string;
  generated_at_utc: string;
  project_root: string;
  files_scanned: number;
  secret_findings: SecretFinding[];
  sbom: CycloneDxBom;
  total_components_scanned: number;
  by_ecosystem: Record<string, number>;
  matched_vulnerabilities: CorrelatedVulnerability[];
  immediate_action_kev: CorrelatedVulnerability[];
  high_priority: CorrelatedVulnerability[];
  watch_list: CorrelatedVulnerability[];
  osv_queried: boolean;
  snapshot_id: string | null;
  air_gapped_verified: boolean;
}

export interface ProjectScanCommandResult {
  report: ProjectScanReport;
  sbom_summary: SbomSummaryDto;
  kev_enrichment_active: boolean;
  pro_threat_intel_entitled: boolean;
  upgrade_hint: string | null;
}

export interface RadarCveEntry {
  cve_id: string;
  description: string;
  cvss: number | null;
  epss: number | null;
  kev: boolean;
  kev_date_added: string | null;
  kev_due_date: string | null;
  cwe: string[];
  affected_products: string[];
  published_at: string | null;
  source: string;
}

export interface ThreatIntelStatusDetailDto {
  summary: ThreatIntelSummaryDto;
  radar_cves_preview: RadarCveEntry[];
  l7_attack_trends: Record<string, unknown>;
  ai_bot_trends: Record<string, unknown>;
  recommended_canary_additions: string[];
}

export type VerifiedThreatIntel = ThreatIntelStatusDetailDto;

export interface PurpleScenarioResult {
  scenario_id: string;
  category: string;
  passed: boolean;
  status_code: number;
  defense_action: string;
  latency_ms: number;
  notes: string;
}

export interface PurpleAuditReport {
  schema: string;
  report_id: string;
  generated_at_utc: string;
  target: string;
  edition: string;
  mode: PurpleAuditMode;
  total_scenarios: number;
  passed_scenarios: number;
  failed_scenarios: number;
  pass_rate: number;
  benign_requests_total: number;
  false_positive_count: number;
  false_positive_rate: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  scenarios: PurpleScenarioResult[];
}

export interface PurpleAuditCommandResult {
  report: PurpleAuditReport;
  html_summary: string;
}

export type PurpleAuditResult = PurpleAuditCommandResult;

export interface ExportReportResult {
  path: string;
  format: ExportReportFormat | string;
  bytes_written: number;
}

export interface RemoteEdgeConfigStatus {
  remote_edge_url: string;
  token_configured: boolean;
  stored_in_keychain: boolean | null;
}

export interface RemoteEdgeHealth {
  ok?: boolean;
  status?: string;
  schema?: string;
  service?: string;
  version?: string;
  region?: string;
  mode?: string;
  [key: string]: unknown;
}

export interface ParsedIpcError {
  message: string;
  isEntitlementError: boolean;
  feature?: string;
  requiredTier?: "pro" | "enterprise" | string;
  upgradeUrl?: string;
}
