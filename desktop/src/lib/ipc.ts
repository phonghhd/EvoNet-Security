/**
 * Typed Tauri v2 IPC Client + Event Listener Bridge for EvoNet Security Desktop.
 *
 * Guarantees 100% command name, camelCase parameter, and event name parity
 * with `src-tauri/src/commands.rs` and `src-tauri/src/lib.rs`, plus a clean
 * Browser-Preview safe fallback when inspecting UI outside the Tauri webview.
 */

import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { open as dialogOpen, save as dialogSave } from "@tauri-apps/plugin-dialog";
import { openUrl } from "@tauri-apps/plugin-opener";
import { writeText as clipboardWriteText } from "@tauri-apps/plugin-clipboard-manager";

import { isSafeExternalHttpsUrl } from "./format";
import {
  DEFAULT_PORTAL_THREAT_INTEL_URL,
  DEFAULT_PROXY_PORT,
  DEFAULT_REMOTE_EDGE_URL,
  DEFAULT_UPSTREAM_URL,
  EVONET_SECURITY_SCHEMA,
  UPGRADE_URL,
  type ClientSetupSnippetsResponse,
  type DashboardSummaryDto,
  type ExportReportFormat,
  type ExportReportResult,
  type FirewallConfigUpdateResult,
  type McpAuditAggregateReport,
  type ProjectScanCommandResult,
  type ProxyStatusDto,
  type PurpleAuditCommandResult,
  type PurpleAuditMode,
  type RemoteEdgeConfigStatus,
  type RemoteEdgeHealth,
  type SecurityAlertEvent,
  type SecurityEntitlement,
  type SecurityEventV1,
  type ThreatIntelStatusDetailDto,
} from "./types";

export const TAURI_EVENTS = {
  STATE_CHANGED: "security:state_changed",
  ALERT: "security:alert",
  THREAT_INTEL_UPDATED: "security:threat_intel_updated",
  MCP_QUICK_AUDIT: "security:mcp_quick_audit",
} as const;

export function isTauriRuntime(): boolean {
  if (typeof window === "undefined") return false;
  const win = window as unknown as Record<string, unknown>;
  return Boolean(win.__TAURI_INTERNALS__ || win.__TAURI__);
}

function createPreviewEntitlement(): SecurityEntitlement {
  return {
    schema: EVONET_SECURITY_SCHEMA,
    edition: "community",
    license_valid: false,
    license_id: null,
    company_name: null,
    tier: "community",
    signature_scheme: null,
    expires_at: null,
    features: [],
    security_shield_pro: false,
    security_threat_intel: false,
    security_edge_cf: false,
    security_purple_team_full: false,
    ha_redis_sync: false,
    verification_error: null,
  };
}

export function createBrowserPreviewSummary(): DashboardSummaryDto {
  return {
    schema: EVONET_SECURITY_SCHEMA,
    protection_active_24_7: false,
    proxy: {
      running: false,
      port: DEFAULT_PROXY_PORT,
      bind_addr: null,
      base_url: null,
      upstream_url: DEFAULT_UPSTREAM_URL,
      dlp_mode: "sanitize",
      started_at_utc: null,
      stats: {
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
      },
      dlp_redactions_total: 0,
    },
    entitlement: createPreviewEntitlement(),
    threat_intel: {
      loaded: false,
      source_origin: null,
      source_mode: null,
      snapshot_id: null,
      generated_at_utc: null,
      expires_at_utc: null,
      loaded_at_utc: null,
      kev_count: 0,
      cve_count: 0,
      recommended_canary_count: 0,
      portal_url: DEFAULT_PORTAL_THREAT_INTEL_URL,
    },
    config: {
      proxy_port: DEFAULT_PROXY_PORT,
      upstream_url: DEFAULT_UPSTREAM_URL,
      proxy_autostart: true,
      dlp_mode: "sanitize",
      license_path: null,
      portal_threat_intel_url: DEFAULT_PORTAL_THREAT_INTEL_URL,
      remote_edge_url: DEFAULT_REMOTE_EDGE_URL,
    },
    os_platform: "browser-preview",
    os_arch: "web",
    autostart_enabled: false,
    remote_edge_token_configured: false,
    has_last_purple_report: false,
  };
}

export function createBrowserPreviewSnippets(port = DEFAULT_PROXY_PORT): ClientSetupSnippetsResponse {
  const effectivePort = port > 0 ? port : DEFAULT_PROXY_PORT;
  const base = `http://127.0.0.1:${effectivePort}`;
  const openaiBase = `${base}/v1`;
  const mcpUrl = `${base}/mcp`;
  const healthUrl = `${base}/_evonet_sec/health`;
  return {
    port: effectivePort,
    proxy_base_url: base,
    openai_base_url: openaiBase,
    anthropic_base_url: base,
    mcp_proxy_url: mcpUrl,
    health_url: healthUrl,
    snippets: [
      {
        id: "cursor",
        client_name: "Cursor IDE",
        language: "json",
        description: "Override OpenAI Base URL in Cursor Settings -> Models -> OpenAI API Key:",
        snippet: `{\n  "openai.baseUrl": "${openaiBase}",\n  "evonet.security.mcpProxy": "${mcpUrl}"\n}`,
      },
      {
        id: "claude_code",
        client_name: "Claude Code CLI",
        language: "bash",
        description: "Route Claude Code traffic through EvoNet 24/7 Local AI Firewall:",
        snippet: `export ANTHROPIC_BASE_URL="${base}"\nclaude`,
      },
      {
        id: "terminal_env",
        client_name: "Terminal (OpenAI / Anthropic SDKs)",
        language: "bash",
        description: "Protect Python/Node AI scripts & CLI agents with Decree 13 DLP:",
        snippet: `export OPENAI_BASE_URL="${openaiBase}"\nexport ANTHROPIC_BASE_URL="${base}"`,
      },
      {
        id: "ollama_litellm",
        client_name: "Ollama / LiteLLM",
        language: "yaml",
        description: "Point LiteLLM or Ollama-compatible clients at EvoNet Firewall:",
        snippet: `api_base: ${openaiBase}\n# Health: curl -s ${healthUrl}`,
      },
    ],
  };
}

function requireTauriOrThrow(actionLabel: string): never {
  throw new Error(
    `Chế độ xem trước trình duyệt (Browser Preview): '${actionLabel}' cần chạy trong ứng dụng EvoNet Security Desktop (Tauri v2).`
  );
}

// ---------------------------------------------------------------------------
// All 23 Typed Rust Tauri v2 IPC Commands (`src-tauri/src/commands.rs`)
// ---------------------------------------------------------------------------

export async function getDashboardSummary(): Promise<DashboardSummaryDto> {
  if (!isTauriRuntime()) return createBrowserPreviewSummary();
  return invoke<DashboardSummaryDto>("get_dashboard_summary");
}

export async function getFirewallEvents(limit = 100): Promise<SecurityEventV1[]> {
  if (!isTauriRuntime()) return [];
  return invoke<SecurityEventV1[]>("get_firewall_events", { limit });
}

export async function startLocalFirewall(params?: {
  port?: number;
  upstreamUrl?: string;
  dlpMode?: string;
}): Promise<ProxyStatusDto> {
  if (!isTauriRuntime()) requireTauriOrThrow("start_local_firewall");
  return invoke<ProxyStatusDto>("start_local_firewall", {
    port: params?.port ?? null,
    upstreamUrl: params?.upstreamUrl ?? null,
    dlpMode: params?.dlpMode ?? null,
  });
}

export async function stopLocalFirewall(): Promise<ProxyStatusDto> {
  if (!isTauriRuntime()) requireTauriOrThrow("stop_local_firewall");
  return invoke<ProxyStatusDto>("stop_local_firewall");
}

export async function updateFirewallConfig(params: {
  upstreamUrl: string;
  dlpMode: string;
  proxyAutostart: boolean;
}): Promise<FirewallConfigUpdateResult> {
  if (!isTauriRuntime()) requireTauriOrThrow("update_firewall_config");
  return invoke<FirewallConfigUpdateResult>("update_firewall_config", {
    upstreamUrl: params.upstreamUrl,
    dlpMode: params.dlpMode,
    proxyAutostart: params.proxyAutostart,
  });
}

export async function getClientSetupSnippets(port?: number): Promise<ClientSetupSnippetsResponse> {
  if (!isTauriRuntime()) return createBrowserPreviewSnippets(port);
  return invoke<ClientSetupSnippetsResponse>("get_client_setup_snippets", {
    port: port ?? null,
  });
}

export async function runMcpAudit(customPaths?: string[]): Promise<McpAuditAggregateReport> {
  if (!isTauriRuntime()) requireTauriOrThrow("run_mcp_audit");
  return invoke<McpAuditAggregateReport>("run_mcp_audit", {
    customPaths: customPaths && customPaths.length > 0 ? customPaths : null,
  });
}

export async function scanProjectFolder(
  folderPath: string,
  queryOsvOnline: boolean
): Promise<ProjectScanCommandResult> {
  if (!isTauriRuntime()) requireTauriOrThrow("scan_project_folder");
  return invoke<ProjectScanCommandResult>("scan_project_folder", {
    folderPath,
    queryOsvOnline,
  });
}

export async function syncThreatIntelPortal(
  portalUrl?: string
): Promise<ThreatIntelStatusDetailDto> {
  if (!isTauriRuntime()) requireTauriOrThrow("sync_threat_intel_portal");
  return invoke<ThreatIntelStatusDetailDto>("sync_threat_intel_portal", {
    portalUrl: portalUrl?.trim() ? portalUrl.trim() : null,
  });
}

export async function importOfflineThreatIntel(
  filePath: string
): Promise<ThreatIntelStatusDetailDto> {
  if (!isTauriRuntime()) requireTauriOrThrow("import_offline_threat_intel");
  return invoke<ThreatIntelStatusDetailDto>("import_offline_threat_intel", {
    filePath,
  });
}

export async function getThreatIntelStatus(): Promise<ThreatIntelStatusDetailDto> {
  if (!isTauriRuntime()) {
    return {
      summary: createBrowserPreviewSummary().threat_intel,
      radar_cves_preview: [],
      l7_attack_trends: {},
      ai_bot_trends: {},
      recommended_canary_additions: [],
    };
  }
  return invoke<ThreatIntelStatusDetailDto>("get_threat_intel_status");
}

export async function runPurpleTeamAudit(mode: PurpleAuditMode): Promise<PurpleAuditCommandResult> {
  if (!isTauriRuntime()) requireTauriOrThrow("run_purple_team_audit");
  return invoke<PurpleAuditCommandResult>("run_purple_team_audit", { mode });
}

export async function exportReportFile(
  filePath: string,
  format: ExportReportFormat,
  content: string
): Promise<ExportReportResult> {
  if (!isTauriRuntime()) requireTauriOrThrow("export_report_file");
  return invoke<ExportReportResult>("export_report_file", {
    filePath,
    format,
    content,
  });
}

export async function saveRemoteEdgeConfig(
  edgeUrl: string,
  adminTokenOpt?: string | null
): Promise<RemoteEdgeConfigStatus> {
  if (!isTauriRuntime()) requireTauriOrThrow("save_remote_edge_config");
  return invoke<RemoteEdgeConfigStatus>("save_remote_edge_config", {
    edgeUrl,
    adminTokenOpt: adminTokenOpt && adminTokenOpt.trim() ? adminTokenOpt.trim() : null,
  });
}

export async function clearRemoteEdgeToken(): Promise<RemoteEdgeConfigStatus> {
  if (!isTauriRuntime()) requireTauriOrThrow("clear_remote_edge_token");
  return invoke<RemoteEdgeConfigStatus>("clear_remote_edge_token");
}

export async function checkRemoteEdgeHealth(edgeUrl?: string): Promise<RemoteEdgeHealth> {
  if (!isTauriRuntime()) requireTauriOrThrow("check_remote_edge_health");
  return invoke<RemoteEdgeHealth>("check_remote_edge_health", {
    edgeUrl: edgeUrl?.trim() ? edgeUrl.trim() : null,
  });
}

export async function getRemoteEdgeStatus(
  actorHash?: string
): Promise<Record<string, unknown>> {
  if (!isTauriRuntime()) requireTauriOrThrow("get_remote_edge_status");
  return invoke<Record<string, unknown>>("get_remote_edge_status", {
    actorHash: actorHash?.trim() ? actorHash.trim() : null,
  });
}

export async function updateRemoteEdgePolicy(
  policyPatch: Record<string, unknown>
): Promise<Record<string, unknown>> {
  if (!isTauriRuntime()) requireTauriOrThrow("update_remote_edge_policy");
  return invoke<Record<string, unknown>>("update_remote_edge_policy", {
    policyPatch,
  });
}

export async function resetRemoteEdgeActor(
  actorHash: string
): Promise<Record<string, unknown>> {
  if (!isTauriRuntime()) requireTauriOrThrow("reset_remote_edge_actor");
  return invoke<Record<string, unknown>>("reset_remote_edge_actor", {
    actorHash,
  });
}

export async function loadLicenseFile(filePath: string): Promise<SecurityEntitlement> {
  if (!isTauriRuntime()) requireTauriOrThrow("load_license_file");
  return invoke<SecurityEntitlement>("load_license_file", { filePath });
}

export async function clearLicense(): Promise<SecurityEntitlement> {
  if (!isTauriRuntime()) requireTauriOrThrow("clear_license");
  return invoke<SecurityEntitlement>("clear_license");
}

export async function getEntitlement(): Promise<SecurityEntitlement> {
  if (!isTauriRuntime()) return createPreviewEntitlement();
  return invoke<SecurityEntitlement>("get_entitlement");
}

export async function setAutostartEnabled(enabled: boolean): Promise<boolean> {
  if (!isTauriRuntime()) requireTauriOrThrow("set_autostart_enabled");
  return invoke<boolean>("set_autostart_enabled", { enabled });
}

// ---------------------------------------------------------------------------
// Tauri Event Listeners
// ---------------------------------------------------------------------------

export async function onSecurityStateChanged(
  handler: (summary: DashboardSummaryDto) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<DashboardSummaryDto>(TAURI_EVENTS.STATE_CHANGED, (evt) => handler(evt.payload));
}

export async function onSecurityAlert(
  handler: (alert: SecurityAlertEvent) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<SecurityAlertEvent>(TAURI_EVENTS.ALERT, (evt) => handler(evt.payload));
}

export async function onThreatIntelUpdated(
  handler: (detail: ThreatIntelStatusDetailDto) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<ThreatIntelStatusDetailDto>(TAURI_EVENTS.THREAT_INTEL_UPDATED, (evt) =>
    handler(evt.payload)
  );
}

export async function onMcpQuickAudit(
  handler: (report: McpAuditAggregateReport) => void
): Promise<UnlistenFn> {
  if (!isTauriRuntime()) return () => {};
  return listen<McpAuditAggregateReport>(TAURI_EVENTS.MCP_QUICK_AUDIT, (evt) =>
    handler(evt.payload)
  );
}

// ---------------------------------------------------------------------------
// Native OS Dialogs, Clipboard, and Safe External HTTPS Opener
// ---------------------------------------------------------------------------

export async function pickFileDialog(options: {
  title: string;
  filters?: Array<{ name: string; extensions: string[] }>;
}): Promise<string | null> {
  if (!isTauriRuntime()) requireTauriOrThrow("Mở hộp thoại chọn tệp");
  const selected = await dialogOpen({
    title: options.title,
    multiple: false,
    directory: false,
    filters: options.filters,
  });
  return typeof selected === "string" ? selected : null;
}

export async function pickFolderDialog(title: string): Promise<string | null> {
  if (!isTauriRuntime()) requireTauriOrThrow("Mở hộp thoại chọn thư mục dự án");
  const selected = await dialogOpen({
    title,
    multiple: false,
    directory: true,
  });
  return typeof selected === "string" ? selected : null;
}

export async function saveReportDialog(
  defaultFileName: string,
  format: ExportReportFormat
): Promise<string | null> {
  if (!isTauriRuntime()) requireTauriOrThrow("Lưu tệp báo cáo");
  const ext = format === "html" ? "html" : "json";
  const selected = await dialogSave({
    title: format === "html" ? "Xuất báo cáo HTML" : "Xuất báo cáo JSON",
    defaultPath: defaultFileName,
    filters: [
      {
        name: format === "html" ? "HTML Report" : "JSON Report",
        extensions: [ext],
      },
    ],
  });
  return typeof selected === "string" ? selected : null;
}

export async function copyToClipboard(text: string): Promise<void> {
  if (isTauriRuntime()) {
    await clipboardWriteText(text);
    return;
  }
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  throw new Error("Không thể truy cập Clipboard trên môi trường hiện tại.");
}

export async function openExternalUrl(url: string = UPGRADE_URL): Promise<void> {
  const target = (url || UPGRADE_URL).trim();
  if (!isSafeExternalHttpsUrl(target)) {
    throw new Error("Chỉ cho phép mở liên kết ngoài chuẩn HTTPS.");
  }
  if (isTauriRuntime()) {
    await openUrl(target);
    return;
  }
  if (typeof window !== "undefined") {
    window.open(target, "_blank", "noopener,noreferrer");
  }
}
