import { useCallback, useEffect, useState } from "preact/hooks";
import { DashboardView } from "./components/DashboardView";
import { FirewallView } from "./components/FirewallView";
import { McpAuditView } from "./components/McpAuditView";
import { ScannerView } from "./components/ScannerView";
import { Icon, NoticeBanner, UpgradeBanner, type IconName } from "./components/SharedUi";
import { SocAndLicenseView } from "./components/SocAndLicenseView";
import { ThreatIntelView } from "./components/ThreatIntelView";
import {
  editionMeta,
  formatTimestampVi,
  parseIpcError,
  shortHash,
} from "./lib/format";
import {
  createBrowserPreviewSummary,
  getDashboardSummary,
  getEntitlement,
  getFirewallEvents,
  getThreatIntelStatus,
  isTauriRuntime,
  onMcpQuickAudit,
  onSecurityAlert,
  onSecurityStateChanged,
  onThreatIntelUpdated,
  openExternalUrl,
} from "./lib/ipc";
import {
  UPGRADE_URL,
  type DashboardSummaryDto,
  type McpAuditAggregateReport,
  type NavTabId,
  type ParsedIpcError,
  type ProjectScanCommandResult,
  type PurpleAuditCommandResult,
  type SecurityAlertEvent,
  type SecurityEventV1,
  type ThreatIntelStatusDetailDto,
} from "./lib/types";

interface NavItemDef {
  id: NavTabId;
  label: string;
  icon: IconName;
}

const NAV_ITEMS: readonly NavItemDef[] = [
  { id: "dashboard", label: "Tổng quan 24/7", icon: "shield" },
  { id: "firewall", label: "AI & MCP Firewall", icon: "firewall" },
  { id: "mcp", label: "MCP Auditor", icon: "mcp" },
  { id: "scanner", label: "Quét Dự án & SBOM", icon: "scanner" },
  { id: "threat-intel", label: "Threat Intel Radar", icon: "radar" },
  { id: "soc-license", label: "Purple-Team & SOC", icon: "soc" },
];

function createEmptyThreatIntel(summary: DashboardSummaryDto): ThreatIntelStatusDetailDto {
  return {
    summary: summary.threat_intel,
    radar_cves_preview: [],
    l7_attack_trends: {},
    ai_bot_trends: {},
    recommended_canary_additions: [],
  };
}

export function App() {
  const [activeTab, setActiveTab] = useState<NavTabId>("dashboard");
  const [summary, setSummary] = useState<DashboardSummaryDto>(() =>
    createBrowserPreviewSummary()
  );
  const [events, setEvents] = useState<SecurityEventV1[]>([]);
  const [lastRefreshLatencyMs, setLastRefreshLatencyMs] = useState<number | null>(
    null
  );

  const [mcpReport, setMcpReport] = useState<McpAuditAggregateReport | null>(null);
  const [scanResult, setScanResult] = useState<ProjectScanCommandResult | null>(
    null
  );
  const [threatIntelDetail, setThreatIntelDetail] =
    useState<ThreatIntelStatusDetailDto>(() =>
      createEmptyThreatIntel(createBrowserPreviewSummary())
    );
  const [purpleResult, setPurpleResult] =
    useState<PurpleAuditCommandResult | null>(null);

  const [liveAlert, setLiveAlert] = useState<SecurityAlertEvent | null>(null);
  const [ipcError, setIpcError] = useState<ParsedIpcError | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const tauriMode = isTauriRuntime();

  const handleIpcError = useCallback((err: unknown) => {
    setIpcError(parseIpcError(err));
  }, []);

  const refreshAll = useCallback(async () => {
    setRefreshing(true);
    const t0 = typeof performance !== "undefined" ? performance.now() : Date.now();
    try {
      const [nextSummary, nextEvents, nextTi, nextEnt] = await Promise.all([
        getDashboardSummary(),
        getFirewallEvents(100),
        getThreatIntelStatus(),
        getEntitlement(),
      ]);
      const t1 = typeof performance !== "undefined" ? performance.now() : Date.now();
      setLastRefreshLatencyMs(Math.max(0.1, t1 - t0));
      setSummary({
        ...nextSummary,
        entitlement: nextEnt,
      });
      setEvents(nextEvents);
      setThreatIntelDetail(nextTi);
    } catch (err) {
      handleIpcError(err);
    } finally {
      setRefreshing(false);
    }
  }, [handleIpcError]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  // Subscribe to all 4 live Tauri events (`security:state_changed`, `security:alert`,
  // `security:threat_intel_updated`, `security:mcp_quick_audit`)
  useEffect(() => {
    let active = true;
    const unlisteners: Array<() => void> = [];

    async function subscribe() {
      const u1 = await onSecurityStateChanged((nextSummary) => {
        if (!active) return;
        setSummary(nextSummary);
        void getFirewallEvents(100)
          .then((evs) => {
            if (active) setEvents(evs);
          })
          .catch(() => {});
      });
      const u2 = await onSecurityAlert((alert) => {
        if (!active) return;
        setLiveAlert(alert);
        void getFirewallEvents(100)
          .then((evs) => {
            if (active) setEvents(evs);
          })
          .catch(() => {});
      });
      const u3 = await onThreatIntelUpdated((detail) => {
        if (!active) return;
        setThreatIntelDetail(detail);
      });
      const u4 = await onMcpQuickAudit((report) => {
        if (!active) return;
        setMcpReport(report);
        setActiveTab("mcp");
      });
      if (!active) {
        u1();
        u2();
        u3();
        u4();
      } else {
        unlisteners.push(u1, u2, u3, u4);
      }
    }

    void subscribe();
    return () => {
      active = false;
      for (const unlisten of unlisteners) {
        unlisten();
      }
    };
  }, []);

  // Gentle 5s telemetry poll while Local AI Firewall is running inside Tauri
  useEffect(() => {
    if (!tauriMode || !summary.proxy.running) return;
    const id = window.setInterval(() => {
      void getFirewallEvents(100)
        .then((evs) => setEvents(evs))
        .catch(() => {});
    }, 5000);
    return () => window.clearInterval(id);
  }, [tauriMode, summary.proxy.running]);

  const ed = editionMeta(summary.entitlement.edition);
  const criticalMcpCount = mcpReport?.critical_count ?? 0;

  return (
    <div class="soc-shell">
      {/* Persistent Dark SOC Sidebar */}
      <aside class="soc-sidebar" aria-label="Điều hướng trung tâm bảo mật">
        <div class="brand-block">
          <div class="brand-emblem">
            <Icon name="shield" size={20} />
          </div>
          <div>
            <p class="brand-title">EvoNet Security</p>
            <p class="brand-sub">AI Firewall &amp; SOC</p>
          </div>
        </div>

        <nav class="nav-list">
          {NAV_ITEMS.map((item) => {
            const isActive = activeTab === item.id;
            let badgeText: string | null = null;
            let badgeTone = "";
            if (item.id === "firewall") {
              badgeText = summary.proxy.running ? "ON" : "OFF";
              badgeTone = summary.proxy.running ? "ok" : "";
            } else if (item.id === "mcp" && criticalMcpCount > 0) {
              badgeText = String(criticalMcpCount);
              badgeTone = "critical";
            } else if (item.id === "threat-intel" && summary.threat_intel.kev_count > 0) {
              badgeText = `${summary.threat_intel.kev_count} KEV`;
              badgeTone = "critical";
            }

            return (
              <button
                key={item.id}
                type="button"
                class={`nav-item ${isActive ? "active" : ""}`}
                aria-current={isActive ? "page" : undefined}
                onClick={() => setActiveTab(item.id)}
              >
                <span class="nav-icon">
                  <Icon name={item.icon} size={16} />
                </span>
                <span>{item.label}</span>
                {badgeText && (
                  <span class={`nav-badge ${badgeTone}`}>{badgeText}</span>
                )}
              </button>
            );
          })}
        </nav>

        <div class="sidebar-footer">
          <div class="sidebar-footer-row">
            <span class="tiny">Local Proxy</span>
            <span class="mono" style={{ fontSize: "11.5px" }}>
              127.0.0.1:{summary.proxy.port}
            </span>
          </div>
          <div class="sidebar-footer-row">
            <span class="tiny">Contract</span>
            <span class="mono tiny">{summary.schema}</span>
          </div>
          <div class="sidebar-footer-row">
            <span class="tiny">Nền tảng</span>
            <span class="mono tiny">
              {summary.os_platform}/{summary.os_arch}
            </span>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div class="soc-main-wrap">
        {/* Persistent Top Status Bar */}
        <header class="soc-topbar">
          <div class="topbar-left">
            <span
              class={`shield-pill ${
                summary.protection_active_24_7 ? "active" : "paused"
              }`}
            >
              <span
                class={`pulse-dot ${summary.protection_active_24_7 ? "live" : ""}`}
              />
              {summary.protection_active_24_7
                ? "Đang bảo vệ 24/7"
                : "Đã tạm dừng"}
            </span>

            <span class={`edition-pill ${ed.tone}`}>
              <Icon name="key" size={13} />
              {ed.shortLabel}
            </span>

            {summary.threat_intel.loaded && (
              <span class="badge ok">PQC Radar Verified</span>
            )}
          </div>

          <div class="topbar-right">
            {ed.tone !== "enterprise" && (
              <button
                type="button"
                class="btn btn-amber btn-sm"
                onClick={() => {
                  void openExternalUrl(UPGRADE_URL);
                }}
              >
                <Icon name="spark" size={13} />
                Nâng cấp Pro / Enterprise
              </button>
            )}
            <button
              type="button"
              class="btn btn-sm"
              disabled={refreshing}
              onClick={() => {
                void refreshAll();
              }}
            >
              <Icon name="refresh" size={13} />
              {refreshing ? "Đang tải..." : "Đồng bộ"}
            </button>
          </div>
        </header>

        <main class="soc-content">
          {!tauriMode && (
            <NoticeBanner
              tone="info"
              message="Đang xem giao diện ở chế độ Browser Preview (ngoài Tauri v2). Chạy 'npm run tauri:dev' để kích hoạt Local Rust AI Firewall, OS Keychain và hộp thoại tệp hệ thống."
            />
          )}

          {/* Live Threat Alert Toast (`security:alert`) */}
          {liveAlert && (
            <div class="alert-toast" role="alert">
              <div style={{ display: "flex", gap: "10px", alignItems: "center" }}>
                <Icon name="alert" size={17} />
                <div>
                  <strong>Cảnh báo bảo vệ 24/7:</strong>{" "}
                  {liveAlert.new_blocks > 0 && (
                    <span>Chặn {liveAlert.new_blocks} mối đe dọa </span>
                  )}
                  {liveAlert.new_dlp_redactions > 0 && (
                    <span>
                      · Ẩn danh {liveAlert.new_dlp_redactions} trường DLP Nghị
                      định 13{" "}
                    </span>
                  )}
                  <span class="mono" style={{ opacity: 0.88 }}>
                    ({liveAlert.latest_category ?? "security"} · #
                    {shortHash(liveAlert.latest_evidence_digest, 10)} ·{" "}
                    {formatTimestampVi(liveAlert.ts_utc)})
                  </span>
                </div>
              </div>
              <button
                type="button"
                class="btn btn-ghost btn-sm"
                onClick={() => setLiveAlert(null)}
                aria-label="Đóng cảnh báo"
              >
                ✕
              </button>
            </div>
          )}

          {/* Structured Entitlement Upgrade Banner OR Clean Error Banner */}
          {ipcError &&
            (ipcError.isEntitlementError ? (
              <UpgradeBanner
                error={ipcError}
                onDismiss={() => setIpcError(null)}
                onGoLicense={() => {
                  setIpcError(null);
                  setActiveTab("soc-license");
                }}
              />
            ) : (
              <NoticeBanner
                tone="error"
                message={ipcError.message}
                onDismiss={() => setIpcError(null)}
              />
            ))}

          {/* Active View */}
          {activeTab === "dashboard" && (
            <DashboardView
              summary={summary}
              events={events}
              lastRefreshLatencyMs={lastRefreshLatencyMs}
              onRefresh={refreshAll}
              onError={handleIpcError}
              onNavigate={setActiveTab}
            />
          )}

          {activeTab === "firewall" && (
            <FirewallView
              summary={summary}
              onRefresh={refreshAll}
              onError={handleIpcError}
            />
          )}

          {activeTab === "mcp" && (
            <McpAuditView
              report={mcpReport}
              onReportChange={setMcpReport}
              onError={handleIpcError}
            />
          )}

          {activeTab === "scanner" && (
            <ScannerView
              summary={summary}
              scanResult={scanResult}
              onScanResultChange={setScanResult}
              onError={handleIpcError}
            />
          )}

          {activeTab === "threat-intel" && (
            <ThreatIntelView
              detail={threatIntelDetail}
              onDetailChange={setThreatIntelDetail}
              onRefresh={refreshAll}
              onError={handleIpcError}
            />
          )}

          {activeTab === "soc-license" && (
            <SocAndLicenseView
              summary={summary}
              purpleResult={purpleResult}
              onPurpleResultChange={setPurpleResult}
              onRefresh={refreshAll}
              onError={handleIpcError}
            />
          )}
        </main>
      </div>
    </div>
  );
}
