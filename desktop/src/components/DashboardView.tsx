import { useState } from "preact/hooks";
import {
  actionMeta,
  formatNumberVi,
  formatTimestampVi,
  shortHash,
} from "../lib/format";
import {
  setAutostartEnabled,
  startLocalFirewall,
  stopLocalFirewall,
} from "../lib/ipc";
import type {
  DashboardSummaryDto,
  NavTabId,
  SecurityEventV1,
} from "../lib/types";
import { Icon, NoticeBanner } from "./SharedUi";

interface DashboardViewProps {
  summary: DashboardSummaryDto;
  events: SecurityEventV1[];
  lastRefreshLatencyMs: number | null;
  onRefresh: () => Promise<void>;
  onError: (err: unknown) => void;
  onNavigate: (tab: NavTabId) => void;
}

export function DashboardView({
  summary,
  events,
  lastRefreshLatencyMs,
  onRefresh,
  onError,
  onNavigate,
}: DashboardViewProps) {
  const [busyProxy, setBusyProxy] = useState(false);
  const [busyAutostart, setBusyAutostart] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const proxy = summary.proxy;
  const stats = proxy.stats;

  async function handleToggleProxy() {
    setBusyProxy(true);
    setNotice(null);
    try {
      if (proxy.running) {
        await stopLocalFirewall();
        setNotice("Đã tạm dừng Local AI/MCP Firewall.");
      } else {
        await startLocalFirewall({
          port: summary.config.proxy_port,
          upstreamUrl: summary.config.upstream_url,
          dlpMode: summary.config.dlp_mode,
        });
        setNotice(
          `Đã kích hoạt bảo vệ 24/7 trên 127.0.0.1:${summary.config.proxy_port}.`
        );
      }
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusyProxy(false);
    }
  }

  async function handleToggleAutostart() {
    setBusyAutostart(true);
    setNotice(null);
    try {
      const next = !summary.autostart_enabled;
      const actual = await setAutostartEnabled(next);
      setNotice(
        actual
          ? "Đã bật khởi động cùng hệ điều hành (Autostart 24/7)."
          : "Đã tắt tự khởi động cùng hệ điều hành."
      );
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusyAutostart(false);
    }
  }

  return (
    <>
      <div class="view-header">
        <div>
          <h1 class="view-title">Tổng quan bảo vệ 24/7</h1>
          <p class="view-subtitle">
            Trung tâm giám sát AI/MCP Firewall cục bộ, Decree 13 DLP &amp; Threat
            Intelligence thời gian thực — không lưu PII thô.
          </p>
        </div>
        <div class="view-actions">
          <button
            type="button"
            class="btn"
            onClick={() => onNavigate("firewall")}
          >
            <Icon name="firewall" size={15} />
            Cấu hình Firewall
          </button>
          <button
            type="button"
            class="btn btn-primary"
            onClick={() => onNavigate("mcp")}
          >
            <Icon name="mcp" size={15} />
            Quét nhanh MCP
          </button>
        </div>
      </div>

      {notice && (
        <NoticeBanner
          tone="success"
          message={notice}
          onDismiss={() => setNotice(null)}
        />
      )}

      {/* KPI Metric Cards */}
      <div class="kpi-grid">
        <div class="kpi-card cyan">
          <span class="kpi-label">Requests Proxied</span>
          <span class="kpi-value">{formatNumberVi(stats.requests_total)}</span>
          <span class="kpi-sub">
            Chuyển tiếp: {formatNumberVi(stats.forwarded_total)}
          </span>
        </div>

        <div class="kpi-card crimson">
          <span class="kpi-label">Threats Blocked</span>
          <span class="kpi-value">{formatNumberVi(stats.blocks_total)}</span>
          <span class="kpi-sub">
            Tarpit 429: {formatNumberVi(stats.tarpits_total)} · DoW 413:{" "}
            {formatNumberVi(stats.dow_413_total)}
          </span>
        </div>

        <div class="kpi-card amber">
          <span class="kpi-label">DLP Redactions</span>
          <span class="kpi-value">
            {formatNumberVi(proxy.dlp_redactions_total)}
          </span>
          <span class="kpi-sub">
            Ẩn danh: {formatNumberVi(stats.dlp_sanitized_total)} · Chặn:{" "}
            {formatNumberVi(stats.dlp_blocked_total)}
          </span>
        </div>

        <div class="kpi-card crimson">
          <span class="kpi-label">Canary Hits</span>
          <span class="kpi-value">{formatNumberVi(stats.canary_hits_total)}</span>
          <span class="kpi-sub">0 upstream hits khi chạm bẫy</span>
        </div>

        <div class="kpi-card indigo">
          <span class="kpi-label">MCP Blocks</span>
          <span class="kpi-value">{formatNumberVi(stats.mcp_blocks_total)}</span>
          <span class="kpi-sub">
            SSRF / Traversal / Taint-Chain Guard
          </span>
        </div>

        <div class="kpi-card emerald">
          <span class="kpi-label">Threat Intel KEV</span>
          <span class="kpi-value">
            {formatNumberVi(summary.threat_intel.kev_count)}
          </span>
          <span class="kpi-sub">
            {summary.threat_intel.loaded
              ? `${formatNumberVi(summary.threat_intel.cve_count)} CVE đã xác thực PQC`
              : "Chưa đồng bộ Cloudflare Radar"}
          </span>
        </div>
      </div>

      {/* Quick Controls + 2-Layer Architecture Card */}
      <div class="grid-2">
        <section class="card">
          <div class="card-header">
            <h2 class="card-title">
              <Icon name="shield" size={16} />
              Điều khiển nhanh 24/7
            </h2>
            <span class={`badge ${proxy.running ? "ok" : "medium"}`}>
              {proxy.running ? "ACTIVE 24/7" : "PAUSED"}
            </span>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
            <div class="switch-row">
              <div>
                <div style={{ fontWeight: 650 }}>
                  Local AI/MCP Firewall (
                  <span class="mono">
                    127.0.0.1:{proxy.port || summary.config.proxy_port}
                  </span>
                  )
                </div>
                <div class="tiny">
                  Chế độ DLP:{" "}
                  <span class="mono">
                    {proxy.dlp_mode === "block"
                      ? "Strict Block 403"
                      : "Sanitize (Nghị định 13)"}
                  </span>{" "}
                  · Upstream: <span class="mono">{proxy.upstream_url}</span>
                </div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={proxy.running}
                aria-label="Bật hoặc tắt Local AI Firewall"
                class={`switch-btn ${proxy.running ? "on" : ""}`}
                disabled={busyProxy}
                onClick={handleToggleProxy}
              >
                <span class="switch-knob" />
              </button>
            </div>

            <div class="switch-row">
              <div>
                <div style={{ fontWeight: 650 }}>
                  Khởi động cùng hệ điều hành (Autostart 24/7)
                </div>
                <div class="tiny">
                  Tự động ẩn xuống System Tray và duy trì bảo vệ AI khi đăng nhập{" "}
                  <span class="mono">
                    ({summary.os_platform}/{summary.os_arch})
                  </span>
                  .
                </div>
              </div>
              <button
                type="button"
                role="switch"
                aria-checked={summary.autostart_enabled}
                aria-label="Khởi động cùng hệ điều hành"
                class={`switch-btn ${summary.autostart_enabled ? "on" : ""}`}
                disabled={busyAutostart}
                onClick={handleToggleAutostart}
              >
                <span class="switch-knob" />
              </button>
            </div>
          </div>
        </section>

        {/* Transparent 2-Layer Protection Card */}
        <section class="card">
          <div class="card-header">
            <h2 class="card-title">
              <Icon name="globe" size={16} />
              Kiến trúc Bảo vệ 2 Tầng Minh bạch
            </h2>
            <span class="badge info">Userspace Endpoint Scope</span>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
            <div class="layer-card">
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: "8px",
                }}
              >
                <strong style={{ fontSize: "13px" }}>
                  Tầng 1 — Cloudflare Edge SOC
                </strong>
                <span
                  class={`badge ${
                    summary.remote_edge_token_configured ? "ok" : "low"
                  }`}
                >
                  {summary.remote_edge_token_configured
                    ? "Keychain Token Sẵn sàng"
                    : "Public Health / Chưa gắn Token"}
                </span>
              </div>
              <div class="tiny mono">{summary.config.remote_edge_url}</div>
              <div class="tiny">
                Chặn quét lỗ hổng, bot AI &amp; DDoS L7 ở biên mạng Cloudflare
                trước khi chạm hạ tầng nội bộ.
              </div>
            </div>

            <div class={`layer-card ${proxy.running ? "active-layer" : ""}`}>
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  gap: "8px",
                }}
              >
                <strong style={{ fontSize: "13px" }}>
                  Tầng 2 — Máy trạm Userspace AI/MCP Firewall
                </strong>
                <span class={`badge ${proxy.running ? "ok" : "medium"}`}>
                  {proxy.running
                    ? `Loopback :${proxy.port}`
                    : "Đang tạm dừng"}
                </span>
              </div>
              <div class="tiny">
                Phạm vi trung thực: Proxy userspace thuần Rust chạy trên{" "}
                <span class="mono">127.0.0.1</span> (không cài kernel driver/EDR
                gây nặng máy). Kiểm soát trực tiếp lưu lượng LLM, MCP tool-chain,
                Decree 13 DLP &amp; Prompt Injection.
              </div>
            </div>
          </div>
        </section>
      </div>

      {/* Real-time Decree 13 Safe Telemetry Feed */}
      <section class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">
              <Icon name="radar" size={16} />
              Nhật ký Telemetry An toàn Nghị định 13 (Zero Raw PII)
            </h2>
            <p class="card-desc">
              Chỉ lưu <span class="mono">actor_hash</span> (SHA-256 có muối) và{" "}
              <span class="mono">evidence_digest</span> — tuyệt đối không ghi
              CCCD, API key, IP hay nội dung prompt thô.
            </p>
          </div>
          <div class="view-actions">
            {lastRefreshLatencyMs !== null && (
              <span class="badge low mono">
                IPC {lastRefreshLatencyMs.toFixed(1)} ms
              </span>
            )}
            <button
              type="button"
              class="btn btn-sm"
              onClick={() => {
                void onRefresh();
              }}
            >
              <Icon name="refresh" size={14} />
              Làm mới
            </button>
          </div>
        </div>

        <div class="table-wrap">
          {events.length === 0 ? (
            <div class="empty-state">
              {proxy.running
                ? "Chưa ghi nhận sự kiện bảo mật nào trong phiên chạy hiện tại. Mọi lưu lượng AI sạch sẽ đi qua an toàn."
                : "Bật Local AI Firewall để bắt đầu giám sát telemetry thời gian thực."}
            </div>
          ) : (
            <table class="soc-table">
              <thead>
                <tr>
                  <th>Thời gian</th>
                  <th>Actor Hash</th>
                  <th>Danh mục</th>
                  <th>Hành động</th>
                  <th>Đường dẫn</th>
                  <th>Risk</th>
                  <th>Evidence Digest</th>
                </tr>
              </thead>
              <tbody>
                {events.slice(0, 50).map((ev) => {
                  const act = actionMeta(ev.action);
                  return (
                    <tr key={ev.event_id}>
                      <td class="mono" style={{ whiteSpace: "nowrap" }}>
                        {formatTimestampVi(ev.ts_utc)}
                      </td>
                      <td class="mono" title={ev.actor_hash}>
                        {shortHash(ev.actor_hash, 12)}
                      </td>
                      <td>
                        <span class="mono">{ev.category}</span>
                      </td>
                      <td>
                        <span class={`badge ${act.tone}`}>{act.label}</span>
                      </td>
                      <td class="mono">{ev.path_pattern}</td>
                      <td class="mono">
                        +{ev.risk_delta.toFixed(0)} /{" "}
                        <strong>{ev.total_risk.toFixed(0)}</strong>
                      </td>
                      <td class="mono" title={ev.evidence_digest}>
                        {shortHash(ev.evidence_digest, 16)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </section>
    </>
  );
}
