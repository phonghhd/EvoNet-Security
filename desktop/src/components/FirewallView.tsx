import { useEffect, useState } from "preact/hooks";
import {
  hasEntitlementFeature,
  UPSTREAM_PRESETS,
} from "../lib/format";
import {
  copyToClipboard,
  getClientSetupSnippets,
  openExternalUrl,
  startLocalFirewall,
  stopLocalFirewall,
  updateFirewallConfig,
} from "../lib/ipc";
import {
  UPGRADE_URL,
  type ClientSetupSnippetsResponse,
  type DashboardSummaryDto,
} from "../lib/types";
import { Icon, NoticeBanner } from "./SharedUi";

interface FirewallViewProps {
  summary: DashboardSummaryDto;
  onRefresh: () => Promise<void>;
  onError: (err: unknown) => void;
}

function detectPresetId(url: string): string {
  const norm = url.trim().replace(/\/+$/, "");
  const found = UPSTREAM_PRESETS.find((p) => p.url && p.url === norm);
  return found ? found.id : "custom";
}

export function FirewallView({
  summary,
  onRefresh,
  onError,
}: FirewallViewProps) {
  const [port, setPort] = useState<number>(summary.config.proxy_port);
  const [upstreamUrl, setUpstreamUrl] = useState<string>(
    summary.config.upstream_url
  );
  const [presetId, setPresetId] = useState<string>(
    detectPresetId(summary.config.upstream_url)
  );
  const [dlpMode, setDlpMode] = useState<string>(summary.config.dlp_mode);
  const [proxyAutostart, setProxyAutostart] = useState<boolean>(
    summary.config.proxy_autostart
  );

  const [snippets, setSnippets] = useState<ClientSetupSnippetsResponse | null>(
    null
  );
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const canStrictBlock = hasEntitlementFeature(
    summary.entitlement,
    "security_shield"
  );

  useEffect(() => {
    setPort(summary.config.proxy_port);
    setUpstreamUrl(summary.config.upstream_url);
    setPresetId(detectPresetId(summary.config.upstream_url));
    setDlpMode(summary.config.dlp_mode);
    setProxyAutostart(summary.config.proxy_autostart);
  }, [
    summary.config.proxy_port,
    summary.config.upstream_url,
    summary.config.dlp_mode,
    summary.config.proxy_autostart,
  ]);

  useEffect(() => {
    let active = true;
    const effectivePort =
      Number.isInteger(port) && port >= 1 && port <= 65535
        ? port
        : summary.proxy.port;
    void getClientSetupSnippets(effectivePort)
      .then((res) => {
        if (active) setSnippets(res);
      })
      .catch(() => {
        // Non-fatal snippet preview failure
      });
    return () => {
      active = false;
    };
  }, [port, summary.proxy.port]);

  function handlePresetChange(nextId: string) {
    setPresetId(nextId);
    const preset = UPSTREAM_PRESETS.find((p) => p.id === nextId);
    if (preset && preset.url) {
      setUpstreamUrl(preset.url);
    }
  }

  async function handleSaveAndReload() {
    setBusy(true);
    setNotice(null);
    try {
      const res = await updateFirewallConfig({
        upstreamUrl: upstreamUrl.trim(),
        dlpMode,
        proxyAutostart,
      });
      // If running on a different port than user requested, restart seamlessly on new port
      if (res.proxy.running && port !== res.proxy.port && port >= 1 && port <= 65535) {
        await startLocalFirewall({
          port,
          upstreamUrl: upstreamUrl.trim(),
          dlpMode,
        });
        setNotice(
          `Đã lưu cấu hình và chuyển cổng Local AI Firewall sang 127.0.0.1:${port}.`
        );
      } else {
        setNotice(
          res.proxy.running
            ? "Đã lưu cấu hình và hot-reload Local AI Firewall không gián đoạn."
            : "Đã lưu cấu hình Local AI Firewall (mode 0600)."
        );
      }
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusy(false);
    }
  }

  async function handleStartStop() {
    setBusy(true);
    setNotice(null);
    try {
      if (summary.proxy.running) {
        await stopLocalFirewall();
        setNotice("Đã dừng Local AI/MCP Firewall.");
      } else {
        const parsedPort = Number(port);
        if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
          throw new Error("Cổng proxy phải nằm trong khoảng 1–65535.");
        }
        const status = await startLocalFirewall({
          port: parsedPort,
          upstreamUrl: upstreamUrl.trim(),
          dlpMode,
        });
        setNotice(
          `Local AI/MCP Firewall đang bảo vệ trên ${status.bind_addr ?? `127.0.0.1:${status.port}`}.`
        );
      }
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusy(false);
    }
  }

  async function handleCopy(id: string, text: string) {
    try {
      await copyToClipboard(text);
      setCopiedId(id);
      window.setTimeout(() => {
        setCopiedId((prev) => (prev === id ? null : prev));
      }, 2200);
    } catch (err) {
      onError(err);
    }
  }

  return (
    <>
      <div class="view-header">
        <div>
          <h1 class="view-title">AI &amp; MCP Firewall cục bộ</h1>
          <p class="view-subtitle">
            Reverse Proxy loopback (<span class="mono">127.0.0.1</span>) tích
            hợp Decree 13 DLP, chống Prompt Injection / Unicode Smuggling &amp;
            MCP Tool-Chain Guard.
          </p>
        </div>
        <div class="view-actions">
          <button
            type="button"
            class={`btn ${summary.proxy.running ? "btn-danger" : "btn-primary"}`}
            disabled={busy}
            onClick={handleStartStop}
          >
            <Icon name="firewall" size={15} />
            {summary.proxy.running ? "Dừng Firewall" : "Khởi động Firewall"}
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

      <div class="grid-2">
        {/* Upstream & Port Configuration */}
        <section class="card">
          <div class="card-header">
            <h2 class="card-title">
              <Icon name="firewall" size={16} />
              Cấu hình Endpoint &amp; Upstream
            </h2>
            <span class={`badge ${summary.proxy.running ? "ok" : "medium"}`}>
              {summary.proxy.running
                ? `Listening 127.0.0.1:${summary.proxy.port}`
                : "Stopped"}
            </span>
          </div>

          <div class="field-row">
            <label class="field-label" for="fw-port">
              <span>Cổng Loopback (127.0.0.1)</span>
              <span class="tiny mono">Mặc định: 8090</span>
            </label>
            <input
              id="fw-port"
              type="number"
              class="input mono"
              min={1}
              max={65535}
              value={port}
              onInput={(e) => setPort(Number((e.currentTarget as HTMLInputElement).value))}
            />
          </div>

          <div class="field-row">
            <label class="field-label" for="fw-preset">
              <span>Chọn nhanh AI Upstream Preset</span>
            </label>
            <select
              id="fw-preset"
              class="select"
              value={presetId}
              onChange={(e) =>
                handlePresetChange((e.currentTarget as HTMLSelectElement).value)
              }
            >
              {UPSTREAM_PRESETS.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label} {p.url ? `(${p.url})` : ""}
                </option>
              ))}
            </select>
          </div>

          <div class="field-row">
            <label class="field-label" for="fw-upstream">
              <span>Upstream AI API URL</span>
              <span class="tiny">Chặn SSRF / Metadata / Credentials</span>
            </label>
            <input
              id="fw-upstream"
              type="url"
              class="input mono"
              placeholder="https://api.openai.com"
              value={upstreamUrl}
              onInput={(e) => {
                const v = (e.currentTarget as HTMLInputElement).value;
                setUpstreamUrl(v);
                setPresetId(detectPresetId(v));
              }}
            />
          </div>

          <div class="field-row" style={{ marginBottom: "14px" }}>
            <label class="checkbox-label">
              <input
                type="checkbox"
                checked={proxyAutostart}
                onChange={(e) =>
                  setProxyAutostart((e.currentTarget as HTMLInputElement).checked)
                }
              />
              <span>Tự động bật Local AI Firewall khi mở EvoNet Security</span>
            </label>
          </div>

          <div class="view-actions">
            <button
              type="button"
              class="btn btn-primary"
              disabled={busy}
              onClick={handleSaveAndReload}
            >
              <Icon name="check" size={15} />
              Lưu &amp; Hot-Reload
            </button>
          </div>
        </section>

        {/* DLP & Prompt Injection Mode Switch */}
        <section class="card">
          <div class="card-header">
            <h2 class="card-title">
              <Icon name="shield" size={16} />
              Chế độ Decree 13 DLP &amp; Prompt Injection
            </h2>
            <span class={`badge ${canStrictBlock ? "ok" : "medium"}`}>
              {canStrictBlock ? "Pro Shield Unlocked" : "Community Free"}
            </span>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: "10px" }}>
            <div
              class={`mode-option ${dlpMode === "sanitize" ? "selected" : ""}`}
              onClick={() => setDlpMode("sanitize")}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") setDlpMode("sanitize");
              }}
            >
              <input
                type="radio"
                name="dlp-mode"
                checked={dlpMode === "sanitize"}
                onChange={() => setDlpMode("sanitize")}
              />
              <div style={{ flex: 1 }}>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: "8px",
                  }}
                >
                  <strong>Sanitize — Tự động ẩn danh hóa (Miễn phí)</strong>
                  <span class="badge ok">FREE</span>
                </div>
                <p class="tiny" style={{ margin: "4px 0 0" }}>
                  Tự động thay thế CCCD, SĐT, Email, API key, mật khẩu và ký tự
                  ẩn Unicode Tag bằng placeholder an toàn trước khi chuyển tới
                  LLM.
                </p>
              </div>
            </div>

            <div
              class={`mode-option ${dlpMode === "block" ? "selected" : ""} ${
                !canStrictBlock ? "locked" : ""
              }`}
              onClick={() => setDlpMode("block")}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") setDlpMode("block");
              }}
            >
              <input
                type="radio"
                name="dlp-mode"
                checked={dlpMode === "block"}
                onChange={() => setDlpMode("block")}
              />
              <div style={{ flex: 1 }}>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: "8px",
                  }}
                >
                  <strong style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}>
                    {!canStrictBlock && <Icon name="lock" size={14} />}
                    Strict Block 403 — Chặn tuyệt đối vi phạm
                  </strong>
                  <span class="badge info">PRO / ENTERPRISE</span>
                </div>
                <p class="tiny" style={{ margin: "4px 0 0" }}>
                  Trả về HTTP 403 ngay lập tức khi phát hiện dữ liệu nhạy cảm
                  Nghị định 13 (Full VN PII) hoặc Indirect Prompt Injection; 0
                  byte lọt ra ngoài.
                </p>
                {!canStrictBlock && (
                  <div style={{ marginTop: "8px" }}>
                    <button
                      type="button"
                      class="btn btn-amber btn-sm"
                      onClick={(e) => {
                        e.stopPropagation();
                        void openExternalUrl(UPGRADE_URL);
                      }}
                    >
                      <Icon name="spark" size={13} />
                      Nâng cấp Pro để mở khóa Strict Block 403
                    </button>
                  </div>
                )}
              </div>
            </div>
          </div>
        </section>
      </div>

      {/* 1-Click Client Setup Snippets */}
      <section class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">
              <Icon name="copy" size={16} />
              Kết nối 1-Click cho Cursor, Claude Code, SDK &amp; Ollama/LiteLLM
            </h2>
            <p class="card-desc">
              {snippets ? (
                <>
                  OpenAI Base:{" "}
                  <span class="mono">{snippets.openai_base_url}</span> · MCP
                  Proxy: <span class="mono">{snippets.mcp_proxy_url}</span> ·
                  Health: <span class="mono">{snippets.health_url}</span>
                </>
              ) : (
                "Đang tải cấu hình kết nối nhanh..."
              )}
            </p>
          </div>
        </div>

        <div class="snippet-grid">
          {(snippets?.snippets ?? []).map((item) => {
            const isCopied = copiedId === item.id;
            return (
              <div class="snippet-card" key={item.id}>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: "8px",
                  }}
                >
                  <div>
                    <strong style={{ fontSize: "13.5px" }}>
                      {item.client_name}
                    </strong>{" "}
                    <span class="badge low mono">{item.language}</span>
                  </div>
                  <button
                    type="button"
                    class={`btn btn-sm ${isCopied ? "btn-primary" : ""}`}
                    onClick={() => {
                      void handleCopy(item.id, item.snippet);
                    }}
                  >
                    <Icon name={isCopied ? "check" : "copy"} size={13} />
                    {isCopied ? "Đã sao chép!" : "Sao chép"}
                  </button>
                </div>
                <div class="tiny">{item.description}</div>
                <pre class="code-block">{item.snippet}</pre>
              </div>
            );
          })}
        </div>
      </section>
    </>
  );
}
