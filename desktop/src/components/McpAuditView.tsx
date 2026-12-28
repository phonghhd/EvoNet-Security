import { useState } from "preact/hooks";
import {
  formatTimestampVi,
  severityBadgeMeta,
  shortHash,
  sortBySeverity,
} from "../lib/format";
import { pickFileDialog, runMcpAudit } from "../lib/ipc";
import type { McpAuditAggregateReport } from "../lib/types";
import { Icon, NoticeBanner } from "./SharedUi";

interface McpAuditViewProps {
  report: McpAuditAggregateReport | null;
  onReportChange: (report: McpAuditAggregateReport) => void;
  onError: (err: unknown) => void;
}

export function McpAuditView({
  report,
  onReportChange,
  onError,
}: McpAuditViewProps) {
  const [customPaths, setCustomPaths] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  async function executeScan(pathsOverride?: string[]) {
    setBusy(true);
    setNotice(null);
    const activePaths = pathsOverride ?? customPaths;
    try {
      const res = await runMcpAudit(
        activePaths.length > 0 ? activePaths : undefined
      );
      onReportChange(res);
      setNotice(
        `Đã kiểm toán ${res.total_files_audited} tệp cấu hình (${res.total_servers_scanned} MCP server) — phát hiện ${res.total_findings} cảnh báo.`
      );
    } catch (err) {
      onError(err);
    } finally {
      setBusy(false);
    }
  }

  async function handlePickCustomFile() {
    try {
      const file = await pickFileDialog({
        title: "Chọn tệp cấu hình MCP JSON bổ sung",
        filters: [{ name: "MCP JSON Config", extensions: ["json"] }],
      });
      if (!file) return;
      const next = customPaths.includes(file)
        ? customPaths
        : [...customPaths, file];
      setCustomPaths(next);
      await executeScan(next);
    } catch (err) {
      onError(err);
    }
  }

  function removeCustomPath(pathToRemove: string) {
    setCustomPaths((prev) => prev.filter((p) => p !== pathToRemove));
  }

  const sortedFindings = report ? sortBySeverity(report.findings) : [];

  return (
    <>
      <div class="view-header">
        <div>
          <h1 class="view-title">MCP Config Auditor</h1>
          <p class="view-subtitle">
            Tự động phát hiện &amp; kiểm toán bảo mật cấu hình MCP trên Windows,
            macOS &amp; Linux (Claude Desktop, Cursor, Windsurf, VS Code,
            Antigravity).
          </p>
        </div>
        <div class="view-actions">
          <button
            type="button"
            class="btn"
            disabled={busy}
            onClick={() => {
              void handlePickCustomFile();
            }}
          >
            <Icon name="file" size={15} />
            Thêm tệp MCP JSON...
          </button>
          <button
            type="button"
            class="btn btn-primary"
            disabled={busy}
            onClick={() => {
              void executeScan();
            }}
          >
            <Icon name="mcp" size={15} />
            {busy ? "Đang quét MCP..." : "Quét toàn bộ MCP trên máy"}
          </button>
        </div>
      </div>

      {notice && (
        <NoticeBanner
          tone="info"
          message={notice}
          onDismiss={() => setNotice(null)}
        />
      )}

      {customPaths.length > 0 && (
        <section class="card">
          <div class="card-header" style={{ marginBottom: "8px" }}>
            <h2 class="card-title">
              <Icon name="file" size={15} />
              Tệp cấu hình MCP tùy chỉnh ({customPaths.length})
            </h2>
          </div>
          <div class="pill-list">
            {customPaths.map((p) => (
              <span class="badge info mono" key={p}>
                {p}
                <button
                  type="button"
                  class="btn btn-ghost btn-sm"
                  style={{ padding: "0 4px", fontSize: "11px" }}
                  onClick={() => removeCustomPath(p)}
                  aria-label={`Xóa ${p}`}
                >
                  ✕
                </button>
              </span>
            ))}
          </div>
        </section>
      )}

      {/* Severity Breakdown Cards */}
      <div class="kpi-grid">
        <div class="kpi-card crimson">
          <span class="kpi-label">Critical</span>
          <span class="kpi-value">{report?.critical_count ?? 0}</span>
          <span class="kpi-sub">Lộ secret, mount root `/`, shell `-c`</span>
        </div>
        <div class="kpi-card amber">
          <span class="kpi-label">High</span>
          <span class="kpi-value">{report?.high_count ?? 0}</span>
          <span class="kpi-sub">Unpinned `npx`, HTTP không mã hóa</span>
        </div>
        <div class="kpi-card cyan">
          <span class="kpi-label">Medium</span>
          <span class="kpi-value">{report?.medium_count ?? 0}</span>
          <span class="kpi-sub">Quyền hoặc tham số tiềm ẩn rủi ro</span>
        </div>
        <div class="kpi-card emerald">
          <span class="kpi-label">Low</span>
          <span class="kpi-value">{report?.low_count ?? 0}</span>
          <span class="kpi-sub">Khuyến nghị củng cố hardening</span>
        </div>
        <div class="kpi-card indigo">
          <span class="kpi-label">Files / Servers</span>
          <span class="kpi-value">
            {report
              ? `${report.total_files_audited}/${report.total_servers_scanned}`
              : "0/0"}
          </span>
          <span class="kpi-sub">
            {report
              ? `Cập nhật: ${formatTimestampVi(report.generated_at_utc)}`
              : "Nhấn nút Quét để bắt đầu"}
          </span>
        </div>
      </div>

      {/* Findings Table */}
      <section class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">
              <Icon name="alert" size={16} />
              Chi tiết lỗ hổng &amp; hướng dẫn khắc phục ({sortedFindings.length})
            </h2>
            <p class="card-desc">
              Sắp xếp theo mức độ ưu tiên từ Nghiêm trọng đến Thấp; không hiển
              thị giá trị token thô.
            </p>
          </div>
        </div>

        <div class="table-wrap">
          {!report ? (
            <div class="empty-state">
              Nhấn <strong>Quét toàn bộ MCP trên máy</strong> để tự động rà soát
              Claude Desktop, Cursor, Windsurf, VS Code và Antigravity.
            </div>
          ) : sortedFindings.length === 0 ? (
            <div class="empty-state" style={{ color: "#6ee7b7" }}>
              Không phát hiện rủi ro nào trên {report.total_files_audited} tệp
              cấu hình MCP ({report.total_servers_scanned} server).
            </div>
          ) : (
            <table class="soc-table">
              <thead>
                <tr>
                  <th>Mức độ</th>
                  <th>MCP Server</th>
                  <th>Danh mục / Tệp nguồn</th>
                  <th>Chi tiết phát hiện</th>
                  <th>Khắc phục khuyến nghị</th>
                </tr>
              </thead>
              <tbody>
                {sortedFindings.map((f, idx) => {
                  const meta = severityBadgeMeta(f.severity);
                  return (
                    <tr key={`${f.evidence_digest}-${idx}`}>
                      <td>
                        <span class={`badge ${meta.tone}`}>
                          {meta.enLabel}
                        </span>
                      </td>
                      <td>
                        <div class="mono" style={{ fontWeight: 650 }}>
                          {f.server_name}
                        </div>
                        <div class="tiny mono" title={f.evidence_digest}>
                          #{shortHash(f.evidence_digest, 12)}
                        </div>
                      </td>
                      <td>
                        <div class="mono">{f.category}</div>
                        <div class="tiny mono" style={{ wordBreak: "break-all" }}>
                          {f.source}
                        </div>
                      </td>
                      <td>
                        <div style={{ fontWeight: 600 }}>{f.title}</div>
                        <div class="tiny">{f.detail}</div>
                      </td>
                      <td style={{ color: "#cbd5e1" }}>{f.remediation}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </section>

      {/* Discovered Config Paths & Errors */}
      {report && (
        <section class="card">
          <div class="card-header">
            <h2 class="card-title">
              <Icon name="folder" size={16} />
              Danh sách đường dẫn MCP đã kiểm tra (
              {report.discovered_configs.length})
            </h2>
          </div>

          {report.errors.length > 0 && (
            <div style={{ marginBottom: "12px" }}>
              {report.errors.map((errItem) => (
                <NoticeBanner
                  key={errItem.path}
                  tone="error"
                  message={`${errItem.path}: ${errItem.error}`}
                />
              ))}
            </div>
          )}

          <div class="table-wrap">
            <table class="soc-table">
              <thead>
                <tr>
                  <th>Client</th>
                  <th>Trạng thái</th>
                  <th>Đường dẫn cấu hình</th>
                </tr>
              </thead>
              <tbody>
                {report.discovered_configs.map((cfg) => (
                  <tr key={cfg.path}>
                    <td style={{ fontWeight: 600 }}>{cfg.client_name}</td>
                    <td>
                      <span class={`badge ${cfg.exists ? "ok" : "low"}`}>
                        {cfg.exists ? "Tồn tại & Đã quét" : "Không có tệp"}
                      </span>
                    </td>
                    <td class="mono" style={{ wordBreak: "break-all" }}>
                      {cfg.path}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  );
}
