import { useState } from "preact/hooks";
import {
  classifyRiskScore,
  formatCvss,
  formatEpssPercent,
  formatNumberVi,
  formatTimestampVi,
  severityBadgeMeta,
  shortHash,
  sortBySeverity,
} from "../lib/format";
import {
  exportReportFile,
  openExternalUrl,
  pickFolderDialog,
  saveReportDialog,
  scanProjectFolder,
} from "../lib/ipc";
import {
  UPGRADE_URL,
  type CorrelatedVulnerability,
  type DashboardSummaryDto,
  type ProjectScanCommandResult,
} from "../lib/types";
import { Icon, NoticeBanner } from "./SharedUi";

interface ScannerViewProps {
  summary: DashboardSummaryDto;
  scanResult: ProjectScanCommandResult | null;
  onScanResultChange: (res: ProjectScanCommandResult) => void;
  onError: (err: unknown) => void;
}

function VulnerabilityGroupTable({
  title,
  tone,
  items,
}: {
  title: string;
  tone: "critical" | "high" | "low";
  items: CorrelatedVulnerability[];
}) {
  return (
    <div style={{ marginTop: "14px" }}>
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          marginBottom: "8px",
        }}
      >
        <strong style={{ fontSize: "13.5px" }}>{title}</strong>
        <span class={`badge ${tone}`}>{items.length} lỗ hổng</span>
      </div>
      {items.length === 0 ? (
        <div class="tiny" style={{ padding: "8px 10px" }}>
          Không có lỗ hổng trong nhóm này.
        </div>
      ) : (
        <div class="table-wrap">
          <table class="soc-table">
            <thead>
              <tr>
                <th>Điểm rủi ro (0–100)</th>
                <th>CVE / Vuln ID</th>
                <th>Gói phụ thuộc</th>
                <th>CVSS / EPSS</th>
                <th>Phiên bản vá &amp; Mô tả</th>
              </tr>
            </thead>
            <tbody>
              {items.map((v) => {
                const risk = classifyRiskScore(v.priority_score, v.kev);
                return (
                  <tr key={`${v.vuln_id}-${v.component_purl}`}>
                    <td>
                      <div class="risk-bar-wrap">
                        <div class="risk-bar-track">
                          <div
                            class={`risk-bar-fill ${risk.tone}`}
                            style={{ width: `${risk.clampedScore}%` }}
                          />
                        </div>
                        <span class="mono" style={{ fontWeight: 700 }}>
                          {risk.clampedScore}
                        </span>
                      </div>
                    </td>
                    <td>
                      <div class="mono" style={{ fontWeight: 650 }}>
                        {v.cve_ids.length > 0 ? v.cve_ids.join(", ") : v.vuln_id}
                      </div>
                      <div style={{ display: "flex", gap: "5px", marginTop: "4px", flexWrap: "wrap" }}>
                        {v.kev && <span class="badge critical">CISA KEV</span>}
                        {v.kev_due_date && (
                          <span class="tiny mono">Hạn: {v.kev_due_date}</span>
                        )}
                      </div>
                    </td>
                    <td>
                      <div class="mono" style={{ fontWeight: 600 }}>
                        {v.component_name}@{v.component_version}
                      </div>
                      <div class="tiny mono">{v.ecosystem}</div>
                    </td>
                    <td class="mono">
                      <div>CVSS: {formatCvss(v.cvss)}</div>
                      <div class="tiny">EPSS: {formatEpssPercent(v.epss)}</div>
                    </td>
                    <td>
                      {v.fixed_versions.length > 0 && (
                        <div style={{ marginBottom: "3px" }}>
                          <span class="badge ok mono">
                            Fix: {v.fixed_versions.slice(0, 3).join(", ")}
                          </span>
                        </div>
                      )}
                      <div class="tiny">{v.summary || "—"}</div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

export function ScannerView({
  summary,
  scanResult,
  onScanResultChange,
  onError,
}: ScannerViewProps) {
  const [folderPath, setFolderPath] = useState<string>(
    scanResult?.report.project_root ?? ""
  );
  const [queryOsvOnline, setQueryOsvOnline] = useState<boolean>(true);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  async function handlePickFolder() {
    try {
      const selected = await pickFolderDialog("Chọn thư mục dự án cần quét");
      if (selected) {
        setFolderPath(selected);
      }
    } catch (err) {
      onError(err);
    }
  }

  async function handleRunScan() {
    if (!folderPath.trim()) {
      onError(new Error("Vui lòng chọn thư mục dự án trước khi quét."));
      return;
    }
    setBusy(true);
    setNotice(null);
    try {
      const res = await scanProjectFolder(folderPath.trim(), queryOsvOnline);
      onScanResultChange(res);
      setNotice(
        `Hoàn tất quét ${formatNumberVi(res.report.files_scanned)} tệp và ${formatNumberVi(
          res.sbom_summary.total_components
        )} thành phần CycloneDX ${res.sbom_summary.spec_version}.`
      );
    } catch (err) {
      onError(err);
    } finally {
      setBusy(false);
    }
  }

  async function handleExportSbomJson() {
    if (!scanResult) return;
    try {
      const target = await saveReportDialog("evonet-sbom-cyclonedx-1.5.json", "json");
      if (!target) return;
      const saved = await exportReportFile(
        target,
        "json",
        JSON.stringify(scanResult.report.sbom, null, 2)
      );
      setNotice(`Đã xuất CycloneDX 1.5 SBOM (${formatNumberVi(saved.bytes_written)} bytes) tới ${saved.path}`);
    } catch (err) {
      onError(err);
    }
  }

  const report = scanResult?.report;
  const sortedSecrets = report ? sortBySeverity(report.secret_findings) : [];
  const ecoEntries = scanResult
    ? Object.entries(scanResult.sbom_summary.by_ecosystem)
    : [];

  return (
    <>
      <div class="view-header">
        <div>
          <h1 class="view-title">Quét Dự án, Exposed Secrets &amp; SBOM/CVE</h1>
          <p class="view-subtitle">
            Phát hiện khóa bí mật bị lộ (ẩn danh Decree 13), sinh{" "}
            <strong>CycloneDX 1.5 SBOM</strong> (npm / cargo / pypi) và đối soát
            lỗ hổng OSV.dev + CISA KEV offline.
          </p>
        </div>
        {scanResult && (
          <div class="view-actions">
            <button
              type="button"
              class="btn"
              onClick={() => {
                void handleExportSbomJson();
              }}
            >
              <Icon name="download" size={15} />
              Xuất CycloneDX 1.5 JSON
            </button>
          </div>
        )}
      </div>

      {notice && (
        <NoticeBanner
          tone="success"
          message={notice}
          onDismiss={() => setNotice(null)}
        />
      )}

      {/* Folder Selection & Options */}
      <section class="card">
        <div class="card-header">
          <h2 class="card-title">
            <Icon name="scanner" size={16} />
            Chọn thư mục mã nguồn
          </h2>
          <span
            class={`badge ${summary.threat_intel.loaded ? "ok" : "medium"}`}
          >
            {summary.threat_intel.loaded
              ? `KEV Offline Sẵn sàng (${summary.threat_intel.kev_count} KEV)`
              : "Chưa nạp Threat Intel Offline"}
          </span>
        </div>

        <div class="field-row">
          <label class="field-label" for="scan-folder">
            <span>Đường dẫn thư mục dự án</span>
            <span class="tiny">
              Tự bỏ qua .git, node_modules, target, venv &amp; chặn thư mục hệ
              thống nhạy cảm
            </span>
          </label>
          <div class="inline-input-group">
            <input
              id="scan-folder"
              type="text"
              class="input mono"
              placeholder="/path/to/your-project"
              value={folderPath}
              onInput={(e) =>
                setFolderPath((e.currentTarget as HTMLInputElement).value)
              }
            />
            <button
              type="button"
              class="btn"
              disabled={busy}
              onClick={() => {
                void handlePickFolder();
              }}
            >
              <Icon name="folder" size={15} />
              Chọn thư mục...
            </button>
            <button
              type="button"
              class="btn btn-primary"
              disabled={busy || !folderPath.trim()}
              onClick={() => {
                void handleRunScan();
              }}
            >
              <Icon name="scanner" size={15} />
              {busy ? "Đang quét..." : "Quét dự án"}
            </button>
          </div>
        </div>

        <label class="checkbox-label">
          <input
            type="checkbox"
            checked={queryOsvOnline}
            onChange={(e) =>
              setQueryOsvOnline((e.currentTarget as HTMLInputElement).checked)
            }
          />
          <span>
            Tra cứu OSV.dev trực tuyến (<span class="mono">api.osv.dev</span>) —
            tắt tùy chọn này để quét hoàn toàn Air-Gapped / Offline bằng Threat
            Intel Snapshot
          </span>
        </label>
      </section>

      {scanResult?.upgrade_hint && (
        <div class="banner upgrade">
          <div class="muted">{scanResult.upgrade_hint}</div>
          <button
            type="button"
            class="btn btn-amber btn-sm"
            onClick={() => {
              void openExternalUrl(UPGRADE_URL);
            }}
          >
            <Icon name="spark" size={13} />
            Xem gói Pro
          </button>
        </div>
      )}

      {/* Summary KPIs */}
      {scanResult && report && (
        <>
          <div class="kpi-grid">
            <div class="kpi-card cyan">
              <span class="kpi-label">Tệp đã quét</span>
              <span class="kpi-value">
                {formatNumberVi(report.files_scanned)}
              </span>
              <span class="kpi-sub">
                {formatTimestampVi(report.generated_at_utc)}
              </span>
            </div>
            <div class="kpi-card crimson">
              <span class="kpi-label">Exposed Secrets</span>
              <span class="kpi-value">
                {formatNumberVi(report.secret_findings.length)}
              </span>
              <span class="kpi-sub">Che giấu giá trị thô (Decree 13)</span>
            </div>
            <div class="kpi-card emerald">
              <span class="kpi-label">
                CycloneDX {scanResult.sbom_summary.spec_version}
              </span>
              <span class="kpi-value">
                {formatNumberVi(scanResult.sbom_summary.total_components)}
              </span>
              <span class="kpi-sub">
                {ecoEntries.length > 0
                  ? ecoEntries.map(([k, v]) => `${k}: ${v}`).join(" · ")
                  : "Chưa thấy lockfile"}
              </span>
            </div>
            <div class="kpi-card crimson">
              <span class="kpi-label">Immediate KEV</span>
              <span class="kpi-value">
                {formatNumberVi(report.immediate_action_kev.length)}
              </span>
              <span class="kpi-sub">Điểm ưu tiên 90–100</span>
            </div>
            <div class="kpi-card amber">
              <span class="kpi-label">High Priority</span>
              <span class="kpi-value">
                {formatNumberVi(report.high_priority.length)}
              </span>
              <span class="kpi-sub">Điểm ưu tiên 60–89</span>
            </div>
            <div class="kpi-card indigo">
              <span class="kpi-label">Watch List</span>
              <span class="kpi-value">
                {formatNumberVi(report.watch_list.length)}
              </span>
              <span class="kpi-sub">Điểm ưu tiên 10–59</span>
            </div>
          </div>

          {/* Exposed Secrets Table */}
          <section class="card">
            <div class="card-header">
              <div>
                <h2 class="card-title">
                  <Icon name="key" size={16} />
                  Khóa bí mật bị lộ — Exposed Secrets ({sortedSecrets.length})
                </h2>
                <p class="card-desc">
                  Chỉ hiển thị đoạn che giấu (<span class="mono">masked_preview</span>)
                  và mã băm <span class="mono">evidence_digest</span>.
                </p>
              </div>
            </div>

            <div class="table-wrap">
              {sortedSecrets.length === 0 ? (
                <div class="empty-state" style={{ color: "#6ee7b7" }}>
                  Không phát hiện khóa bí mật (API Key / Token / Private Key)
                  lộ trong mã nguồn.
                </div>
              ) : (
                <table class="soc-table">
                  <thead>
                    <tr>
                      <th>Mức độ</th>
                      <th>Vị trí (file:line)</th>
                      <th>Rule / Danh mục</th>
                      <th>Masked Preview</th>
                      <th>Evidence Digest</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sortedSecrets.map((s, i) => {
                      const meta = severityBadgeMeta(s.severity);
                      return (
                        <tr key={`${s.evidence_digest}-${i}`}>
                          <td>
                            <span class={`badge ${meta.tone}`}>
                              {meta.enLabel}
                            </span>
                          </td>
                          <td class="mono" style={{ wordBreak: "break-all" }}>
                            {s.file_path}:{s.line_number}
                          </td>
                          <td>
                            <div class="mono" style={{ fontWeight: 600 }}>
                              {s.rule_id}
                            </div>
                            <div class="tiny">{s.category}</div>
                          </td>
                          <td class="mono">{s.masked_preview}</td>
                          <td class="mono" title={s.evidence_digest}>
                            {shortHash(s.evidence_digest, 16)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              )}
            </div>
          </section>

          {/* SBOM & Vulnerability Priority Tables */}
          <section class="card">
            <div class="card-header">
              <div>
                <h2 class="card-title">
                  <Icon name="shield" size={16} />
                  Phân loại Lỗ hổng Ưu tiên (CISA KEV / EPSS / CVSS)
                </h2>
                <p class="card-desc">
                  SBOM Serial:{" "}
                  <span class="mono">
                    {scanResult.sbom_summary.serial_number}
                  </span>{" "}
                  · OSV Online: {report.osv_queried ? "Có" : "Không"} · KEV
                  Enrichment:{" "}
                  {scanResult.kev_enrichment_active ? "Đang bật" : "Chưa bật"}
                </p>
              </div>
            </div>

            <VulnerabilityGroupTable
              title="1. Immediate Action (CISA KEV — Đang bị khai thác thực tế)"
              tone="critical"
              items={report.immediate_action_kev}
            />
            <VulnerabilityGroupTable
              title="2. High Priority (CVSS >= 7.0 hoặc EPSS >= 20%)"
              tone="high"
              items={report.high_priority}
            />
            <VulnerabilityGroupTable
              title="3. Watch List (Theo dõi định kỳ)"
              tone="low"
              items={report.watch_list}
            />
          </section>
        </>
      )}
    </>
  );
}
