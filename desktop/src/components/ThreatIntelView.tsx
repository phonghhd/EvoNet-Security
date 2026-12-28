import { useEffect, useState } from "preact/hooks";
import {
  formatCvss,
  formatEpssPercent,
  formatNumberVi,
  formatTimestampVi,
  safePrettyJson,
} from "../lib/format";
import {
  importOfflineThreatIntel,
  pickFileDialog,
  syncThreatIntelPortal,
} from "../lib/ipc";
import type { ThreatIntelStatusDetailDto } from "../lib/types";
import { Icon, NoticeBanner } from "./SharedUi";

interface ThreatIntelViewProps {
  detail: ThreatIntelStatusDetailDto;
  onDetailChange: (detail: ThreatIntelStatusDetailDto) => void;
  onRefresh: () => Promise<void>;
  onError: (err: unknown) => void;
}

export function ThreatIntelView({
  detail,
  onDetailChange,
  onRefresh,
  onError,
}: ThreatIntelViewProps) {
  const [portalUrl, setPortalUrl] = useState<string>(detail.summary.portal_url);
  const [busySync, setBusySync] = useState(false);
  const [busyOffline, setBusyOffline] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    setPortalUrl(detail.summary.portal_url);
  }, [detail.summary.portal_url]);

  async function handleSyncPortal() {
    setBusySync(true);
    setNotice(null);
    try {
      const next = await syncThreatIntelPortal(portalUrl.trim());
      onDetailChange(next);
      setNotice(
        `Đã đồng bộ & xác thực chữ ký PQC Hybrid v4 (Ed25519 + ML-DSA-65): ${formatNumberVi(
          next.summary.cve_count
        )} CVE (${formatNumberVi(next.summary.kev_count)} CISA KEV).`
      );
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusySync(false);
    }
  }

  async function handleImportOffline() {
    setBusyOffline(true);
    setNotice(null);
    try {
      const filePath = await pickFileDialog({
        title: "Nạp gói Threat Intel Offline / Air-Gapped (.json)",
        filters: [{ name: "Signed Threat Intel JSON", extensions: ["json"] }],
      });
      if (!filePath) return;
      const next = await importOfflineThreatIntel(filePath);
      onDetailChange(next);
      setNotice(
        `Đã nạp và xác thực gói Offline PQC Hybrid v4 (${next.summary.snapshot_id ?? "snapshot"}) thành công.`
      );
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusyOffline(false);
    }
  }

  const s = detail.summary;

  return (
    <>
      <div class="view-header">
        <div>
          <h1 class="view-title">Threat Intel Radar (PQC Verified)</h1>
          <p class="view-subtitle">
            Đồng bộ dữ liệu lỗ hổng CISA KEV, EPSS &amp; xu hướng tấn công
            Cloudflare Radar đã ký hậu lượng tử{" "}
            <span class="mono">pqc-hybrid-v4</span> (Ed25519 + NIST FIPS 204
            ML-DSA-65).
          </p>
        </div>
        <div class="view-actions">
          <button
            type="button"
            class="btn"
            disabled={busyOffline || busySync}
            onClick={() => {
              void handleImportOffline();
            }}
          >
            <Icon name="file" size={15} />
            {busyOffline ? "Đang xác thực..." : "Nạp gói Offline / Air-Gapped (.json)"}
          </button>
          <button
            type="button"
            class="btn btn-primary"
            disabled={busySync || busyOffline}
            onClick={() => {
              void handleSyncPortal();
            }}
          >
            <Icon name="radar" size={15} />
            {busySync ? "Đang đồng bộ PQC..." : "Đồng bộ Cloudflare Radar (PQC)"}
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

      {/* Feed URL + Verification Status */}
      <section class="card">
        <div class="card-header">
          <h2 class="card-title">
            <Icon name="shield" size={16} />
            Nguồn Portal Feed &amp; Trạng thái Xác thực PQC
          </h2>
          {s.loaded ? (
            <span class="badge ok">
              <Icon name="check" size={12} />
              PQC Hybrid v4 Verified (Ed25519 + ML-DSA-65)
            </span>
          ) : (
            <span class="badge medium">Chưa nạp Snapshot</span>
          )}
        </div>

        <div class="field-row">
          <label class="field-label" for="ti-portal-url">
            <span>Portal Threat Intel Feed URL</span>
            <span class="tiny">
              Chỉ chấp nhận HTTPS (hoặc loopback mirror cho kiểm thử)
            </span>
          </label>
          <input
            id="ti-portal-url"
            type="url"
            class="input mono"
            value={portalUrl}
            onInput={(e) =>
              setPortalUrl((e.currentTarget as HTMLInputElement).value)
            }
          />
        </div>

        <div class="kpi-grid">
          <div class="kpi-card emerald">
            <span class="kpi-label">Snapshot ID</span>
            <span class="kpi-value" style={{ fontSize: "15px", wordBreak: "break-all" }}>
              {s.snapshot_id ?? "—"}
            </span>
            <span class="kpi-sub">
              Mode: <span class="mono">{s.source_mode ?? "—"}</span> (
              {s.source_origin ?? "chưa tải"})
            </span>
          </div>
          <div class="kpi-card crimson">
            <span class="kpi-label">CISA KEV Active</span>
            <span class="kpi-value">{formatNumberVi(s.kev_count)}</span>
            <span class="kpi-sub">
              Tổng CVE: {formatNumberVi(s.cve_count)}
            </span>
          </div>
          <div class="kpi-card cyan">
            <span class="kpi-label">Hết hạn Snapshot (UTC)</span>
            <span class="kpi-value" style={{ fontSize: "14px" }}>
              {formatTimestampVi(s.expires_at_utc)}
            </span>
            <span class="kpi-sub">
              Tải lúc: {formatTimestampVi(s.loaded_at_utc)}
            </span>
          </div>
          <div class="kpi-card indigo">
            <span class="kpi-label">Canary Bổ sung</span>
            <span class="kpi-value">
              {formatNumberVi(s.recommended_canary_count)}
            </span>
            <span class="kpi-sub">Tự động gộp vào Local AI Firewall</span>
          </div>
        </div>
      </section>

      {/* CISA KEV & Radar CVE Table */}
      <section class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">
              <Icon name="alert" size={16} />
              Danh mục CISA KEV &amp; Cloudflare Radar CVEs (Top{" "}
              {detail.radar_cves_preview.length})
            </h2>
            <p class="card-desc">
              Ưu tiên CVE thuộc danh mục CISA KEV, sắp xếp theo xác suất khai
              thác EPSS và điểm CVSS.
            </p>
          </div>
        </div>

        <div class="table-wrap">
          {detail.radar_cves_preview.length === 0 ? (
            <div class="empty-state">
              Chưa có dữ liệu CVE. Nhấn{" "}
              <strong>Đồng bộ Cloudflare Radar (PQC)</strong> hoặc{" "}
              <strong>Nạp gói Offline (.json)</strong>.
            </div>
          ) : (
            <table class="soc-table">
              <thead>
                <tr>
                  <th>CVE ID</th>
                  <th>CVSS</th>
                  <th>EPSS %</th>
                  <th>CWE</th>
                  <th>Sản phẩm ảnh hưởng</th>
                  <th>Mô tả</th>
                </tr>
              </thead>
              <tbody>
                {detail.radar_cves_preview.map((cve) => (
                  <tr key={cve.cve_id}>
                    <td>
                      <div class="mono" style={{ fontWeight: 700 }}>
                        {cve.cve_id}
                      </div>
                      {cve.kev && (
                        <span class="badge critical" style={{ marginTop: "3px" }}>
                          CISA KEV
                        </span>
                      )}
                    </td>
                    <td class="mono">{formatCvss(cve.cvss)}</td>
                    <td class="mono">{formatEpssPercent(cve.epss)}</td>
                    <td class="mono">
                      {cve.cwe.length > 0 ? cve.cwe.join(", ") : "—"}
                    </td>
                    <td>
                      <div class="pill-list">
                        {cve.affected_products.length > 0 ? (
                          cve.affected_products.slice(0, 4).map((prod) => (
                            <span class="badge low mono" key={prod}>
                              {prod}
                            </span>
                          ))
                        ) : (
                          <span class="tiny">—</span>
                        )}
                      </div>
                    </td>
                    <td class="tiny">{cve.description || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      {/* L7 Attack Mitigation Trends & AI Bot Trends */}
      <div class="grid-2">
        <section class="card">
          <div class="card-header">
            <h2 class="card-title">
              <Icon name="globe" size={16} />
              Xu hướng Tấn công L7 (Cloudflare Radar)
            </h2>
          </div>
          <pre class="code-block">
            {Object.keys(detail.l7_attack_trends || {}).length > 0
              ? safePrettyJson(detail.l7_attack_trends)
              : "// Chưa có dữ liệu L7 attack trends từ snapshot."}
          </pre>
        </section>

        <section class="card">
          <div class="card-header">
            <h2 class="card-title">
              <Icon name="radar" size={16} />
              Xu hướng AI Bot &amp; Canary Khuyến nghị
            </h2>
          </div>
          {detail.recommended_canary_additions.length > 0 && (
            <div style={{ marginBottom: "10px" }}>
              <div class="tiny" style={{ marginBottom: "6px" }}>
                Canary paths đã tự động đồng bộ vào Local Firewall:
              </div>
              <div class="pill-list">
                {detail.recommended_canary_additions.map((p) => (
                  <span class="badge info mono" key={p}>
                    {p}
                  </span>
                ))}
              </div>
            </div>
          )}
          <pre class="code-block">
            {Object.keys(detail.ai_bot_trends || {}).length > 0
              ? safePrettyJson(detail.ai_bot_trends)
              : "// Chưa có dữ liệu AI bot trends từ snapshot."}
          </pre>
        </section>
      </div>
    </>
  );
}
