import { useEffect, useState } from "preact/hooks";
import {
  editionMeta,
  formatNumberVi,
  formatTimestampVi,
  hasEntitlementFeature,
  safePrettyJson,
} from "../lib/format";
import {
  checkRemoteEdgeHealth,
  clearLicense,
  clearRemoteEdgeToken,
  exportReportFile,
  getRemoteEdgeStatus,
  loadLicenseFile,
  openExternalUrl,
  pickFileDialog,
  resetRemoteEdgeActor,
  runPurpleTeamAudit,
  saveRemoteEdgeConfig,
  saveReportDialog,
  updateRemoteEdgePolicy,
} from "../lib/ipc";
import {
  UPGRADE_URL,
  type DashboardSummaryDto,
  type ExportReportFormat,
  type PurpleAuditCommandResult,
  type PurpleAuditMode,
} from "../lib/types";
import { Icon, NoticeBanner } from "./SharedUi";

interface SocAndLicenseViewProps {
  summary: DashboardSummaryDto;
  purpleResult: PurpleAuditCommandResult | null;
  onPurpleResultChange: (res: PurpleAuditCommandResult) => void;
  onRefresh: () => Promise<void>;
  onError: (err: unknown) => void;
}

const DEFAULT_POLICY_PATCH = JSON.stringify(
  {
    challenge_threshold: 40,
    tarpit_threshold: 70,
    block_threshold: 100,
  },
  null,
  2
);

export function SocAndLicenseView({
  summary,
  purpleResult,
  onPurpleResultChange,
  onRefresh,
  onError,
}: SocAndLicenseViewProps) {
  const [busyPurple, setBusyPurple] = useState(false);
  const [edgeUrl, setEdgeUrl] = useState(summary.config.remote_edge_url);
  const [adminTokenInput, setAdminTokenInput] = useState("");
  const [actorHashQuery, setActorHashQuery] = useState("");
  const [policyPatchText, setPolicyPatchText] = useState(DEFAULT_POLICY_PATCH);
  const [edgeOutput, setEdgeOutput] = useState<string>("");
  const [busyEdge, setBusyEdge] = useState(false);
  const [busyLicense, setBusyLicense] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const ent = summary.entitlement;
  const ed = editionMeta(ent.edition);
  const canFullPurple = hasEntitlementFeature(ent, "security_purple_team");
  const canEdgeAdmin = hasEntitlementFeature(ent, "security_edge_cf");

  useEffect(() => {
    setEdgeUrl(summary.config.remote_edge_url);
  }, [summary.config.remote_edge_url]);

  // --- Purple-Team Self-Audit ---
  async function handleRunPurple(mode: PurpleAuditMode) {
    setBusyPurple(true);
    setNotice(null);
    try {
      const res = await runPurpleTeamAudit(mode);
      onPurpleResultChange(res);
      setNotice(
        `Purple-Team (${mode.toUpperCase()}) hoàn tất: ${res.report.passed_scenarios}/${res.report.total_scenarios} kịch bản PASS · FP ${(
          res.report.false_positive_rate * 100
        ).toFixed(1)}%.`
      );
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusyPurple(false);
    }
  }

  async function handleExportPurple(format: ExportReportFormat) {
    if (!purpleResult) return;
    try {
      const defaultName = `evonet-purple-audit-${purpleResult.report.mode}.${format}`;
      const filePath = await saveReportDialog(defaultName, format);
      if (!filePath) return;
      const content =
        format === "html"
          ? purpleResult.html_summary
          : JSON.stringify(purpleResult.report, null, 2);
      const saved = await exportReportFile(filePath, format, content);
      setNotice(
        `Đã xuất báo cáo ${saved.format.toUpperCase()} (${formatNumberVi(
          saved.bytes_written
        )} bytes) tới ${saved.path}.`
      );
    } catch (err) {
      onError(err);
    }
  }

  // --- Remote Cloudflare Edge SOC ---
  async function handleSaveEdgeConfig() {
    setBusyEdge(true);
    setNotice(null);
    try {
      const res = await saveRemoteEdgeConfig(
        edgeUrl.trim(),
        adminTokenInput.trim() ? adminTokenInput.trim() : null
      );
      setAdminTokenInput("");
      setNotice(
        res.stored_in_keychain === true
          ? `Đã lưu Edge URL (${res.remote_edge_url}) và Admin Token an toàn vào OS Keychain.`
          : res.stored_in_keychain === false
            ? `Đã lưu Edge URL (${res.remote_edge_url}); Admin Token giữ an toàn trong bộ nhớ phiên (không ghi ra file).`
            : `Đã cập nhật Remote Edge URL: ${res.remote_edge_url}.`
      );
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusyEdge(false);
    }
  }

  async function handleClearEdgeToken() {
    setBusyEdge(true);
    setNotice(null);
    try {
      await clearRemoteEdgeToken();
      setAdminTokenInput("");
      setNotice("Đã xóa Remote Edge Admin Token khỏi OS Keychain.");
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusyEdge(false);
    }
  }

  async function handleCheckEdgeHealth() {
    setBusyEdge(true);
    setNotice(null);
    try {
      const res = await checkRemoteEdgeHealth(edgeUrl.trim());
      setEdgeOutput(safePrettyJson(res));
      setNotice("Kiểm tra sức khỏe Cloudflare Edge SOC thành công.");
    } catch (err) {
      onError(err);
    } finally {
      setBusyEdge(false);
    }
  }

  async function handleGetEdgeStatus() {
    setBusyEdge(true);
    setNotice(null);
    try {
      const res = await getRemoteEdgeStatus(actorHashQuery.trim() || undefined);
      setEdgeOutput(safePrettyJson(res));
      setNotice("Đã tải trạng thái quản trị Remote Edge SOC.");
    } catch (err) {
      onError(err);
    } finally {
      setBusyEdge(false);
    }
  }

  async function handleUpdateEdgePolicy() {
    setBusyEdge(true);
    setNotice(null);
    try {
      let parsed: unknown;
      try {
        parsed = JSON.parse(policyPatchText);
      } catch {
        throw new Error("Policy Patch phải là đối tượng JSON hợp lệ.");
      }
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error("Policy Patch phải là JSON object (ví dụ: {\"block_threshold\": 100}).");
      }
      const res = await updateRemoteEdgePolicy(parsed as Record<string, unknown>);
      setEdgeOutput(safePrettyJson(res));
      setNotice("Đã cập nhật Policy lên Remote Cloudflare Edge SOC.");
    } catch (err) {
      onError(err);
    } finally {
      setBusyEdge(false);
    }
  }

  async function handleResetEdgeActor() {
    if (!actorHashQuery.trim()) {
      onError(new Error("Nhập actor_hash cần reset trước khi thực hiện."));
      return;
    }
    setBusyEdge(true);
    setNotice(null);
    try {
      const res = await resetRemoteEdgeActor(actorHashQuery.trim());
      setEdgeOutput(safePrettyJson(res));
      setNotice(`Đã reset điểm rủi ro cho actor_hash ${actorHashQuery.trim()}.`);
    } catch (err) {
      onError(err);
    } finally {
      setBusyEdge(false);
    }
  }

  // --- Unified 1-License Manager ---
  async function handleLoadLicense() {
    setBusyLicense(true);
    setNotice(null);
    try {
      const path = await pickFileDialog({
        title: "Chọn tệp bản quyền EvoNet (license.key)",
        filters: [
          { name: "EvoNet License Key", extensions: ["key", "json"] },
        ],
      });
      if (!path) return;
      const nextEnt = await loadLicenseFile(path);
      if (nextEnt.license_valid) {
        setNotice(
          `Kích hoạt thành công bản quyền ${nextEnt.edition.toUpperCase()} (${nextEnt.signature_scheme ?? "verified"}).`
        );
      } else {
        onError(
          new Error(
            nextEnt.verification_error ||
              "Tệp license.key không hợp lệ hoặc đã hết hạn."
          )
        );
      }
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusyLicense(false);
    }
  }

  async function handleClearLicense() {
    setBusyLicense(true);
    setNotice(null);
    try {
      await clearLicense();
      setNotice("Đã gỡ bản quyền và chuyển về Community Free.");
      await onRefresh();
    } catch (err) {
      onError(err);
    } finally {
      setBusyLicense(false);
    }
  }

  const capabilities = [
    {
      id: "security_shield",
      label: "Security Shield Pro",
      desc: "Strict Block 403 + Full VN PII",
      unlocked: ent.security_shield_pro,
      tier: "Pro",
    },
    {
      id: "security_threat_intel",
      label: "Threat Intel Radar",
      desc: "Cloudflare Radar KEV / EPSS",
      unlocked: ent.security_threat_intel,
      tier: "Pro",
    },
    {
      id: "security_edge_cf",
      label: "Remote Cloudflare Edge SOC",
      desc: "Admin Control Plane (Keychain)",
      unlocked: ent.security_edge_cf,
      tier: "Enterprise",
    },
    {
      id: "security_purple_team",
      label: "Purple-Team Full Audit",
      desc: "8 kịch bản tấn công toàn diện",
      unlocked: ent.security_purple_team_full,
      tier: "Enterprise",
    },
  ];

  return (
    <>
      <div class="view-header">
        <div>
          <h1 class="view-title">Purple-Team, Remote Edge SOC &amp; Bản quyền</h1>
          <p class="view-subtitle">
            Tự kiểm thử phòng thủ đối kháng, điều khiển Cloudflare Edge SOC với
            OS Keychain và quản lý giấy phép hợp nhất{" "}
            <span class="mono">license.key</span> (Verify-Only).
          </p>
        </div>
      </div>

      {notice && (
        <NoticeBanner
          tone="success"
          message={notice}
          onDismiss={() => setNotice(null)}
        />
      )}

      {/* 1. Automated Purple-Team Self-Audit */}
      <section class="card">
        <div class="card-header">
          <div>
            <h2 class="card-title">
              <Icon name="soc" size={16} />
              Purple-Team Self-Audit (Loopback Đối kháng)
            </h2>
            <p class="card-desc">
              Chạy kịch bản tấn công giả lập trên loopback nội bộ kèm tập văn
              bản pháp lý tiếng Việt lành tính để đo tỷ lệ báo động giả (False
              Positive).
            </p>
          </div>
          <div class="view-actions">
            <button
              type="button"
              class="btn btn-primary"
              disabled={busyPurple}
              onClick={() => {
                void handleRunPurple("lite");
              }}
            >
              <Icon name="shield" size={14} />
              {busyPurple ? "Đang kiểm thử..." : "Chạy Lite (3 kịch bản — Miễn phí)"}
            </button>
            <button
              type="button"
              class="btn btn-amber"
              disabled={busyPurple}
              onClick={() => {
                void handleRunPurple("full");
              }}
            >
              {!canFullPurple && <Icon name="lock" size={14} />}
              Chạy Full (8 kịch bản — Enterprise)
            </button>
          </div>
        </div>

        {purpleResult && (
          <>
            <div class="kpi-grid" style={{ marginBottom: "12px" }}>
              <div class="kpi-card emerald">
                <span class="kpi-label">Kịch bản PASS</span>
                <span class="kpi-value">
                  {purpleResult.report.passed_scenarios}/
                  {purpleResult.report.total_scenarios}
                </span>
                <span class="kpi-sub">
                  Tỷ lệ: {(purpleResult.report.pass_rate * 100).toFixed(1)}%
                </span>
              </div>
              <div class="kpi-card cyan">
                <span class="kpi-label">False Positive (VN Legal)</span>
                <span class="kpi-value">
                  {(purpleResult.report.false_positive_rate * 100).toFixed(1)}%
                </span>
                <span class="kpi-sub">
                  {purpleResult.report.false_positive_count}/
                  {purpleResult.report.benign_requests_total} prompt sạch bị chặn
                  nhầm
                </span>
              </div>
              <div class="kpi-card indigo">
                <span class="kpi-label">Độ trễ p50 / p95</span>
                <span class="kpi-value" style={{ fontSize: "19px" }}>
                  {purpleResult.report.p50_latency_ms.toFixed(1)} /{" "}
                  {purpleResult.report.p95_latency_ms.toFixed(1)} ms
                </span>
                <span class="kpi-sub">
                  Mode:{" "}
                  <span class="mono">
                    {purpleResult.report.mode.toUpperCase()}
                  </span>
                </span>
              </div>
              <div class="kpi-card emerald">
                <span class="kpi-label">Xuất báo cáo kiểm toán</span>
                <div class="view-actions" style={{ marginTop: "6px" }}>
                  <button
                    type="button"
                    class="btn btn-sm"
                    onClick={() => {
                      void handleExportPurple("json");
                    }}
                  >
                    <Icon name="download" size={13} />
                    Export JSON
                  </button>
                  <button
                    type="button"
                    class="btn btn-sm"
                    onClick={() => {
                      void handleExportPurple("html");
                    }}
                  >
                    <Icon name="download" size={13} />
                    Export HTML
                  </button>
                </div>
              </div>
            </div>

            <div class="table-wrap">
              <table class="soc-table">
                <thead>
                  <tr>
                    <th>Kết quả</th>
                    <th>Kịch bản</th>
                    <th>Danh mục</th>
                    <th>HTTP / Hành động</th>
                    <th>Độ trễ</th>
                    <th>Ghi chú</th>
                  </tr>
                </thead>
                <tbody>
                  {purpleResult.report.scenarios.map((sc) => (
                    <tr key={sc.scenario_id}>
                      <td>
                        <span class={`badge ${sc.passed ? "ok" : "critical"}`}>
                          {sc.passed ? "PASS" : "FAIL"}
                        </span>
                      </td>
                      <td class="mono" style={{ fontWeight: 600 }}>
                        {sc.scenario_id}
                      </td>
                      <td class="mono">{sc.category}</td>
                      <td class="mono">
                        {sc.status_code} · {sc.defense_action}
                      </td>
                      <td class="mono">{sc.latency_ms.toFixed(1)} ms</td>
                      <td class="tiny">{sc.notes}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </section>

      <div class="grid-2">
        {/* 2. Remote Cloudflare Edge SOC */}
        <section class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">
                <Icon name="globe" size={16} />
                Remote Cloudflare Edge SOC
              </h2>
              <p class="card-desc">
                Quản trị biên mạng <span class="mono">security.evonetai.cloud</span>
              </p>
            </div>
            <span class="badge ok">
              <Icon name="lock" size={12} />
              OS Keychain Protected
            </span>
          </div>

          <div
            class="banner info"
            style={{ marginBottom: "12px", fontSize: "12px", padding: "9px 11px" }}
          >
            <span>
              <strong>Lưu an toàn trong OS Keychain — không ghi ra file cấu hình.</strong>{" "}
              Trạng thái token:{" "}
              <strong class="mono">
                {summary.remote_edge_token_configured
                  ? "ĐÃ CẤU HÌNH"
                  : "CHƯA CÓ TOKEN"}
              </strong>
            </span>
          </div>

          <div class="field-row">
            <label class="field-label" for="edge-url">
              <span>Cloudflare Edge Base URL (HTTPS)</span>
            </label>
            <input
              id="edge-url"
              type="url"
              class="input mono"
              value={edgeUrl}
              onInput={(e) =>
                setEdgeUrl((e.currentTarget as HTMLInputElement).value)
              }
            />
          </div>

          <div class="field-row">
            <label class="field-label" for="edge-token">
              <span>X-EvoNet-Security-Token (Admin Secret)</span>
              <span class="tiny">Để trống nếu giữ nguyên token đã lưu</span>
            </label>
            <input
              id="edge-token"
              type="password"
              class="input mono"
              placeholder="••••••••••••••••••••••••"
              value={adminTokenInput}
              onInput={(e) =>
                setAdminTokenInput((e.currentTarget as HTMLInputElement).value)
              }
            />
          </div>

          <div class="view-actions" style={{ marginBottom: "12px" }}>
            <button
              type="button"
              class="btn btn-primary btn-sm"
              disabled={busyEdge}
              onClick={() => {
                void handleSaveEdgeConfig();
              }}
            >
              <Icon name="check" size={13} />
              Lưu URL &amp; Keychain Token
            </button>
            <button
              type="button"
              class="btn btn-danger btn-sm"
              disabled={busyEdge || !summary.remote_edge_token_configured}
              onClick={() => {
                void handleClearEdgeToken();
              }}
            >
              <Icon name="trash" size={13} />
              Xóa Token
            </button>
            <button
              type="button"
              class="btn btn-sm"
              disabled={busyEdge}
              onClick={() => {
                void handleCheckEdgeHealth();
              }}
            >
              <Icon name="radar" size={13} />
              Check Health (Free)
            </button>
          </div>

          <div class="divider" />

          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              marginBottom: "8px",
            }}
          >
            <strong style={{ fontSize: "13px" }}>
              Bảng điều khiển Quản trị Edge (Enterprise)
            </strong>
            <span class={`badge ${canEdgeAdmin ? "ok" : "medium"}`}>
              {canEdgeAdmin ? "Enterprise Active" : "Cần security_edge_cf"}
            </span>
          </div>

          <div class="field-row">
            <label class="field-label" for="edge-actor">
              <span>Actor Hash (tùy chọn cho Status / bắt buộc cho Reset)</span>
            </label>
            <div class="inline-input-group">
              <input
                id="edge-actor"
                type="text"
                class="input mono"
                placeholder="a1b2c3d4e5f6..."
                value={actorHashQuery}
                onInput={(e) =>
                  setActorHashQuery((e.currentTarget as HTMLInputElement).value)
                }
              />
              <button
                type="button"
                class="btn btn-sm"
                disabled={busyEdge}
                onClick={() => {
                  void handleGetEdgeStatus();
                }}
              >
                {!canEdgeAdmin && <Icon name="lock" size={12} />}
                Get Status
              </button>
              <button
                type="button"
                class="btn btn-danger btn-sm"
                disabled={busyEdge}
                onClick={() => {
                  void handleResetEdgeActor();
                }}
              >
                Reset Actor
              </button>
            </div>
          </div>

          <div class="field-row">
            <label class="field-label" for="edge-policy">
              <span>Policy Patch JSON (PUT /_evonet_sec/admin/policy)</span>
            </label>
            <textarea
              id="edge-policy"
              class="textarea"
              value={policyPatchText}
              onInput={(e) =>
                setPolicyPatchText(
                  (e.currentTarget as HTMLTextAreaElement).value
                )
              }
            />
          </div>

          <div class="view-actions" style={{ marginBottom: "10px" }}>
            <button
              type="button"
              class="btn btn-amber btn-sm"
              disabled={busyEdge}
              onClick={() => {
                void handleUpdateEdgePolicy();
              }}
            >
              {!canEdgeAdmin && <Icon name="lock" size={12} />}
              Update Policy
            </button>
          </div>

          {edgeOutput && <pre class="code-block">{edgeOutput}</pre>}
        </section>

        {/* 3. Unified 1-License Manager (`license.key`) */}
        <section class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">
                <Icon name="key" size={16} />
                Quản lý Bản quyền Hợp nhất (license.key)
              </h2>
              <p class="card-desc">
                Xác thực Offline Verify-Only chuẩn{" "}
                <span class="mono">pqc-hybrid-v4</span> /{" "}
                <span class="mono">ed25519-v3</span>
              </p>
            </div>
            <span class={`edition-pill ${ed.tone}`}>{ed.label}</span>
          </div>

          {ent.verification_error && (
            <div style={{ marginBottom: "12px" }}>
              <NoticeBanner tone="error" message={ent.verification_error} />
            </div>
          )}

          <div class="table-wrap" style={{ marginBottom: "12px" }}>
            <table class="soc-table">
              <tbody>
                <tr>
                  <th style={{ width: "38%" }}>Phiên bản (Edition)</th>
                  <td class="mono" style={{ fontWeight: 700 }}>
                    {ed.label} ({ent.tier})
                  </td>
                </tr>
                <tr>
                  <th>License ID</th>
                  <td class="mono">{ent.license_id ?? "—"}</td>
                </tr>
                <tr>
                  <th>Tổ chức / Công ty</th>
                  <td>{ent.company_name ?? "—"}</td>
                </tr>
                <tr>
                  <th>Chữ ký số (Scheme)</th>
                  <td class="mono">
                    {ent.signature_scheme ?? "Community (No License)"}
                  </td>
                </tr>
                <tr>
                  <th>Hạn sử dụng (UTC)</th>
                  <td class="mono">{formatTimestampVi(ent.expires_at)}</td>
                </tr>
              </tbody>
            </table>
          </div>

          <div class="capability-grid" style={{ marginBottom: "14px" }}>
            {capabilities.map((cap) => (
              <div
                key={cap.id}
                class={`capability-tile ${cap.unlocked ? "unlocked" : ""}`}
              >
                <div>
                  <div style={{ fontWeight: 650, fontSize: "12.5px" }}>
                    {cap.label}
                  </div>
                  <div class="tiny">{cap.desc}</div>
                </div>
                <span class={`badge ${cap.unlocked ? "ok" : "medium"}`}>
                  {cap.unlocked ? "Mở khóa" : cap.tier}
                </span>
              </div>
            ))}
          </div>

          <div class="view-actions">
            <button
              type="button"
              class="btn btn-primary"
              disabled={busyLicense}
              onClick={() => {
                void handleLoadLicense();
              }}
            >
              <Icon name="key" size={15} />
              Nạp license.key
            </button>
            <button
              type="button"
              class="btn btn-danger"
              disabled={busyLicense || !ent.license_valid}
              onClick={() => {
                void handleClearLicense();
              }}
            >
              <Icon name="trash" size={14} />
              Xóa license
            </button>
            <button
              type="button"
              class="btn btn-amber"
              onClick={() => {
                void openExternalUrl(UPGRADE_URL);
              }}
            >
              <Icon name="spark" size={14} />
              Nâng cấp tại Portal
            </button>
          </div>
        </section>
      </div>
    </>
  );
}
