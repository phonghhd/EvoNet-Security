/**
 * Pure formatting, sorting, risk-classification, entitlement-checking,
 * and structured IPC error-parsing helpers for EvoNet Security Desktop.
 *
 * Intentionally free of Tauri runtime imports so every helper can be
 * thoroughly unit-tested directly under Node ESM (`npm test`).
 */

import {
  UPGRADE_URL,
  type CorrelatedVulnerability,
  type ParsedIpcError,
  type SecurityEntitlement,
} from "./types";

export type BadgeTone = "critical" | "high" | "medium" | "low" | "ok" | "info";

export interface UpstreamPreset {
  id: string;
  label: string;
  url: string;
  hint: string;
}

export const UPSTREAM_PRESETS: readonly UpstreamPreset[] = [
  {
    id: "openai",
    label: "OpenAI API",
    url: "https://api.openai.com",
    hint: "Bảo vệ ChatGPT / OpenAI SDK & Cursor",
  },
  {
    id: "anthropic",
    label: "Anthropic Claude",
    url: "https://api.anthropic.com",
    hint: "Bảo vệ Claude Code CLI & Anthropic SDK",
  },
  {
    id: "ollama",
    label: "Ollama (Local)",
    url: "http://127.0.0.1:11434",
    hint: "LLM chạy cục bộ trên loopback 11434",
  },
  {
    id: "evonet-studio",
    label: "EvoNet-Studio Local",
    url: "http://127.0.0.1:8000",
    hint: "Gateway EvoNet-Studio nội bộ",
  },
  {
    id: "custom",
    label: "Tùy chỉnh (Custom URL)",
    url: "",
    hint: "HTTPS endpoint hoặc HTTP loopback (chặn SSRF metadata)",
  },
];

const SEVERITY_ORDER: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export function severityRank(sev: string): number {
  const key = (sev || "").trim().toLowerCase();
  return key in SEVERITY_ORDER ? SEVERITY_ORDER[key] : 5;
}

export function sortBySeverity<T extends { severity: string }>(items: readonly T[]): T[] {
  return [...items].sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
}

export function severityBadgeMeta(sev: string): { label: string; enLabel: string; tone: BadgeTone } {
  switch ((sev || "").trim().toLowerCase()) {
    case "critical":
      return { label: "Nghiêm trọng", enLabel: "CRITICAL", tone: "critical" };
    case "high":
      return { label: "Cao", enLabel: "HIGH", tone: "high" };
    case "medium":
      return { label: "Trung bình", enLabel: "MEDIUM", tone: "medium" };
    case "low":
      return { label: "Thấp", enLabel: "LOW", tone: "low" };
    default:
      return { label: "Thông tin", enLabel: "INFO", tone: "info" };
  }
}

/**
 * Bucket a 0..100 risk priority score consistently with `sec-core/src/scanner.rs`:
 * - `kev === true` or `score >= 90` -> `immediate_action_kev`
 * - `score >= 60` -> `high_priority`
 * - `< 60` -> `watch_list`
 */
export function classifyRiskScore(
  score: number,
  kev = false
): {
  bucket: "immediate_action_kev" | "high_priority" | "watch_list";
  label: string;
  tone: BadgeTone;
  clampedScore: number;
} {
  const safeNum = Number.isFinite(score) ? Math.round(score) : 0;
  const clampedScore = Math.max(0, Math.min(100, safeNum));

  if (kev || clampedScore >= 90) {
    return {
      bucket: "immediate_action_kev",
      label: "Hành động ngay (CISA KEV)",
      tone: "critical",
      clampedScore: kev ? Math.max(90, clampedScore) : clampedScore,
    };
  }
  if (clampedScore >= 60) {
    return {
      bucket: "high_priority",
      label: "Ưu tiên cao",
      tone: "high",
      clampedScore,
    };
  }
  return {
    bucket: "watch_list",
    label: "Theo dõi (Watch List)",
    tone: clampedScore >= 40 ? "medium" : "low",
    clampedScore,
  };
}

export function editionMeta(edition: string): {
  label: string;
  shortLabel: string;
  tone: "community" | "pro" | "enterprise";
} {
  switch ((edition || "").trim().toLowerCase()) {
    case "enterprise":
      return {
        label: "Enterprise SOC",
        shortLabel: "Enterprise",
        tone: "enterprise",
      };
    case "pro":
      return {
        label: "Pro Shield",
        shortLabel: "Pro",
        tone: "pro",
      };
    default:
      return {
        label: "Community Free",
        shortLabel: "Community Free",
        tone: "community",
      };
  }
}

export function hasEntitlementFeature(
  ent: SecurityEntitlement | null | undefined,
  feature: string
): boolean {
  if (!ent) return false;
  const norm = (feature || "").trim().toLowerCase();
  if (!norm) return false;
  switch (norm) {
    case "security_shield":
    case "security_shield_pro":
    case "rag_injection_block":
      return Boolean(ent.security_shield_pro);
    case "security_threat_intel":
      return Boolean(ent.security_threat_intel);
    case "security_edge_cf":
      return Boolean(ent.security_edge_cf);
    case "security_purple_team":
    case "security_purple_team_full":
      return Boolean(ent.security_purple_team_full);
    case "ha_redis_sync":
      return Boolean(ent.ha_redis_sync);
    default:
      return Array.isArray(ent.features) && ent.features.some((f) => f.toLowerCase() === norm);
  }
}

export function actionMeta(action: string): { label: string; tone: BadgeTone } {
  const norm = (action || "").trim().toLowerCase();
  if (norm.includes("block") || norm.includes("canary") || norm === "deny") {
    return { label: "CHẶN (403)", tone: "critical" };
  }
  if (norm.includes("tarpit") || norm.includes("429") || norm.includes("challenge")) {
    return { label: "LÀM CHẬM (429)", tone: "high" };
  }
  if (norm.includes("sanitize") || norm.includes("redact") || norm.includes("dlp")) {
    return { label: "ẨN DANH DLP", tone: "medium" };
  }
  if (norm.includes("413") || norm.includes("dow")) {
    return { label: "CHẶN DoW (413)", tone: "high" };
  }
  if (norm === "allow" || norm === "forward" || norm === "pass") {
    return { label: "CHO PHÉP", tone: "ok" };
  }
  return { label: (action || "N/A").toUpperCase(), tone: "info" };
}

export function formatTimestampVi(isoUtc?: string | null): string {
  if (!isoUtc || !isoUtc.trim()) return "—";
  const dt = new Date(isoUtc);
  if (Number.isNaN(dt.getTime())) {
    return isoUtc;
  }
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${pad(dt.getHours())}:${pad(dt.getMinutes())}:${pad(dt.getSeconds())} ${pad(
    dt.getDate()
  )}/${pad(dt.getMonth() + 1)}/${dt.getFullYear()}`;
}

export function formatNumberVi(value: number): string {
  if (!Number.isFinite(value)) return "0";
  return Math.trunc(value).toLocaleString("vi-VN");
}

export function formatEpssPercent(epss?: number | null): string {
  if (epss === null || epss === undefined || !Number.isFinite(epss)) return "—";
  const pct = Math.max(0, Math.min(100, epss * 100));
  return `${pct.toFixed(pct >= 10 ? 1 : 2)}%`;
}

export function formatCvss(cvss?: number | null): string {
  if (cvss === null || cvss === undefined || !Number.isFinite(cvss)) return "—";
  return cvss.toFixed(1);
}

export function shortHash(hash?: string | null, len = 12): string {
  if (!hash) return "—";
  const trimmed = hash.trim();
  if (trimmed.length <= len) return trimmed;
  return `${trimmed.slice(0, len)}…`;
}

export function isSafeExternalHttpsUrl(rawUrl: string): boolean {
  try {
    const u = new URL((rawUrl || "").trim());
    return u.protocol === "https:";
  } catch {
    return false;
  }
}

export function safePrettyJson(value: unknown, maxChars = 12000): string {
  try {
    const serialized = JSON.stringify(value ?? {}, null, 2);
    if (serialized.length <= maxChars) return serialized;
    return `${serialized.slice(0, maxChars)}\n… (đã rút gọn ${serialized.length - maxChars} ký tự)`;
  } catch {
    return "{}";
  }
}

/** Escape a CSV cell safely (mitigates CSV formula injection and quotes commas/newlines). */
export function safeCsvCell(value: unknown): string {
  const raw = value === null || value === undefined ? "" : String(value);
  const formulaSafe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  if (/[",\r\n]/.test(formulaSafe)) {
    return `"${formulaSafe.replace(/"/g, '""')}"`;
  }
  return formulaSafe;
}

export function toVulnerabilityCsv(vulns: readonly CorrelatedVulnerability[]): string {
  const header = [
    "priority_bucket",
    "priority_score",
    "vuln_id",
    "cve_ids",
    "component",
    "version",
    "ecosystem",
    "kev",
    "cvss",
    "epss_pct",
    "fixed_versions",
    "summary",
  ].join(",");

  const rows = vulns.map((v) =>
    [
      v.priority_bucket,
      v.priority_score,
      v.vuln_id,
      v.cve_ids.join(";"),
      v.component_name,
      v.component_version,
      v.ecosystem,
      v.kev ? "YES" : "NO",
      v.cvss ?? "",
      v.epss !== null && v.epss !== undefined ? (v.epss * 100).toFixed(2) : "",
      v.fixed_versions.join(";"),
      v.summary,
    ]
      .map(safeCsvCell)
      .join(",")
  );

  return [header, ...rows].join("\n");
}

function inferRequiredTier(feature?: string, rawTier?: string): "pro" | "enterprise" | undefined {
  const t = (rawTier || "").trim().toLowerCase();
  if (t === "enterprise" || t === "pro") return t;
  const f = (feature || "").trim().toLowerCase();
  if (f === "security_edge_cf" || f === "security_purple_team" || f === "security_purple_team_full") {
    return "enterprise";
  }
  if (f === "security_shield" || f === "security_threat_intel" || f === "ha_redis_sync") {
    return "pro";
  }
  return undefined;
}

function extractUpgradeUrl(text: string): string {
  const match = text.match(/https:\/\/[a-zA-Z0-9._~:/?#[\]@!$&'()*+,;=%-]+/);
  if (match && isSafeExternalHttpsUrl(match[0])) {
    return match[0].replace(/[).,;]+$/, "");
  }
  return UPGRADE_URL;
}

function parseStructuredEntitlementObject(obj: Record<string, unknown>): ParsedIpcError | null {
  const errCode = typeof obj.error === "string" ? obj.error.toLowerCase() : "";
  const hasUpgradeUrl = typeof obj.upgrade_url === "string" && obj.upgrade_url.length > 0;
  const hasRequiredTier = typeof obj.required_tier === "string" && obj.required_tier.length > 0;
  if (errCode !== "entitlement_required" && !hasUpgradeUrl && !hasRequiredTier) {
    return null;
  }

  const feature = typeof obj.feature === "string" ? obj.feature : undefined;
  const requiredTier = inferRequiredTier(
    feature,
    typeof obj.required_tier === "string" ? obj.required_tier : undefined
  );
  const rawUrl = typeof obj.upgrade_url === "string" ? obj.upgrade_url : UPGRADE_URL;
  const upgradeUrl = isSafeExternalHttpsUrl(rawUrl) ? rawUrl : UPGRADE_URL;
  const detail =
    typeof obj.detail === "string" && obj.detail.trim()
      ? obj.detail.trim()
      : typeof obj.message === "string" && obj.message.trim()
        ? obj.message.trim()
        : `Tính năng '${feature || "nâng cao"}' yêu cầu bản quyền EvoNet-Security ${
            requiredTier === "enterprise" ? "Enterprise" : "Pro"
          }.`;

  return {
    message: detail,
    isEntitlementError: true,
    feature,
    requiredTier: requiredTier ?? "pro",
    upgradeUrl,
  };
}

/**
 * Cleanly extracts human-readable error details from Tauri IPC rejections,
 * automatically recognizing structured `entitlement_required` JSON payloads
 * as well as Rust `EntitlementError` / `SecError::Entitlement` messages.
 */
export function parseIpcError(err: unknown): ParsedIpcError {
  if (err && typeof err === "object" && !(err instanceof Error)) {
    const structured = parseStructuredEntitlementObject(err as Record<string, unknown>);
    if (structured) return structured;
    const maybeMsg = (err as { message?: unknown; detail?: unknown }).message ??
      (err as { detail?: unknown }).detail;
    if (typeof maybeMsg === "string" && maybeMsg.trim()) {
      return parseIpcError(maybeMsg);
    }
  }

  const rawText =
    typeof err === "string"
      ? err.trim()
      : err instanceof Error
        ? err.message.trim()
        : String(err ?? "Lỗi không xác định");

  // Clean out accidental multiline stack traces if any
  const firstCleanLine = rawText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find((l) => l.length > 0 && !l.startsWith("at ")) ?? "Đã xảy ra lỗi khi gọi hệ thống.";

  // 1. Check if rawText is JSON containing entitlement_required / upgrade_url
  if (rawText.startsWith("{") && rawText.endsWith("}")) {
    try {
      const parsed = JSON.parse(rawText) as unknown;
      if (parsed && typeof parsed === "object") {
        const structured = parseStructuredEntitlementObject(parsed as Record<string, unknown>);
        if (structured) return structured;
      }
    } catch {
      // Fall through to text parsing
    }
  }

  // 2. Match Rust `EntitlementError` / `SecError::Entitlement` format:
  //    "Feature '<feat>' requires EvoNet-Security <Pro|Enterprise> edition (unified license.key). Upgrade at https://..."
  const featMatch = firstCleanLine.match(
    /Feature\s+['"]([a-z0-9_]+)['"]\s+requires\s+EvoNet-Security\s+(Pro|Enterprise)/i
  );
  const isEntitlementText =
    Boolean(featMatch) ||
    /entitlement_required/i.test(firstCleanLine) ||
    /requires\s+EvoNet-Security\s+(Pro|Enterprise)/i.test(firstCleanLine) ||
    /portal\.evonetai\.cloud\/#pricing/i.test(firstCleanLine);

  if (isEntitlementText) {
    const feature = featMatch?.[1]?.toLowerCase();
    const tierMatch = firstCleanLine.match(/EvoNet-Security\s+(Pro|Enterprise)/i);
    const requiredTier = inferRequiredTier(feature, tierMatch?.[1]) ?? "pro";
    const upgradeUrl = extractUpgradeUrl(firstCleanLine);
    return {
      message: firstCleanLine.replace(/^Entitlement required:\s*/i, ""),
      isEntitlementError: true,
      feature,
      requiredTier,
      upgradeUrl,
    };
  }

  return {
    message: firstCleanLine,
    isEntitlementError: false,
  };
}

export function featureDisplayNameVi(feature?: string): string {
  switch ((feature || "").trim().toLowerCase()) {
    case "security_shield":
    case "security_shield_pro":
      return "Chế độ Chặn nghiêm ngặt DLP / Prompt Injection (Strict Block 403)";
    case "security_threat_intel":
      return "Cloudflare Radar KEV / EPSS Threat Intelligence";
    case "security_edge_cf":
      return "Remote Cloudflare Edge SOC Control Plane";
    case "security_purple_team":
    case "security_purple_team_full":
      return "Kiểm thử Purple-Team Toàn diện (8 kịch bản)";
    default:
      return feature ? `Tính năng '${feature}'` : "Tính năng Pro / Enterprise";
  }
}
