import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import {
  actionMeta,
  classifyRiskScore,
  editionMeta,
  featureDisplayNameVi,
  formatCvss,
  formatEpssPercent,
  formatNumberVi,
  formatTimestampVi,
  hasEntitlementFeature,
  isSafeExternalHttpsUrl,
  parseIpcError,
  safeCsvCell,
  safePrettyJson,
  severityBadgeMeta,
  severityRank,
  shortHash,
  sortBySeverity,
  toVulnerabilityCsv,
} from "../../src/lib/format";
import {
  UPGRADE_URL,
  type CorrelatedVulnerability,
  type SecurityEntitlement,
} from "../../src/lib/types";

declare const __EVONET_SECURITY_DESKTOP_ROOT__: string;
const DESKTOP_ROOT = __EVONET_SECURITY_DESKTOP_ROOT__;

function splitTopLevelArgs(raw: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let current = "";
  for (const ch of raw) {
    if (ch === "<" || ch === "(" || ch === "[") depth++;
    else if (ch === ">" || ch === ")" || ch === "]") depth = Math.max(0, depth - 1);
    if (ch === "," && depth === 0) {
      if (current.trim()) parts.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

function snakeToCamel(s: string): string {
  return s.replace(/_([a-z0-9])/g, (_, ch: string) => ch.toUpperCase());
}

function walkFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      out.push(...walkFiles(full));
    } else {
      out.push(full);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// 1. Formatting, Severity Sorting & KEV Risk Classification
// ---------------------------------------------------------------------------

test("severity sorting orders Critical > High > Medium > Low > Info deterministically", () => {
  const input = [
    { id: "a", severity: "low" },
    { id: "b", severity: "CRITICAL" },
    { id: "c", severity: "medium" },
    { id: "d", severity: "High" },
    { id: "e", severity: "unknown" },
  ];

  const sorted = sortBySeverity(input);
  assert.deepEqual(
    sorted.map((x) => x.id),
    ["b", "d", "c", "a", "e"]
  );
  assert.equal(severityRank("critical"), 0);
  assert.equal(severityBadgeMeta("critical").tone, "critical");
  assert.equal(severityBadgeMeta("high").enLabel, "HIGH");
});

test("classifyRiskScore matches sec-core KEV / High / Watch List buckets", () => {
  const kevBucket = classifyRiskScore(82, true);
  assert.equal(kevBucket.bucket, "immediate_action_kev");
  assert.equal(kevBucket.tone, "critical");
  assert.ok(kevBucket.clampedScore >= 90);

  const score95 = classifyRiskScore(95, false);
  assert.equal(score95.bucket, "immediate_action_kev");

  const highBucket = classifyRiskScore(72, false);
  assert.equal(highBucket.bucket, "high_priority");
  assert.equal(highBucket.tone, "high");

  const watchMed = classifyRiskScore(48, false);
  assert.equal(watchMed.bucket, "watch_list");
  assert.equal(watchMed.tone, "medium");

  const watchLow = classifyRiskScore(18, false);
  assert.equal(watchLow.bucket, "watch_list");
  assert.equal(watchLow.tone, "low");

  const clampedOverflow = classifyRiskScore(999, false);
  assert.equal(clampedOverflow.clampedScore, 100);
  const clampedNaN = classifyRiskScore(Number.NaN, false);
  assert.equal(clampedNaN.clampedScore, 0);
});

test("entitlement checks, edition badges, action labels & format helpers work cleanly", () => {
  const proEnt: SecurityEntitlement = {
    schema: "evonet-security/v1",
    edition: "pro",
    license_valid: true,
    license_id: "LIC-PRO-1",
    company_name: "EvoNet VN",
    tier: "pro",
    signature_scheme: "pqc-hybrid-v4",
    expires_at: "2099-01-01T00:00:00Z",
    features: ["security_shield", "security_threat_intel"],
    security_shield_pro: true,
    security_threat_intel: true,
    security_edge_cf: false,
    security_purple_team_full: false,
    ha_redis_sync: true,
    verification_error: null,
  };

  assert.equal(hasEntitlementFeature(proEnt, "security_shield"), true);
  assert.equal(hasEntitlementFeature(proEnt, "security_threat_intel"), true);
  assert.equal(hasEntitlementFeature(proEnt, "security_edge_cf"), false);
  assert.equal(hasEntitlementFeature(proEnt, "security_purple_team"), false);
  assert.equal(hasEntitlementFeature(null, "security_shield"), false);

  assert.equal(editionMeta("community").tone, "community");
  assert.equal(editionMeta("pro").tone, "pro");
  assert.equal(editionMeta("enterprise").tone, "enterprise");

  assert.equal(actionMeta("block").tone, "critical");
  assert.equal(actionMeta("sanitize").tone, "medium");
  assert.equal(actionMeta("tarpit").tone, "high");
  assert.equal(actionMeta("allow").tone, "ok");

  assert.equal(formatEpssPercent(0.952), "95.2%");
  assert.equal(formatEpssPercent(0.0314), "3.14%");
  assert.equal(formatEpssPercent(null), "—");
  assert.equal(formatCvss(9.8), "9.8");
  assert.equal(shortHash("abcdef0123456789", 8), "abcdef01…");
  assert.equal(formatNumberVi(1250), (1250).toLocaleString("vi-VN"));
  assert.notEqual(formatTimestampVi("2026-12-28T09:00:00Z"), "—");
  assert.match(featureDisplayNameVi("security_shield"), /Strict Block 403/);
});

test("safeCsvCell neutralizes spreadsheet formula injection and toVulnerabilityCsv formats cleanly", () => {
  assert.equal(safeCsvCell("=cmd|' /C calc'!A0"), "'=cmd|' /C calc'!A0");
  assert.equal(safeCsvCell("+SUM(A1:A2)"), "'+SUM(A1:A2)");
  assert.equal(safeCsvCell("hello, \"world\""), "\"hello, \"\"world\"\"\"");

  const vuln: CorrelatedVulnerability = {
    vuln_id: "GHSA-1234",
    cve_ids: ["CVE-2026-99999"],
    component_name: "lodash",
    component_version: "4.17.20",
    component_purl: "pkg:npm/lodash@4.17.20",
    ecosystem: "npm",
    kev: true,
    kev_due_date: "2026-12-31",
    epss: 0.91,
    cvss: 9.8,
    cwe: ["CWE-94"],
    priority_score: 99,
    priority_bucket: "immediate_action_kev",
    summary: "=malicious summary, with comma",
    fixed_versions: ["4.17.21"],
    sources: ["cloudflare_radar"],
  };
  const csv = toVulnerabilityCsv([vuln]);
  assert.ok(csv.includes("CVE-2026-99999"));
  assert.ok(csv.includes("\"'=malicious summary, with comma\""));

  assert.equal(isSafeExternalHttpsUrl("https://portal.evonetai.cloud/#pricing"), true);
  assert.equal(isSafeExternalHttpsUrl("http://portal.evonetai.cloud"), false);
  assert.equal(isSafeExternalHttpsUrl("javascript:alert(1)"), false);
  assert.equal(safePrettyJson({ ok: true }), '{\n  "ok": true\n}');
});

// ---------------------------------------------------------------------------
// 2. Structured Entitlement & IPC Error Parsing
// ---------------------------------------------------------------------------

test("parseIpcError recognizes structured JSON entitlement_required payloads", () => {
  const objErr = parseIpcError({
    schema: "evonet-security/v1",
    error: "entitlement_required",
    feature: "security_edge_cf",
    required_tier: "enterprise",
    upgrade_url: UPGRADE_URL,
    detail: "Enterprise license required for Remote Cloudflare Edge SOC",
  });
  assert.equal(objErr.isEntitlementError, true);
  assert.equal(objErr.feature, "security_edge_cf");
  assert.equal(objErr.requiredTier, "enterprise");
  assert.equal(objErr.upgradeUrl, UPGRADE_URL);

  const jsonStringErr = parseIpcError(
    JSON.stringify({
      error: "entitlement_required",
      feature: "security_shield",
      required_tier: "pro",
      upgrade_url: UPGRADE_URL,
      detail: "DLP Strict Block 403 requires Pro",
    })
  );
  assert.equal(jsonStringErr.isEntitlementError, true);
  assert.equal(jsonStringErr.requiredTier, "pro");
  assert.equal(jsonStringErr.feature, "security_shield");
});

test("parseIpcError recognizes Rust EntitlementError & SecError::Entitlement text strings", () => {
  const proErr = parseIpcError(
    "Feature 'security_shield' requires EvoNet-Security Pro edition (unified license.key). Upgrade at https://portal.evonetai.cloud/#pricing"
  );
  assert.equal(proErr.isEntitlementError, true);
  assert.equal(proErr.feature, "security_shield");
  assert.equal(proErr.requiredTier, "pro");
  assert.equal(proErr.upgradeUrl, UPGRADE_URL);

  const entErr = parseIpcError(
    "Entitlement required: Feature 'security_purple_team' requires EvoNet-Security Enterprise edition (unified license.key). Upgrade at https://portal.evonetai.cloud/#pricing"
  );
  assert.equal(entErr.isEntitlementError, true);
  assert.equal(entErr.feature, "security_purple_team");
  assert.equal(entErr.requiredTier, "enterprise");
  assert.equal(entErr.upgradeUrl, UPGRADE_URL);

  const plainErr = parseIpcError(
    new Error("Blocked forbidden SSRF/metadata upstream host '169.254.169.254'.\n    at invoke (ipc.ts:10)")
  );
  assert.equal(plainErr.isEntitlementError, false);
  assert.equal(
    plainErr.message,
    "Blocked forbidden SSRF/metadata upstream host '169.254.169.254'."
  );
});

// ---------------------------------------------------------------------------
// 3. Zero External CDN & Zero Unsafe HTML Injection Assertions
// ---------------------------------------------------------------------------

test("index.html, built dist/index.html, and CSS contain ZERO external CDN links", () => {
  const htmlTargets = [join(DESKTOP_ROOT, "index.html")];
  const builtIndex = join(DESKTOP_ROOT, "dist", "index.html");
  if (existsSync(builtIndex)) {
    htmlTargets.push(builtIndex);
  }

  for (const file of htmlTargets) {
    const html = readFileSync(file, "utf8");
    assert.doesNotMatch(
      html,
      /<script[^>]+src\s*=\s*["']https?:\/\//i,
      `External CDN <script> forbidden in ${file}`
    );
    assert.doesNotMatch(
      html,
      /<link[^>]+href\s*=\s*["']https?:\/\//i,
      `External CDN <link> forbidden in ${file}`
    );
    assert.doesNotMatch(
      html,
      /fonts\.googleapis\.com|fonts\.gstatic\.com|cdn\.jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com/i,
      `External CDN domain forbidden in ${file}`
    );
  }

  const css = readFileSync(join(DESKTOP_ROOT, "src", "styles", "soc.css"), "utf8");
  assert.doesNotMatch(css, /@import\s+url\(/i, "External CSS @import forbidden");
  assert.doesNotMatch(css, /url\(\s*['"]?https?:\/\//i, "External CSS url() forbidden");

  const srcFiles = walkFiles(join(DESKTOP_ROOT, "src")).filter((f) =>
    /\.(ts|tsx)$/.test(f)
  );
  assert.ok(srcFiles.length >= 10, "Expected complete Preact + TS source tree");
  for (const f of srcFiles) {
    const text = readFileSync(f, "utf8");
    assert.doesNotMatch(
      text,
      /dangerouslySetInnerHTML|\.innerHTML\s*=/,
      `Unsafe raw HTML injection forbidden in ${f}`
    );
  }
});

// ---------------------------------------------------------------------------
// 4. 100% IPC Command Name, Parameter Name & Tauri Event Parity
// ---------------------------------------------------------------------------

test("100% IPC command, camelCase argument, and Tauri event parity with Rust backend", () => {
  const commandsRs = readFileSync(
    join(DESKTOP_ROOT, "src-tauri", "src", "commands.rs"),
    "utf8"
  );
  const libRs = readFileSync(
    join(DESKTOP_ROOT, "src-tauri", "src", "lib.rs"),
    "utf8"
  );
  const ipcTs = readFileSync(
    join(DESKTOP_ROOT, "src", "lib", "ipc.ts"),
    "utf8"
  );

  // Extract every #[tauri::command] fn signature from commands.rs
  const cmdRegex =
    /#\[tauri::command\]\s*pub\s+(?:async\s+)?fn\s+([a-z0-9_]+)\s*\(([\s\S]*?)\)\s*->/g;
  const rustCommands = new Map<string, string[]>();
  let m: RegExpExecArray | null;
  while ((m = cmdRegex.exec(commandsRs)) !== null) {
    const cmdName = m[1];
    const rawParams = m[2];
    const jsParams: string[] = [];
    for (const cleaned of splitTopLevelArgs(rawParams)) {
      const [nameRaw, typeRaw = ""] = cleaned.split(":").map((s) => s.trim());
      if (!nameRaw || typeRaw.includes("AppHandle") || typeRaw.includes("State<")) {
        continue;
      }
      jsParams.push(snakeToCamel(nameRaw));
    }
    rustCommands.set(cmdName, jsParams);
  }

  // Extract registered commands from lib.rs generate_handler![...]
  const handlerMatch = libRs.match(/tauri::generate_handler!\[([\s\S]*?)\]/);
  assert.ok(handlerMatch, "Expected tauri::generate_handler![] in lib.rs");
  const registeredCommands = handlerMatch[1]
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => s.replace(/^commands::/, ""));

  assert.equal(
    rustCommands.size,
    23,
    `Expected exactly 23 Rust #[tauri::command] functions, found ${rustCommands.size}`
  );
  assert.deepEqual(
    [...rustCommands.keys()].sort(),
    [...registeredCommands].sort(),
    "commands.rs and lib.rs invoke_handler must match 100%"
  );

  // Extract all invoke<...>("cmd_name", ...) calls from src/lib/ipc.ts (supports nested generics like Record<string, unknown>)
  const invokeRegex =
    /\binvoke\s*(?:<(?:[^<>]|<[^<>]*>)*>)?\(\s*"([a-z0-9_]+)"([\s\S]*?)\);/g;
  const tsInvocations = new Map<string, string>();
  while ((m = invokeRegex.exec(ipcTs)) !== null) {
    tsInvocations.set(m[1], m[2]);
  }

  assert.deepEqual(
    [...tsInvocations.keys()].sort(),
    [...rustCommands.keys()].sort(),
    "src/lib/ipc.ts must invoke ALL 23 Rust commands with exact name parity"
  );

  // Verify every camelCase argument required by Rust is passed by ipc.ts
  for (const [cmdName, expectedArgs] of rustCommands.entries()) {
    const argBlock = tsInvocations.get(cmdName) ?? "";
    for (const camelArg of expectedArgs) {
      assert.match(
        argBlock,
        new RegExp(`\\b${camelArg}\\b`),
        `IPC call '${cmdName}' in src/lib/ipc.ts is missing camelCase parameter '${camelArg}'`
      );
    }
  }

  // Verify all 4 Tauri event names emitted in Rust are listened to in src/lib/ipc.ts
  const emitRegex = /\.emit\(\s*"(security:[a-z0-9_]+)"/g;
  const rustEvents = new Set<string>();
  for (const src of [commandsRs, libRs]) {
    while ((m = emitRegex.exec(src)) !== null) {
      rustEvents.add(m[1]);
    }
  }
  assert.deepEqual(
    [...rustEvents].sort(),
    [
      "security:alert",
      "security:mcp_quick_audit",
      "security:state_changed",
      "security:threat_intel_updated",
    ],
    "Expected all 4 Rust security:* events"
  );
  for (const evt of rustEvents) {
    assert.ok(
      ipcTs.includes(`"${evt}"`),
      `src/lib/ipc.ts must subscribe to Tauri event "${evt}"`
    );
  }
});
