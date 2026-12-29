/**
 * Cached public edge feed aggregators for `security.evonetai.cloud` (`evonet-security/v1`).
 *
 * Keeps browser CSP strictly `connect-src 'self'` while surfacing:
 * 1. `GET /_evonet_sec/public/threat-intel` — Live global Threat Intel feed with 4-tier resolution:
 *    (a) Portal PQC Hybrid v4 signed snapshot (`https://portal.evonetai.cloud/api/security/threat-intel/latest.json`)
 *    (b) Direct Cloudflare Radar API v4 (CVE KEV/EPSS + L7 + AI Bots) when `CLOUDFLARE_RADAR_API_TOKEN` is set
 *    (c) Official CISA KEV public catalog (`cisagov/kev-data`) sorted newest `dateAdded` first + live FIRST.org EPSS
 *    (d) Safe offline `edge_fallback` only if all live sources are unreachable
 * 2. `GET /_evonet_sec/public/releases` — Latest `phonghhd/EvoNet-Security` Desktop installers for
 *    Windows (`.msi`/`.exe`), macOS (`.dmg`), and Ubuntu (`.deb`/`.AppImage`) (15 min cache + safe fallback).
 */

import { EVONET_SECURITY_SCHEMA } from "./security/contracts";

export const DEFAULT_PORTAL_THREAT_INTEL_URL =
  "https://portal.evonetai.cloud/api/security/threat-intel/latest.json";
export const DEFAULT_CISA_KEV_CATALOG_URL =
  "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json";
export const DEFAULT_FIRST_EPSS_API_URL =
  "https://api.first.org/data/v1/epss";
export const CLOUDFLARE_RADAR_CVES_URL =
  "https://api.cloudflare.com/client/v4/radar/cves?severity=CRITICAL&kev=true&dateRange=4w&limit=25";
export const CLOUDFLARE_RADAR_L7_URL =
  "https://api.cloudflare.com/client/v4/radar/attacks/layer7/timeseries_groups/mitigation_product?dateRange=1d&format=json";
export const CLOUDFLARE_RADAR_AI_BOTS_URL =
  "https://api.cloudflare.com/client/v4/radar/ai/bots/summary/user_agent?dateRange=7d&format=json";
export const DEFAULT_GITHUB_RELEASES_API_URL =
  "https://api.github.com/repos/phonghhd/EvoNet-Security/releases/latest";
export const DEFAULT_GITHUB_RELEASES_HTML_URL =
  "https://github.com/phonghhd/EvoNet-Security/releases";

const PUBLIC_FEED_CACHE_TTL_MS = 15 * 60 * 1000;
const PORTAL_FETCH_TIMEOUT_MS = 4_000;
const RADAR_FETCH_TIMEOUT_MS = 6_000;
const CISA_KEV_FETCH_TIMEOUT_MS = 7_000;
const EPSS_FETCH_TIMEOUT_MS = 3_500;
const UPSTREAM_FETCH_TIMEOUT_MS = 6_000;
const CVE_ID_REGEX = /^CVE-\d{4}-\d{4,}$/i;

interface CacheEntry<T> {
  data: T;
  fetchedAtMs: number;
}

export interface PublicThreatIntelCve {
  cve_id: string;
  description: string;
  cvss: number | null;
  epss: number | null;
  kev: boolean;
  date_added: string | null;
  cwe: string[];
  affected_products: string[];
}

export interface PublicThreatIntelSummary {
  ok: boolean;
  schema: typeof EVONET_SECURITY_SCHEMA;
  source_mode: string;
  pqc_signed: boolean;
  scheme: string;
  algorithms: string[];
  kid: string | null;
  snapshot_id: string | null;
  catalog_version: string | null;
  generated_at_utc: string;
  expires_at_utc: string | null;
  kev_count: number;
  radar_cves: PublicThreatIntelCve[];
  l7_top_mitigation: string | null;
  l7_shares: Record<string, number>;
  l7_is_live: boolean;
  ai_bot_top_agents: Record<string, number>;
  ai_bots_is_live: boolean;
  portal_feed_url: string;
}

export interface ReleaseAssetItem {
  name: string;
  platform: "windows" | "macos" | "linux_deb" | "linux_appimage" | "checksums" | "sbom" | "other";
  size_bytes: number;
  download_url: string;
}

export interface PublicDesktopReleaseSummary {
  ok: boolean;
  schema: typeof EVONET_SECURITY_SCHEMA;
  has_release: boolean;
  tag_name: string | null;
  name: string | null;
  published_at: string | null;
  html_url: string;
  assets: ReleaseAssetItem[];
}

let threatIntelCache: CacheEntry<PublicThreatIntelSummary> | null = null;
let releasesCache: CacheEntry<PublicDesktopReleaseSummary> | null = null;

export function clearPublicFeedCaches(): void {
  threatIntelCache = null;
  releasesCache = null;
}

const REFERENCE_L7_SHARES: Record<string, number> = {
  WAF: 54.2,
  DDoS: 31.8,
  BotManagement: 14.0,
};

const REFERENCE_AI_BOT_AGENTS: Record<string, number> = {
  GPTBot: 34.0,
  ClaudeBot: 22.5,
  Bytespider: 18.2,
  PerplexityBot: 11.4,
};

async function fetchJsonWithTimeout(
  url: string,
  fetcher: typeof fetch,
  timeoutMs: number,
  headers: Record<string, string> = {}
): Promise<unknown | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetcher(url, {
      method: "GET",
      headers: {
        Accept: "application/json",
        "User-Agent": "EvoNet-Security-Edge/1.0",
        ...headers,
      },
      signal: controller.signal,
    });
    if (!resp.ok) return null;
    return await resp.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function toFiniteNumber(value: unknown): number | null {
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (typeof value === "string" && value.trim()) {
    const n = Number(value.trim());
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

function buildFallbackThreatIntel(portalUrl: string): PublicThreatIntelSummary {
  return {
    ok: true,
    schema: EVONET_SECURITY_SCHEMA,
    source_mode: "edge_fallback",
    pqc_signed: false,
    scheme: "pqc-hybrid-v4",
    algorithms: ["Ed25519", "ML-DSA-65"],
    kid: null,
    snapshot_id: null,
    catalog_version: null,
    generated_at_utc: new Date().toISOString(),
    expires_at_utc: null,
    kev_count: 2,
    radar_cves: [
      {
        cve_id: "CVE-2024-21626",
        description: "runc container breakout via leaked file descriptors (CISA KEV)",
        cvss: 8.6,
        epss: 0.89,
        kev: true,
        date_added: "2024-02-01",
        cwe: ["CWE-668"],
        affected_products: ["runc", "docker", "containerd"],
      },
      {
        cve_id: "CVE-2023-44487",
        description: "HTTP/2 Rapid Reset distributed denial-of-service attack (CISA KEV)",
        cvss: 7.5,
        epss: 0.94,
        kev: true,
        date_added: "2023-10-10",
        cwe: ["CWE-400"],
        affected_products: ["http2", "h2", "nginx", "envoy"],
      },
      {
        cve_id: "CVE-2025-47273",
        description: "setuptools PackageIndex path traversal on untrusted download URLs",
        cvss: 7.7,
        epss: 0.35,
        kev: false,
        date_added: "2025-05-17",
        cwe: ["CWE-22"],
        affected_products: ["setuptools"],
      },
    ],
    l7_top_mitigation: "WAF",
    l7_shares: { ...REFERENCE_L7_SHARES },
    l7_is_live: false,
    ai_bot_top_agents: { ...REFERENCE_AI_BOT_AGENTS },
    ai_bots_is_live: false,
    portal_feed_url: portalUrl,
  };
}

function sanitizeCves(raw: unknown): PublicThreatIntelCve[] {
  if (!Array.isArray(raw)) return [];
  const out: PublicThreatIntelCve[] = [];
  for (const item of raw.slice(0, 12)) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    const cveId = String(rec.cve_id || "").trim();
    if (!CVE_ID_REGEX.test(cveId)) continue;
    const rawDate = String(rec.date_added || rec.kev_date_added || rec.published_at || "").trim();
    out.push({
      cve_id: cveId.toUpperCase(),
      description: String(rec.description || "").slice(0, 220),
      cvss: typeof rec.cvss === "number" && Number.isFinite(rec.cvss) ? rec.cvss : null,
      epss: typeof rec.epss === "number" && Number.isFinite(rec.epss) ? rec.epss : null,
      kev: Boolean(rec.kev),
      date_added: rawDate ? rawDate.slice(0, 10) : null,
      cwe: Array.isArray(rec.cwe) ? rec.cwe.slice(0, 4).map((x) => String(x)) : [],
      affected_products: Array.isArray(rec.affected_products)
        ? rec.affected_products.slice(0, 5).map((x) => String(x))
        : [],
    });
  }
  return out;
}

function sanitizeNumberMap(raw: unknown, maxKeys = 6): Record<string, number> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>).slice(0, maxKeys)) {
    const n = toFiniteNumber(v);
    if (n !== null) {
      out[String(k).slice(0, 48)] = Math.round(n * 100) / 100;
    }
  }
  return out;
}

function parseDirectRadarCves(rawJson: unknown): PublicThreatIntelCve[] {
  if (!rawJson || typeof rawJson !== "object") return [];
  const root = rawJson as Record<string, unknown>;
  if (root.success === false) return [];
  const res = root.result;
  let items: unknown[] = [];
  if (res && typeof res === "object" && !Array.isArray(res)) {
    const ro = res as Record<string, unknown>;
    if (Array.isArray(ro.cves)) items = ro.cves;
    else if (Array.isArray(ro.vulnerabilities)) items = ro.vulnerabilities;
    else if (Array.isArray(ro.items)) items = ro.items;
  } else if (Array.isArray(res)) {
    items = res;
  }

  const out: PublicThreatIntelCve[] = [];
  for (const rawItem of items) {
    if (!rawItem || typeof rawItem !== "object") continue;
    const rec = rawItem as Record<string, unknown>;
    const id = String(rec.cve_id || rec.id || rec.cveId || rec.cve || "").trim().toUpperCase();
    if (!CVE_ID_REGEX.test(id)) continue;

    let cvss: number | null = null;
    if (rec.cvss && typeof rec.cvss === "object") {
      const co = rec.cvss as Record<string, unknown>;
      cvss = toFiniteNumber(co.score ?? co.baseScore ?? co.base_score);
    } else {
      cvss = toFiniteNumber(rec.cvss ?? rec.cvssScore ?? rec.cvss_score);
    }

    let epss: number | null = null;
    if (rec.epss && typeof rec.epss === "object") {
      epss = toFiniteNumber((rec.epss as Record<string, unknown>).score);
    } else {
      epss = toFiniteNumber(rec.epss ?? rec.epssScore ?? rec.epss_score);
    }

    let isKev = false;
    let dateAdded: string | null = null;
    if (typeof rec.kev === "boolean") {
      isKev = rec.kev;
    } else if (rec.kev && typeof rec.kev === "object") {
      const ko = rec.kev as Record<string, unknown>;
      isKev = ko.inKev !== false && ko.isKev !== false;
      const d = String(ko.dateAdded || ko.date_added || "").trim();
      if (d) dateAdded = d.slice(0, 10);
    } else {
      isKev = Boolean(rec.inKev === true || rec.is_kev === true || rec.kevDateAdded);
    }
    if (!dateAdded) {
      const d = String(rec.kev_date_added || rec.kevDateAdded || rec.datePublished || rec.published_at || "").trim();
      if (d) dateAdded = d.slice(0, 10);
    }

    const rawProducts = Array.isArray(rec.affected_products)
      ? rec.affected_products
      : Array.isArray(rec.affected)
        ? rec.affected
        : [];
    const affectedProducts = rawProducts
      .slice(0, 5)
      .map((p) => {
        if (typeof p === "string") return p;
        if (p && typeof p === "object") {
          const po = p as Record<string, unknown>;
          return String(po.product || po.package || po.name || po.vendor || "").trim();
        }
        return "";
      })
      .filter(Boolean);

    const rawCwe = Array.isArray(rec.cwe) ? rec.cwe : Array.isArray(rec.cwes) ? rec.cwes : [];
    const cwe = rawCwe
      .slice(0, 4)
      .map((c) => (typeof c === "string" ? c : c && typeof c === "object" ? String((c as Record<string, unknown>).id || "") : ""))
      .filter(Boolean);

    out.push({
      cve_id: id,
      description: String(rec.description || rec.summary || "").trim().slice(0, 220),
      cvss: cvss !== null ? Math.round(Math.min(10, Math.max(0, cvss)) * 100) / 100 : null,
      epss: epss !== null ? Math.round(Math.min(1, Math.max(0, epss)) * 10000) / 10000 : null,
      kev: isKev,
      date_added: dateAdded,
      cwe,
      affected_products: affectedProducts,
    });
  }

  return out
    .sort((a, b) => {
      const dateCmp = String(b.date_added || "").localeCompare(String(a.date_added || ""));
      if (dateCmp !== 0) return dateCmp;
      return (b.epss ?? 0) - (a.epss ?? 0);
    })
    .slice(0, 10);
}

function parseRadarSummaryShares(rawJson: unknown): Record<string, number> {
  if (!rawJson || typeof rawJson !== "object") return {};
  const root = rawJson as Record<string, unknown>;
  if (root.success === false || !root.result || typeof root.result !== "object") return {};
  const res = root.result as Record<string, unknown>;
  const summary = res.summary_0;
  if (summary && typeof summary === "object" && !Array.isArray(summary)) {
    return sanitizeNumberMap(summary, 6);
  }
  const serie = res.serie_0;
  if (serie && typeof serie === "object" && !Array.isArray(serie)) {
    const out: Record<string, number> = {};
    for (const [k, vals] of Object.entries(serie as Record<string, unknown>)) {
      if (k === "timestamps" || !Array.isArray(vals) || vals.length === 0) continue;
      let sum = 0;
      let cnt = 0;
      for (const v of vals) {
        const n = toFiniteNumber(v);
        if (n !== null) {
          sum += n;
          cnt++;
        }
      }
      if (cnt > 0) out[k.slice(0, 48)] = Math.round((sum / cnt) * 100) / 100;
      if (Object.keys(out).length >= 6) break;
    }
    return out;
  }
  return {};
}

async function fetchDirectCloudflareRadarSummary(
  radarApiToken: string,
  portalFeedUrl: string,
  fetcher: typeof fetch
): Promise<PublicThreatIntelSummary | null> {
  const authHeaders = { Authorization: `Bearer ${radarApiToken}` };
  const [cvesRaw, l7Raw, botsRaw] = await Promise.all([
    fetchJsonWithTimeout(CLOUDFLARE_RADAR_CVES_URL, fetcher, RADAR_FETCH_TIMEOUT_MS, authHeaders),
    fetchJsonWithTimeout(CLOUDFLARE_RADAR_L7_URL, fetcher, RADAR_FETCH_TIMEOUT_MS, authHeaders),
    fetchJsonWithTimeout(CLOUDFLARE_RADAR_AI_BOTS_URL, fetcher, RADAR_FETCH_TIMEOUT_MS, authHeaders),
  ]);

  const cves = parseDirectRadarCves(cvesRaw);
  if (cves.length === 0) return null;

  const l7Parsed = parseRadarSummaryShares(l7Raw);
  const botsParsed = parseRadarSummaryShares(botsRaw);
  const l7IsLive = Object.keys(l7Parsed).length > 0;
  const botsIsLive = Object.keys(botsParsed).length > 0;
  const l7Shares = l7IsLive ? l7Parsed : { ...REFERENCE_L7_SHARES };
  const topL7 = Object.entries(l7Shares).sort((a, b) => b[1] - a[1])[0]?.[0] ?? "WAF";

  return {
    ok: true,
    schema: EVONET_SECURITY_SCHEMA,
    source_mode: "cloudflare_radar_live",
    pqc_signed: false,
    scheme: "pqc-hybrid-v4",
    algorithms: ["Ed25519", "ML-DSA-65"],
    kid: null,
    snapshot_id: null,
    catalog_version: null,
    generated_at_utc: new Date().toISOString(),
    expires_at_utc: null,
    kev_count: cves.filter((c) => c.kev).length,
    radar_cves: cves,
    l7_top_mitigation: topL7,
    l7_shares: l7Shares,
    l7_is_live: l7IsLive,
    ai_bot_top_agents: botsIsLive ? botsParsed : { ...REFERENCE_AI_BOT_AGENTS },
    ai_bots_is_live: botsIsLive,
    portal_feed_url: portalFeedUrl,
  };
}

async function fetchCisaKevLiveSummary(
  portalFeedUrl: string,
  fetcher: typeof fetch
): Promise<PublicThreatIntelSummary | null> {
  const rawDoc = await fetchJsonWithTimeout(
    DEFAULT_CISA_KEV_CATALOG_URL,
    fetcher,
    CISA_KEV_FETCH_TIMEOUT_MS
  );
  if (!rawDoc || typeof rawDoc !== "object") return null;
  const doc = rawDoc as Record<string, unknown>;
  const rawVulns = Array.isArray(doc.vulnerabilities) ? doc.vulnerabilities : [];
  if (rawVulns.length === 0) return null;

  const parsed: PublicThreatIntelCve[] = [];
  for (const item of rawVulns) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    const cveId = String(rec.cveID || rec.cve_id || "").trim().toUpperCase();
    if (!CVE_ID_REGEX.test(cveId)) continue;
    const vendor = String(rec.vendorProject || "").trim();
    const product = String(rec.product || "").trim();
    const affected: string[] = [];
    if (vendor && product) affected.push(`${vendor} ${product}`.slice(0, 64));
    else if (product) affected.push(product.slice(0, 64));
    else if (vendor) affected.push(vendor.slice(0, 64));

    const dateAdded = String(rec.dateAdded || "").trim().slice(0, 10) || null;
    const desc = String(rec.shortDescription || rec.vulnerabilityName || "").trim().slice(0, 220);
    const cwes = Array.isArray(rec.cwes) ? rec.cwes.slice(0, 4).map((x) => String(x)) : [];

    parsed.push({
      cve_id: cveId,
      description: desc,
      cvss: null,
      epss: null,
      kev: true,
      date_added: dateAdded,
      cwe: cwes,
      affected_products: affected,
    });
  }

  if (parsed.length === 0) return null;

  parsed.sort((a, b) => {
    const dCmp = String(b.date_added || "").localeCompare(String(a.date_added || ""));
    if (dCmp !== 0) return dCmp;
    return b.cve_id.localeCompare(a.cve_id);
  });

  const newest = parsed.slice(0, 10);

  // Best-effort live FIRST.org EPSS enrichment (free public API, zero key required)
  const epssUrl = `${DEFAULT_FIRST_EPSS_API_URL}?cve=${encodeURIComponent(
    newest.map((c) => c.cve_id).join(",")
  )}`;
  const epssDoc = await fetchJsonWithTimeout(epssUrl, fetcher, EPSS_FETCH_TIMEOUT_MS);
  if (epssDoc && typeof epssDoc === "object") {
    const dataArr = (epssDoc as Record<string, unknown>).data;
    if (Array.isArray(dataArr)) {
      const epssByCve = new Map<string, number>();
      for (const row of dataArr) {
        if (!row || typeof row !== "object") continue;
        const r = row as Record<string, unknown>;
        const cid = String(r.cve || "").trim().toUpperCase();
        const score = toFiniteNumber(r.epss);
        if (cid && score !== null) {
          epssByCve.set(cid, Math.round(Math.min(1, Math.max(0, score)) * 10000) / 10000);
        }
      }
      for (const entry of newest) {
        const s = epssByCve.get(entry.cve_id);
        if (s !== undefined) entry.epss = s;
      }
    }
  }

  return {
    ok: true,
    schema: EVONET_SECURITY_SCHEMA,
    source_mode: "cisa_kev_live",
    pqc_signed: false,
    scheme: "pqc-hybrid-v4",
    algorithms: ["Ed25519", "ML-DSA-65"],
    kid: null,
    snapshot_id: null,
    catalog_version: typeof doc.catalogVersion === "string" ? doc.catalogVersion.trim() : null,
    generated_at_utc:
      typeof doc.dateReleased === "string" && doc.dateReleased.trim()
        ? doc.dateReleased.trim()
        : new Date().toISOString(),
    expires_at_utc: null,
    kev_count: parsed.length,
    radar_cves: newest,
    l7_top_mitigation: "WAF",
    l7_shares: { ...REFERENCE_L7_SHARES },
    l7_is_live: false,
    ai_bot_top_agents: { ...REFERENCE_AI_BOT_AGENTS },
    ai_bots_is_live: false,
    portal_feed_url: portalFeedUrl,
  };
}

export async function fetchPublicThreatIntelSummary(
  portalFeedUrl = DEFAULT_PORTAL_THREAT_INTEL_URL,
  fetcher: typeof fetch = fetch,
  bypassCache = false,
  radarApiToken?: string
): Promise<PublicThreatIntelSummary> {
  const now = Date.now();
  if (!bypassCache && threatIntelCache && now - threatIntelCache.fetchedAtMs < PUBLIC_FEED_CACHE_TTL_MS) {
    return threatIntelCache.data;
  }

  // 1. Primary: Portal PQC Hybrid v4 signed Threat Intel feed
  const portalDoc = await fetchJsonWithTimeout(portalFeedUrl, fetcher, PORTAL_FETCH_TIMEOUT_MS);
  if (portalDoc && typeof portalDoc === "object") {
    const doc = portalDoc as Record<string, unknown>;
    const payload = (doc.payload && typeof doc.payload === "object"
      ? doc.payload
      : doc) as Record<string, unknown>;
    const sig = (doc.signature && typeof doc.signature === "object"
      ? doc.signature
      : null) as Record<string, unknown> | null;

    const cves = sanitizeCves(payload.radar_cves);
    const pqcSigned = Boolean(
      doc.scheme === "pqc-hybrid-v4" &&
        sig &&
        typeof sig.ed25519_sig === "string" &&
        typeof sig.mldsa65_sig === "string"
    );
    const sourceMode = String(payload.source_mode || "curated_baseline");

    if (cves.length > 0 && (pqcSigned || sourceMode === "cloudflare_radar_live")) {
      const l7 = (payload.l7_attack_trends && typeof payload.l7_attack_trends === "object"
        ? payload.l7_attack_trends
        : {}) as Record<string, unknown>;
      const ai = (payload.ai_bot_trends && typeof payload.ai_bot_trends === "object"
        ? payload.ai_bot_trends
        : {}) as Record<string, unknown>;

      const l7Shares = sanitizeNumberMap(l7.mitigation_product_shares);
      const aiTop = sanitizeNumberMap(ai.top_user_agents);

      const summary: PublicThreatIntelSummary = {
        ok: true,
        schema: EVONET_SECURITY_SCHEMA,
        source_mode: sourceMode,
        pqc_signed: pqcSigned,
        scheme: String(doc.scheme || "pqc-hybrid-v4"),
        algorithms: Array.isArray(doc.algorithms)
          ? doc.algorithms.map((a) => String(a))
          : ["Ed25519", "ML-DSA-65"],
        kid: typeof doc.kid === "string" ? doc.kid : typeof payload.kid === "string" ? payload.kid : null,
        snapshot_id: typeof payload.snapshot_id === "string" ? payload.snapshot_id : null,
        catalog_version: null,
        generated_at_utc:
          typeof payload.generated_at_utc === "string" ? payload.generated_at_utc : new Date().toISOString(),
        expires_at_utc: typeof payload.expires_at_utc === "string" ? payload.expires_at_utc : null,
        kev_count: cves.filter((c) => c.kev).length,
        radar_cves: cves,
        l7_top_mitigation: typeof l7.top_mitigation_product === "string" ? l7.top_mitigation_product : null,
        l7_shares: Object.keys(l7Shares).length > 0 ? l7Shares : { ...REFERENCE_L7_SHARES },
        l7_is_live: sourceMode === "cloudflare_radar_live" && Object.keys(l7Shares).length > 0,
        ai_bot_top_agents: Object.keys(aiTop).length > 0 ? aiTop : { ...REFERENCE_AI_BOT_AGENTS },
        ai_bots_is_live: sourceMode === "cloudflare_radar_live" && Object.keys(aiTop).length > 0,
        portal_feed_url: portalFeedUrl,
      };
      threatIntelCache = { data: summary, fetchedAtMs: now };
      return summary;
    }
  }

  // 2. Secondary: Direct Cloudflare Radar API v4 when CLOUDFLARE_RADAR_API_TOKEN is configured
  const cleanRadarToken = String(radarApiToken || "").trim();
  if (cleanRadarToken) {
    const radarSummary = await fetchDirectCloudflareRadarSummary(cleanRadarToken, portalFeedUrl, fetcher);
    if (radarSummary) {
      threatIntelCache = { data: radarSummary, fetchedAtMs: now };
      return radarSummary;
    }
  }

  // 3. Tertiary: Official CISA KEV live public catalog (cisagov/kev-data) + live FIRST.org EPSS
  const cisaSummary = await fetchCisaKevLiveSummary(portalFeedUrl, fetcher);
  if (cisaSummary) {
    threatIntelCache = { data: cisaSummary, fetchedAtMs: now };
    return cisaSummary;
  }

  // 4. Offline-safe fallback
  return buildFallbackThreatIntel(portalFeedUrl);
}

function classifyReleaseAsset(name: string): ReleaseAssetItem["platform"] {
  const lower = name.toLowerCase();
  if (lower.startsWith("linuxdeploy") || lower.startsWith("appimagetool")) return "other";
  if (lower.endsWith(".msi") || lower.endsWith(".exe")) return "windows";
  if (lower.endsWith(".dmg")) return "macos";
  if (lower.endsWith(".deb")) return "linux_deb";
  if (lower.endsWith(".appimage")) return "linux_appimage";
  if (lower.includes("sha256sums")) return "checksums";
  if (lower.endsWith(".cdx.json")) return "sbom";
  return "other";
}

function parseRepoSlugFromReleasesApiUrl(apiUrl: string): string | null {
  const m = apiUrl.match(/api\.github\.com\/repos\/([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)\/releases/i);
  return m ? m[1] : null;
}

async function fetchReleasesViaGitHubHtmlFallback(
  repoSlug: string,
  fetcher: typeof fetch
): Promise<PublicDesktopReleaseSummary | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), UPSTREAM_FETCH_TIMEOUT_MS);
  try {
    const latestUrl = `https://github.com/${repoSlug}/releases/latest`;
    const headResp = await fetcher(latestUrl, {
      method: "GET",
      redirect: "manual",
      headers: { "User-Agent": "EvoNet-Security-Edge/1.0" },
      signal: controller.signal,
    });
    const loc = headResp.headers.get("Location") || headResp.url || "";
    const tagMatch = loc.match(/\/releases\/tag\/([^/?#]+)/);
    if (!tagMatch) return null;
    const tagName = decodeURIComponent(tagMatch[1]);
    const expandedUrl = `https://github.com/${repoSlug}/releases/expanded_assets/${encodeURIComponent(tagName)}`;
    const htmlResp = await fetcher(expandedUrl, {
      method: "GET",
      headers: { "User-Agent": "EvoNet-Security-Edge/1.0", Accept: "text/html" },
      signal: controller.signal,
    });
    if (!htmlResp.ok) return null;
    const html = await htmlResp.text();
    const seen = new Set<string>();
    const assets: ReleaseAssetItem[] = [];
    const linkRe = new RegExp(`/${repoSlug.replace(/[.*+?^${}()|[\\]\\\\]/g, "\\$&")}/releases/download/[^"'\\s<>]+`, "g");
    for (const match of html.matchAll(linkRe)) {
      const relPath = match[0];
      if (seen.has(relPath)) continue;
      seen.add(relPath);
      const rawName = relPath.split("/").pop() || "";
      const name = decodeURIComponent(rawName);
      if (!name) continue;
      assets.push({
        name,
        platform: classifyReleaseAsset(name),
        size_bytes: 0,
        download_url: `https://github.com${relPath}`,
      });
      if (assets.length >= 20) break;
    }
    return {
      ok: true,
      schema: EVONET_SECURITY_SCHEMA,
      has_release: true,
      tag_name: tagName,
      name: `EvoNet Security Desktop ${tagName}`,
      published_at: null,
      html_url: `https://github.com/${repoSlug}/releases/tag/${encodeURIComponent(tagName)}`,
      assets,
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchPublicDesktopReleases(
  apiUrl = DEFAULT_GITHUB_RELEASES_API_URL,
  fetcher: typeof fetch = fetch,
  bypassCache = false
): Promise<PublicDesktopReleaseSummary> {
  const now = Date.now();
  if (!bypassCache && releasesCache && now - releasesCache.fetchedAtMs < PUBLIC_FEED_CACHE_TTL_MS) {
    return releasesCache.data;
  }

  const emptyResult: PublicDesktopReleaseSummary = {
    ok: true,
    schema: EVONET_SECURITY_SCHEMA,
    has_release: false,
    tag_name: null,
    name: null,
    published_at: null,
    html_url: DEFAULT_GITHUB_RELEASES_HTML_URL,
    assets: [],
  };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), UPSTREAM_FETCH_TIMEOUT_MS);
  try {
    const resp = await fetcher(apiUrl, {
      method: "GET",
      headers: {
        Accept: "application/vnd.github+json",
        "User-Agent": "EvoNet-Security-Edge/1.0",
      },
      signal: controller.signal,
    });
    if (!resp.ok) {
      // GitHub REST API rate-limits shared Cloudflare Workers IPs (403); fall back cleanly
      // to GitHub's unthrottled releases/latest redirect + expanded_assets fragment.
      const slug = parseRepoSlugFromReleasesApiUrl(apiUrl);
      if (slug && (resp.status === 403 || resp.status === 429 || resp.status >= 500)) {
        const htmlFallback = await fetchReleasesViaGitHubHtmlFallback(slug, fetcher);
        if (htmlFallback) {
          releasesCache = { data: htmlFallback, fetchedAtMs: now };
          return htmlFallback;
        }
      }
      releasesCache = { data: emptyResult, fetchedAtMs: now };
      return emptyResult;
    }
    const doc = (await resp.json()) as Record<string, unknown>;
    const rawAssets = Array.isArray(doc.assets) ? doc.assets : [];
    const assets: ReleaseAssetItem[] = [];
    for (const item of rawAssets.slice(0, 20)) {
      if (!item || typeof item !== "object") continue;
      const rec = item as Record<string, unknown>;
      const name = String(rec.name || "").trim();
      const downloadUrl = String(rec.browser_download_url || "").trim();
      if (!name || !downloadUrl.startsWith("https://")) continue;
      assets.push({
        name,
        platform: classifyReleaseAsset(name),
        size_bytes: typeof rec.size === "number" && Number.isFinite(rec.size) ? rec.size : 0,
        download_url: downloadUrl,
      });
    }

    const htmlUrl = String(doc.html_url || "").startsWith("https://")
      ? String(doc.html_url)
      : DEFAULT_GITHUB_RELEASES_HTML_URL;

    const summary: PublicDesktopReleaseSummary = {
      ok: true,
      schema: EVONET_SECURITY_SCHEMA,
      has_release: Boolean(doc.tag_name),
      tag_name: typeof doc.tag_name === "string" ? doc.tag_name : null,
      name: typeof doc.name === "string" ? doc.name : null,
      published_at: typeof doc.published_at === "string" ? doc.published_at : null,
      html_url: htmlUrl,
      assets,
    };

    releasesCache = { data: summary, fetchedAtMs: now };
    return summary;
  } catch {
    return emptyResult;
  } finally {
    clearTimeout(timer);
  }
}
