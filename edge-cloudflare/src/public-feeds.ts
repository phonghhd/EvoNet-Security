/**
 * Cached public edge feed aggregators for `security.evonetai.cloud` (`evonet-security/v1`).
 *
 * Keeps browser CSP strictly `connect-src 'self'` while surfacing:
 * 1. `GET /_evonet_sec/public/threat-intel` — PQC-signed Cloudflare Radar KEV/EPSS & AI Bot summary
 *    from `https://portal.evonetai.cloud/api/security/threat-intel/latest.json` (15 min cache + safe fallback).
 * 2. `GET /_evonet_sec/public/releases` — Latest `phonghhd/EvoNet-Security` Desktop installers for
 *    Windows (`.msi`/`.exe`), macOS (`.dmg`), and Ubuntu (`.deb`/`.AppImage`) (15 min cache + safe fallback).
 */

import { EVONET_SECURITY_SCHEMA } from "./security/contracts";

export const DEFAULT_PORTAL_THREAT_INTEL_URL =
  "https://portal.evonetai.cloud/api/security/threat-intel/latest.json";
export const DEFAULT_GITHUB_RELEASES_API_URL =
  "https://api.github.com/repos/phonghhd/EvoNet-Security/releases/latest";
export const DEFAULT_GITHUB_RELEASES_HTML_URL =
  "https://github.com/phonghhd/EvoNet-Security/releases";

const PUBLIC_FEED_CACHE_TTL_MS = 15 * 60 * 1000;
const UPSTREAM_FETCH_TIMEOUT_MS = 6_000;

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
  generated_at_utc: string;
  expires_at_utc: string | null;
  kev_count: number;
  radar_cves: PublicThreatIntelCve[];
  l7_top_mitigation: string | null;
  l7_shares: Record<string, number>;
  ai_bot_top_agents: Record<string, number>;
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
    generated_at_utc: new Date().toISOString(),
    expires_at_utc: null,
    kev_count: 3,
    radar_cves: [
      {
        cve_id: "CVE-2024-21626",
        description: "runc container breakout via leaked file descriptors (CISA KEV)",
        cvss: 8.6,
        epss: 0.89,
        kev: true,
        cwe: ["CWE-668"],
        affected_products: ["runc", "docker", "containerd"],
      },
      {
        cve_id: "CVE-2023-44487",
        description: "HTTP/2 Rapid Reset distributed denial-of-service attack (CISA KEV)",
        cvss: 7.5,
        epss: 0.94,
        kev: true,
        cwe: ["CWE-400"],
        affected_products: ["http2", "h2", "nginx", "envoy"],
      },
      {
        cve_id: "CVE-2025-47273",
        description: "setuptools PackageIndex path traversal on untrusted download URLs",
        cvss: 7.7,
        epss: 0.35,
        kev: false,
        cwe: ["CWE-22"],
        affected_products: ["setuptools"],
      },
    ],
    l7_top_mitigation: "WAF",
    l7_shares: { WAF: 54.2, DDoS: 31.8, BotManagement: 14.0 },
    ai_bot_top_agents: { GPTBot: 34.0, ClaudeBot: 22.5, Bytespider: 18.2, PerplexityBot: 11.4 },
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
    if (!/^CVE-\d{4}-\d{4,}$/i.test(cveId)) continue;
    out.push({
      cve_id: cveId.toUpperCase(),
      description: String(rec.description || "").slice(0, 220),
      cvss: typeof rec.cvss === "number" && Number.isFinite(rec.cvss) ? rec.cvss : null,
      epss: typeof rec.epss === "number" && Number.isFinite(rec.epss) ? rec.epss : null,
      kev: Boolean(rec.kev),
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
    if (typeof v === "number" && Number.isFinite(v)) {
      out[String(k).slice(0, 48)] = Math.round(v * 100) / 100;
    }
  }
  return out;
}

export async function fetchPublicThreatIntelSummary(
  portalFeedUrl = DEFAULT_PORTAL_THREAT_INTEL_URL,
  fetcher: typeof fetch = fetch,
  bypassCache = false
): Promise<PublicThreatIntelSummary> {
  const now = Date.now();
  if (!bypassCache && threatIntelCache && now - threatIntelCache.fetchedAtMs < PUBLIC_FEED_CACHE_TTL_MS) {
    return threatIntelCache.data;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), UPSTREAM_FETCH_TIMEOUT_MS);
  try {
    const resp = await fetcher(portalFeedUrl, {
      method: "GET",
      headers: {
        Accept: "application/json",
        "User-Agent": "EvoNet-Security-Edge/1.0",
      },
      signal: controller.signal,
    });
    if (!resp.ok) {
      return buildFallbackThreatIntel(portalFeedUrl);
    }
    const doc = (await resp.json()) as Record<string, unknown>;
    const payload = (doc.payload && typeof doc.payload === "object"
      ? doc.payload
      : doc) as Record<string, unknown>;
    const sig = (doc.signature && typeof doc.signature === "object"
      ? doc.signature
      : null) as Record<string, unknown> | null;

    const cves = sanitizeCves(payload.radar_cves);
    const l7 = (payload.l7_attack_trends && typeof payload.l7_attack_trends === "object"
      ? payload.l7_attack_trends
      : {}) as Record<string, unknown>;
    const ai = (payload.ai_bot_trends && typeof payload.ai_bot_trends === "object"
      ? payload.ai_bot_trends
      : {}) as Record<string, unknown>;

    const summary: PublicThreatIntelSummary = {
      ok: true,
      schema: EVONET_SECURITY_SCHEMA,
      source_mode: String(payload.source_mode || "curated_baseline"),
      pqc_signed: Boolean(
        doc.scheme === "pqc-hybrid-v4" &&
          sig &&
          typeof sig.ed25519_sig === "string" &&
          typeof sig.mldsa65_sig === "string"
      ),
      scheme: String(doc.scheme || "pqc-hybrid-v4"),
      algorithms: Array.isArray(doc.algorithms)
        ? doc.algorithms.map((a) => String(a))
        : ["Ed25519", "ML-DSA-65"],
      kid: typeof doc.kid === "string" ? doc.kid : typeof payload.kid === "string" ? payload.kid : null,
      snapshot_id: typeof payload.snapshot_id === "string" ? payload.snapshot_id : null,
      generated_at_utc:
        typeof payload.generated_at_utc === "string" ? payload.generated_at_utc : new Date().toISOString(),
      expires_at_utc: typeof payload.expires_at_utc === "string" ? payload.expires_at_utc : null,
      kev_count: cves.filter((c) => c.kev).length,
      radar_cves: cves,
      l7_top_mitigation: typeof l7.top_mitigation_product === "string" ? l7.top_mitigation_product : null,
      l7_shares: sanitizeNumberMap(l7.mitigation_product_shares),
      ai_bot_top_agents: sanitizeNumberMap(ai.top_user_agents),
      portal_feed_url: portalFeedUrl,
    };

    threatIntelCache = { data: summary, fetchedAtMs: now };
    return summary;
  } catch {
    return buildFallbackThreatIntel(portalFeedUrl);
  } finally {
    clearTimeout(timer);
  }
}

function classifyReleaseAsset(name: string): ReleaseAssetItem["platform"] {
  const lower = name.toLowerCase();
  if (lower.endsWith(".msi") || lower.endsWith(".exe")) return "windows";
  if (lower.endsWith(".dmg")) return "macos";
  if (lower.endsWith(".deb")) return "linux_deb";
  if (lower.endsWith(".appimage")) return "linux_appimage";
  if (lower.includes("sha256sums")) return "checksums";
  if (lower.endsWith(".cdx.json")) return "sbom";
  return "other";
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
