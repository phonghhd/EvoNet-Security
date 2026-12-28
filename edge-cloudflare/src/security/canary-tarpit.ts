/**
 * Canary / Honeypot Trap, Automated Scanner Probe Detector, Coarse Actor Fingerprinting & Bounded Tarpit.
 *
 * Designed for 0% false positives on normal browser/SDK traffic while catching
 * high-confidence automated offensive agents, secret-harvesting probes, and vulnerability scanners.
 */
import {
  DEFAULT_CANARY_PATHS,
  EVONET_SECURITY_SCHEMA,
  MAX_TARPIT_DELAY_MS,
  sanitizePathPattern,
  sha256Hex,
  type DefenseAction,
  type DefensePolicyV1,
} from "./contracts";

export { DEFAULT_CANARY_PATHS, MAX_TARPIT_DELAY_MS };

function safeDecodeURIComponent(input: string): string {
  try {
    return decodeURIComponent(input);
  } catch {
    return input;
  }
}

function normalizeCanaryPathname(pathname: string): string {
  const decoded = safeDecodeURIComponent(pathname || "/");
  return sanitizePathPattern(decoded);
}

/**
 * Case-insensitive normalized canary/honeypot path matcher.
 * Catches configured `policy.canary_paths` plus any `/.env.*` variants.
 */
export function isCanaryPath(pathname: string, policy: DefensePolicyV1): boolean {
  const norm = normalizeCanaryPathname(pathname);
  if (norm === "/.env" || norm.startsWith("/.env.")) {
    return true;
  }
  const paths =
    Array.isArray(policy.canary_paths) && policy.canary_paths.length > 0
      ? policy.canary_paths
      : DEFAULT_CANARY_PATHS;
  for (const candidate of paths) {
    if (normalizeCanaryPathname(candidate) === norm) {
      return true;
    }
  }
  return false;
}

const OFFENSIVE_SCANNER_UA_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: "sqlmap", regex: /\bsqlmap\b/i },
  { label: "nuclei", regex: /\bnuclei\b/i },
  { label: "nikto", regex: /\bnikto\b/i },
  { label: "acunetix", regex: /\bacunetix\b/i },
  { label: "masscan", regex: /\bmasscan\b/i },
  { label: "zgrab", regex: /\bzgrab\b/i },
  { label: "gobuster", regex: /\bgobuster\b/i },
  { label: "ffuf", regex: /\bffuf\b/i },
  { label: "dirbuster", regex: /\bdirbuster\b/i },
  { label: "wfuzz", regex: /\bwfuzz\b/i },
];

const PATH_TRAVERSAL_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: "path_traversal_dotdot", regex: /(?:^|[\\/])\.\.(?:[\\/]|$)/i },
  { label: "path_traversal_encoded", regex: /%2e%2e|%252e%252e/i },
  { label: "os_file_probe_etc_passwd", regex: /\/etc\/(?:passwd|shadow)\b/i },
  { label: "os_file_probe_win_ini", regex: /\bwin\.ini\b/i },
  { label: "os_file_probe_proc_environ", regex: /\/proc\/self\/environ\b/i },
];

const QUERY_EXPLOIT_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  { label: "sqli_union_select", regex: /\bunion(?:\s+|\/\*.*?\*\/|\+)+(?:all(?:\s+|\/\*.*?\*\/|\+)+)?select\b/i },
  { label: "jndi_injection", regex: /\$\{\s*jndi\s*:/i },
  { label: "cmd_injection_cat_etc", regex: /(?:;|\||&&|`)\s*cat\s+\/etc\//i },
  { label: "xss_script_alert", regex: /<\s*script[^>]*>\s*alert\s*\(/i },
  { label: "ssti_probe", regex: /(?:\{\{\s*7\s*\*\s*7\s*\}\}|\$\{\s*7\s*\*\s*7\s*\})/i },
];

export interface ScannerProbeDetection {
  matched: boolean;
  reason: string;
  riskDelta: number;
}

/**
 * High-confidence automated scanner / exploit probe detector.
 */
export function detectAutomatedScannerProbe(request: Request, url: URL): ScannerProbeDetection {
  const ua = (request.headers.get("User-Agent") || "").trim();
  if (ua) {
    for (const pat of OFFENSIVE_SCANNER_UA_PATTERNS) {
      if (pat.regex.test(ua)) {
        return { matched: true, reason: `scanner_ua:${pat.label}`, riskDelta: 45 };
      }
    }
  }

  const rawUrlAfterHost = request.url.replace(/^[a-z]+:\/\/[^/]*/i, "");
  const decodedPath = safeDecodeURIComponent(url.pathname);
  const decodedSearch = safeDecodeURIComponent(url.search.replace(/\+/g, " "));
  const traversalTargets = [rawUrlAfterHost, url.pathname, decodedPath, url.search, decodedSearch];

  for (const target of traversalTargets) {
    if (!target) continue;
    for (const pat of PATH_TRAVERSAL_PATTERNS) {
      if (pat.regex.test(target)) {
        return { matched: true, reason: pat.label, riskDelta: 45 };
      }
    }
  }

  if (url.search) {
    const queryTargets = [url.search, decodedSearch];
    for (const target of queryTargets) {
      for (const pat of QUERY_EXPLOIT_PATTERNS) {
        if (pat.regex.test(target)) {
          return { matched: true, reason: pat.label, riskDelta: 45 };
        }
      }
    }
  }

  return { matched: false, reason: "", riskDelta: 0 };
}

/**
 * Returns a harmless synthetic canary decoy response (strictly ZERO real secrets!).
 * Sets `X-EvoNet-Defense-Action`, `X-EvoNet-Canary-Id`, `X-EvoNet-Edge-Shield`, and `Cache-Control: no-store`.
 */
export function buildCanaryDecoyResponse(
  pathname: string,
  canaryToken: string,
  action: DefenseAction
): Response {
  const canaryId =
    String(canaryToken || "0000000000000000")
      .replace(/[^a-f0-9]/gi, "")
      .slice(0, 16)
      .toLowerCase() || "0000000000000000";
  const status = action === "tarpit" ? 429 : 403;
  const headers: Record<string, string> = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-EvoNet-Edge-Shield": "v1",
    "X-EvoNet-Defense-Action": action,
    "X-EvoNet-Canary-Id": canaryId,
  };
  if (status === 429) {
    headers["Retry-After"] = "60";
  }
  const decoyPayload = {
    schema: EVONET_SECURITY_SCHEMA,
    status: "honeypot_trapped",
    action,
    canary_id: canaryId,
    path: sanitizePathPattern(pathname),
    notice: "Synthetic decoy endpoint — automated probe recorded by EvoNet Edge Anti-Agent Shield.",
  };
  return new Response(JSON.stringify(decoyPayload), { status, headers });
}

/**
 * Extracts a coarse User-Agent family so rotating minor build versions
 * cannot evade actor tracking while normal browser/client cohorts stay grouped cleanly.
 */
export function extractCoarseUaFamily(ua: string): string {
  const lower = String(ua || "").trim().toLowerCase();
  if (!lower) return "empty";
  for (const scanner of OFFENSIVE_SCANNER_UA_PATTERNS) {
    if (scanner.regex.test(lower)) return `scanner:${scanner.label}`;
  }
  if (lower.includes("edg/") || lower.includes("edge/")) return "edge";
  if (lower.includes("firefox/")) return "firefox";
  if (lower.includes("chrome/") || lower.includes("chromium/")) return "chrome";
  if (lower.includes("safari/")) return "safari";
  if (lower.includes("curl/")) return "curl";
  if (lower.includes("wget/")) return "wget";
  if (
    lower.includes("python-requests") ||
    lower.includes("python-httpx") ||
    lower.includes("aiohttp") ||
    lower.includes("python-urllib")
  ) {
    return "python";
  }
  if (lower.includes("go-http-client")) return "go";
  if (lower.includes("node") || lower.includes("undici") || lower.includes("axios")) return "node";
  if (lower.includes("evonet")) return "evonet";
  const firstToken = lower.split(/[\s/]+/, 1)[0].replace(/[^a-z0-9._-]/g, "").slice(0, 24);
  return firstToken || "other";
}

/**
 * Computes a Decree 13 safe salted SHA-256 actor hash from client IP + coarse UA family.
 */
export async function computeActorHash(ip: string, ua: string, salt: string): Promise<string> {
  const normalizedIp = String(ip || "unknown").trim().toLowerCase();
  const uaFamily = extractCoarseUaFamily(ua);
  const safeSalt = String(salt || "evonet-edge-defense-v1");
  return sha256Hex(`evonet-actor-v1:${safeSalt}:${normalizedIp}|${uaFamily}`);
}

/**
 * Applies a strictly bounded tarpit delay (`0..2500 ms`) to slow automated offensive loops
 * without exhausting Cloudflare Workers execution budgets.
 */
export async function applyBoundedTarpitDelay(delayMs: number): Promise<void> {
  const numeric = Number(delayMs);
  const bounded = Math.min(MAX_TARPIT_DELAY_MS, Math.max(0, Math.floor(Number.isFinite(numeric) ? numeric : 0)));
  if (bounded <= 0) return;
  await new Promise<void>((resolve) => setTimeout(resolve, bounded));
}

export function resolveTarpitDelayMs(env: Env, policy: DefensePolicyV1): number {
  const envOverride = env.AGENT_DEFENSE_TARPIT_MS;
  if (envOverride !== undefined && String(envOverride).trim() !== "") {
    const parsed = Number(envOverride);
    if (Number.isFinite(parsed) && parsed >= 0) {
      return Math.min(MAX_TARPIT_DELAY_MS, Math.floor(parsed));
    }
  }
  return Math.min(MAX_TARPIT_DELAY_MS, Math.max(0, Math.floor(policy.tarpit_max_delay_ms)));
}
