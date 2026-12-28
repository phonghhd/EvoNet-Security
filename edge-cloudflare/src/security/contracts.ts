/**
 * Standalone Canonical Security Contract — EvoNet-Security (`evonet-security/v1`).
 *
 * Decree 13 / GDPR safe: strictly excludes raw PII, IPs, passwords, and tokens.
 * Actors are represented exclusively by salted SHA-256 hashes (`actor_hash`),
 * and evidence is stored only as short SHA-256 digests (`evidence_digest`).
 */

export const EVONET_SECURITY_SCHEMA = "evonet-security/v1" as const;

export type DefenseAction = "allow" | "challenge" | "tarpit" | "block";

export type SecurityEventCategory =
  | "canary_hit"
  | "recon_burst"
  | "scanner_probe"
  | "turnstile_fail"
  | "auth_abuse"
  | "policy_block";

export interface SecurityEventV1 {
  schema: typeof EVONET_SECURITY_SCHEMA;
  event_id: string;
  ts_utc: string;
  source: "cloudflare_edge";
  actor_hash: string;
  category: SecurityEventCategory;
  risk_delta: number;
  total_risk: number;
  action: DefenseAction;
  path_pattern: string;
  evidence_digest: string;
}

export interface DefensePolicyV1 {
  schema: typeof EVONET_SECURITY_SCHEMA;
  enabled: boolean;
  challenge_threshold: number;
  tarpit_threshold: number;
  block_threshold: number;
  window_seconds: number;
  decay_half_life_seconds: number;
  recon_distinct_4xx_threshold: number;
  tarpit_max_delay_ms: number;
  canary_paths: string[];
  blocked_actor_hashes: string[];
  rag_injection_action: "sanitize" | "block";
  mcp_max_calls_per_session: number;
  turnstile_protected_routes: Record<string, string>;
}

export interface ActorDefenseSnapshot {
  actor_hash: string;
  risk_score: number;
  action: DefenseAction;
  canary_hits: number;
  recon_4xx_count: number;
  distinct_probe_paths: number;
  blocked_until_ms: number;
  recent_events: SecurityEventV1[];
}

export interface RecordSignalInput {
  actorHash: string;
  category: SecurityEventCategory;
  riskDelta: number;
  pathPattern: string;
  evidenceDigest: string;
  nowMs: number;
  policy: DefensePolicyV1;
  is4xxRecon?: boolean;
}

export const MAX_TARPIT_DELAY_MS = 2500;
export const ACTOR_HASH_REGEX = /^[a-f0-9_-]{8,128}$/;
const TURNSTILE_ACTION_REGEX = /^[A-Za-z0-9_-]{1,32}$/;
const ROUTE_KEY_REGEX = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\/[^\s]{0,160}$/;

export const DEFAULT_CANARY_PATHS: readonly string[] = [
  "/.env",
  "/.env.local",
  "/.env.production",
  "/.git/config",
  "/.git/HEAD",
  "/wp-login.php",
  "/xmlrpc.php",
  "/phpinfo.php",
  "/actuator/env",
  "/api/admin/debug-keys",
  "/api/v1/internal/keys",
  "/swagger-internal.json",
  "/openapi-internal.json",
  "/server-status",
];

export const DEFAULT_TURNSTILE_PROTECTED_ROUTES: Readonly<Record<string, string>> = {
  "POST /api/login": "login",
  "POST /api/register": "register",
  "POST /api/auth/login": "auth_login",
  "POST /api/auth/register": "auth_register",
};

export const DEFAULT_DEFENSE_POLICY: DefensePolicyV1 = {
  schema: EVONET_SECURITY_SCHEMA,
  enabled: true,
  challenge_threshold: 40,
  tarpit_threshold: 70,
  block_threshold: 100,
  window_seconds: 300,
  decay_half_life_seconds: 600,
  recon_distinct_4xx_threshold: 8,
  tarpit_max_delay_ms: 1200,
  canary_paths: [...DEFAULT_CANARY_PATHS],
  blocked_actor_hashes: [],
  rag_injection_action: "sanitize",
  mcp_max_calls_per_session: 20,
  turnstile_protected_routes: { ...DEFAULT_TURNSTILE_PROTECTED_ROUTES },
};

const encoder = new TextEncoder();

/** CSPRNG hex string using Web Crypto API (never Math.random). */
export function randomHex(byteLength = 16): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

/** Web Crypto SHA-256 hex digest. */
export async function sha256Hex(message: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(message));
  const bytes = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

/** Constant-time secret string comparison using SHA-256 + crypto.subtle.timingSafeEqual. */
export async function timingSafeEqualStrings(provided: string, expected: string): Promise<boolean> {
  if (!provided || !expected) return false;
  const [a, b] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(provided)),
    crypto.subtle.digest("SHA-256", encoder.encode(expected)),
  ]);
  return crypto.subtle.timingSafeEqual(a, b);
}

function clampFinite(value: unknown, fallback: number, min: number, max: number, integer = false): number {
  if (typeof value === "boolean") return fallback;
  const num = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(num)) return fallback;
  const clamped = Math.min(max, Math.max(min, num));
  return integer ? Math.round(clamped) : Math.round(clamped * 100) / 100;
}

/**
 * Strips query parameters, fragments, and control chars so stored event paths
 * never contain tokens, credentials, or PII.
 */
export function sanitizePathPattern(rawPath: string): string {
  const stripped = String(rawPath || "/")
    .split("?")[0]
    .split("#")[0]
    .replace(/[\r\n\t\x00-\x1f\x7f]/g, "")
    .trim();
  const collapsed = stripped.replace(/\/{2,}/g, "/");
  const prefixed = collapsed.startsWith("/") ? collapsed : `/${collapsed}`;
  const withoutTrailing = prefixed.length > 1 ? prefixed.replace(/\/+$/, "") : "/";
  return withoutTrailing.slice(0, 160).toLowerCase() || "/";
}

function normalizeStringPathList(raw: unknown, fallback: readonly string[]): string[] {
  if (!Array.isArray(raw)) {
    return [...fallback];
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const trimmed = item.trim();
    if (!trimmed.startsWith("/") || trimmed.length > 256) continue;
    const norm = sanitizePathPattern(trimmed);
    if (norm === "/" || seen.has(norm)) continue;
    seen.add(norm);
    out.push(trimmed.slice(0, 256));
    if (out.length >= 200) break;
  }
  return out;
}

function normalizeActorHashList(raw: unknown, fallback: readonly string[]): string[] {
  if (!Array.isArray(raw)) {
    return [...fallback];
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const clean = item.trim().toLowerCase();
    if (!ACTOR_HASH_REGEX.test(clean) || seen.has(clean)) continue;
    seen.add(clean);
    out.push(clean);
    if (out.length >= 2000) break;
  }
  return out;
}

function normalizeTurnstileRoutes(
  raw: unknown,
  fallback: Readonly<Record<string, string>>
): Record<string, string> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { ...fallback };
  }
  const out: Record<string, string> = {};
  let count = 0;
  for (const [rawKey, rawVal] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof rawVal !== "string") continue;
    const key = rawKey.trim().replace(/\s+/g, " ");
    const spaceIdx = key.indexOf(" ");
    if (spaceIdx <= 0) continue;
    const method = key.slice(0, spaceIdx).toUpperCase();
    const routePath = sanitizePathPattern(key.slice(spaceIdx + 1));
    const canonicalKey = `${method} ${routePath}`;
    const action = rawVal.trim();
    if (!ROUTE_KEY_REGEX.test(canonicalKey) || !TURNSTILE_ACTION_REGEX.test(action)) continue;
    out[canonicalKey] = action;
    count += 1;
    if (count >= 64) break;
  }
  return out;
}

/**
 * Validates and clamps a partial DefensePolicyV1 against safe runtime bounds.
 * Guarantees monotonic strictly positive thresholds (`0 < challenge < tarpit < block`)
 * and bounded tarpit delay (`<= 2500 ms`) to protect Worker CPU/wall-clock budgets.
 */
export function normalizeDefensePolicy(
  partial?: Partial<DefensePolicyV1> | null,
  base: DefensePolicyV1 = DEFAULT_DEFENSE_POLICY
): DefensePolicyV1 {
  const src = partial && typeof partial === "object" ? partial : {};
  const enabled = typeof src.enabled === "boolean" ? src.enabled : base.enabled;

  const challenge = clampFinite(
    src.challenge_threshold ?? base.challenge_threshold,
    base.challenge_threshold,
    5,
    500
  );
  const tarpit = clampFinite(
    src.tarpit_threshold ?? base.tarpit_threshold,
    Math.max(base.tarpit_threshold, challenge + 1),
    challenge + 1,
    1000
  );
  const block = clampFinite(
    src.block_threshold ?? base.block_threshold,
    Math.max(base.block_threshold, tarpit + 1),
    tarpit + 1,
    2000
  );

  const rawRag = String(src.rag_injection_action ?? base.rag_injection_action ?? "sanitize")
    .trim()
    .toLowerCase();
  const ragAction: "sanitize" | "block" = rawRag === "block" ? "block" : "sanitize";

  return {
    schema: EVONET_SECURITY_SCHEMA,
    enabled,
    challenge_threshold: challenge,
    tarpit_threshold: tarpit,
    block_threshold: block,
    window_seconds: clampFinite(src.window_seconds ?? base.window_seconds, base.window_seconds, 30, 86400, true),
    decay_half_life_seconds: clampFinite(
      src.decay_half_life_seconds ?? base.decay_half_life_seconds,
      base.decay_half_life_seconds,
      30,
      86400,
      true
    ),
    recon_distinct_4xx_threshold: clampFinite(
      src.recon_distinct_4xx_threshold ?? base.recon_distinct_4xx_threshold,
      base.recon_distinct_4xx_threshold,
      2,
      100,
      true
    ),
    tarpit_max_delay_ms: clampFinite(
      src.tarpit_max_delay_ms ?? base.tarpit_max_delay_ms,
      base.tarpit_max_delay_ms,
      0,
      MAX_TARPIT_DELAY_MS,
      true
    ),
    canary_paths:
      src.canary_paths !== undefined
        ? normalizeStringPathList(src.canary_paths, base.canary_paths)
        : [...base.canary_paths],
    blocked_actor_hashes:
      src.blocked_actor_hashes !== undefined
        ? normalizeActorHashList(src.blocked_actor_hashes, base.blocked_actor_hashes)
        : [...base.blocked_actor_hashes],
    rag_injection_action: ragAction,
    mcp_max_calls_per_session: clampFinite(
      src.mcp_max_calls_per_session ?? base.mcp_max_calls_per_session,
      base.mcp_max_calls_per_session,
      1,
      500,
      true
    ),
    turnstile_protected_routes:
      src.turnstile_protected_routes !== undefined
        ? normalizeTurnstileRoutes(src.turnstile_protected_routes, base.turnstile_protected_routes)
        : { ...base.turnstile_protected_routes },
  };
}

export function computeDefenseAction(
  riskScore: number,
  blockedUntilMs: number,
  nowMs: number,
  actorHash: string,
  policy: DefensePolicyV1
): DefenseAction {
  if (!policy.enabled) {
    return "allow";
  }
  if (
    policy.blocked_actor_hashes.includes(actorHash) ||
    blockedUntilMs > nowMs ||
    riskScore >= policy.block_threshold
  ) {
    return "block";
  }
  if (riskScore >= policy.tarpit_threshold) {
    return "tarpit";
  }
  if (riskScore >= policy.challenge_threshold) {
    return "challenge";
  }
  return "allow";
}
