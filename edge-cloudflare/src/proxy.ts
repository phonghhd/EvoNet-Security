/**
 * Standalone Cloudflare Workers Edge Reverse Proxy & Control Plane (`evonet-security/v1`).
 *
 * - Control Plane (`/_evonet_sec/*`):
 *   - `GET  /_evonet_sec/health`            (public safe status, zero secrets)
 *   - `GET  /_evonet_sec/admin/status`      (constant-time admin auth, optional ?actor_hash=...)
 *   - `PUT  /_evonet_sec/admin/policy`      (constant-time admin auth, persists to policy:global DO)
 *   - `POST /_evonet_sec/admin/reset-actor` (constant-time admin auth, resets actor:<hash> DO)
 * - Data Plane (`/*`):
 *   - Canary trap (403 decoy, never forwarded)
 *   - Automated scanner/exploit probe detection
 *   - Sharded SQLite AgentDefenseDO (`allow` / `challenge` / `tarpit (429)` / `block (403)`)
 *   - Canonical fail-closed Turnstile Siteverify when `TURNSTILE_SECRET` is configured
 *   - Clean reverse proxy forwarding to `UPSTREAM_ORIGIN` with hop-by-hop stripping & post-upstream 4xx recon tracking
 */

import {
  applyBoundedTarpitDelay,
  buildCanaryDecoyResponse,
  detectAutomatedScannerProbe,
  isCanaryPath,
  resolveTarpitDelayMs,
} from "./security/canary-tarpit";
import {
  ACTOR_HASH_REGEX,
  EVONET_SECURITY_SCHEMA,
  sanitizePathPattern,
  sha256Hex,
  timingSafeEqualStrings,
  type ActorDefenseSnapshot,
  type DefenseAction,
  type DefensePolicyV1,
} from "./security/contracts";
import {
  computeRequestActorHash,
  invalidateDefensePolicyCache,
  isAgentDefenseEnvEnabled,
  loadDefensePolicy,
} from "./security/policy-cache";
import {
  extractTurnstileBodyToken,
  isTurnstileConfigured,
  verifyTurnstileIfEnabled,
} from "./security/turnstile";
import {
  renderSecurityAdminConsoleResponse,
  renderSecurityEdgeHubResponse,
} from "./security-ui";
import {
  DEFAULT_GITHUB_RELEASES_API_URL,
  DEFAULT_PORTAL_THREAT_INTEL_URL,
  fetchPublicDesktopReleases,
  fetchPublicThreatIntelSummary,
} from "./public-feeds";

function isEdgeUiHomeEnabled(env: Env): boolean {
  const raw = String(env.EDGE_UI_HOME ?? "true").trim().toLowerCase();
  return raw !== "false" && raw !== "0" && raw !== "off";
}

function buildSecurityHubResponse(
  _request: Request,
  env: Env,
  url: URL,
  method: string,
  adminConsole = false
): Response {
  const opts = {
    host: url.host,
    defenseEnabled: isAgentDefenseEnvEnabled(env),
    upstreamConfigured: parseUpstreamOrigin(env.UPSTREAM_ORIGIN) !== null,
    turnstileConfigured: isTurnstileConfigured(env),
    adminConfigured: Boolean(String(env.EVONET_SEC_ADMIN_TOKEN || "").trim()),
  };
  const resp = adminConsole
    ? renderSecurityAdminConsoleResponse(opts)
    : renderSecurityEdgeHubResponse(opts);
  if (method === "HEAD") {
    return new Response(null, { status: resp.status, headers: resp.headers });
  }
  return resp;
}

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "host",
]);

function jsonResponse(
  body: Record<string, unknown>,
  status = 200,
  extraHeaders: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-EvoNet-Edge-Shield": "v1",
      ...extraHeaders,
    },
  });
}

function extractAdminToken(request: Request): string {
  const direct = (request.headers.get("X-EvoNet-Security-Token") || "").trim();
  if (direct) return direct;
  const auth = (request.headers.get("Authorization") || "").trim();
  if (auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  return "";
}

/** Fail-closed constant-time admin token check (`401` if unset or mismatch). */
export async function isAuthorizedAdmin(request: Request, env: Env): Promise<boolean> {
  const expected = String(env.EVONET_SEC_ADMIN_TOKEN || "").trim();
  if (!expected) return false;
  const provided = extractAdminToken(request);
  if (!provided) return false;
  return timingSafeEqualStrings(provided, expected);
}

/** Validates `env.UPSTREAM_ORIGIN`; rejects missing, non-HTTP(S), or placeholder `example.invalid`. */
export function parseUpstreamOrigin(rawOrigin: string | undefined): URL | null {
  const cleaned = String(rawOrigin || "").trim();
  if (!cleaned) return null;
  try {
    const parsed = new URL(cleaned);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    const host = parsed.hostname.toLowerCase().replace(/\.+$/, "");
    if (!host || host === "example.invalid" || host.endsWith(".invalid")) {
      return null;
    }
    if (parsed.username || parsed.password) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function collectConnectionStripTokens(headers: Headers): Set<string> {
  const tokens = new Set<string>();
  const conn = headers.get("Connection");
  if (conn) {
    for (const part of conn.split(",")) {
      const clean = part.trim().toLowerCase();
      if (clean) tokens.add(clean);
    }
  }
  return tokens;
}

function buildCleanUpstreamHeaders(request: Request, originalUrl: URL): Headers {
  const connStrip = collectConnectionStripTokens(request.headers);
  const out = new Headers();
  request.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower) || connStrip.has(lower)) {
      return;
    }
    out.append(key, value);
  });
  out.set("X-EvoNet-Edge-Shield", "v1");
  out.set("X-Forwarded-Host", originalUrl.host);
  out.set("X-Forwarded-Proto", originalUrl.protocol.replace(":", ""));
  return out;
}

function buildCleanDownstreamResponse(
  upstreamResp: Response,
  pendingDefenseHeader: DefenseAction | null
): Response {
  const connStrip = collectConnectionStripTokens(upstreamResp.headers);
  const outHeaders = new Headers();
  upstreamResp.headers.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower) || connStrip.has(lower)) {
      return;
    }
    outHeaders.append(key, value);
  });
  outHeaders.set("X-EvoNet-Edge-Shield", "v1");
  if (pendingDefenseHeader) {
    outHeaders.set("X-EvoNet-Defense-Action", pendingDefenseHeader);
  }
  return new Response(upstreamResp.body, {
    status: upstreamResp.status,
    statusText: upstreamResp.statusText,
    headers: outHeaders,
  });
}

async function handleControlPlane(
  request: Request,
  env: Env,
  url: URL,
  path: string,
  method: string
): Promise<Response> {
  const defenseEnabled = isAgentDefenseEnvEnabled(env);
  const upstreamConfigured = parseUpstreamOrigin(env.UPSTREAM_ORIGIN) !== null;

  if ((path === "/_evonet_sec" || path === "/_evonet_sec/") && (method === "GET" || method === "HEAD")) {
    return buildSecurityHubResponse(request, env, url, method, false);
  }

  if ((path === "/_evonet_sec/console" || path === "/_evonet_sec/console/") && (method === "GET" || method === "HEAD")) {
    return buildSecurityHubResponse(request, env, url, method, true);
  }

  if (path === "/_evonet_sec/health" && method === "GET") {
    return jsonResponse({
      ok: true,
      schema: EVONET_SECURITY_SCHEMA,
      service: "evonet-security-edge",
      defense_enabled: defenseEnabled,
      upstream_configured: upstreamConfigured,
    });
  }

  if (path === "/_evonet_sec/public/threat-intel" && method === "GET") {
    const refresh = url.searchParams.get("refresh") === "1";
    const summary = await fetchPublicThreatIntelSummary(
      DEFAULT_PORTAL_THREAT_INTEL_URL,
      fetch,
      refresh,
      env.CLOUDFLARE_RADAR_API_TOKEN
    );
    return jsonResponse(summary as unknown as Record<string, unknown>, 200);
  }

  if (path === "/_evonet_sec/public/releases" && method === "GET") {
    const refresh = url.searchParams.get("refresh") === "1";
    const summary = await fetchPublicDesktopReleases(
      DEFAULT_GITHUB_RELEASES_API_URL,
      fetch,
      refresh
    );
    return jsonResponse(summary as unknown as Record<string, unknown>, 200);
  }

  if (
    path === "/_evonet_sec/admin/status" ||
    path === "/_evonet_sec/admin/policy" ||
    path === "/_evonet_sec/admin/reset-actor"
  ) {
    if (!(await isAuthorizedAdmin(request, env))) {
      return jsonResponse(
        {
          schema: EVONET_SECURITY_SCHEMA,
          error: "unauthorized",
          detail: "Valid X-EvoNet-Security-Token or Bearer token required.",
        },
        401
      );
    }

    if (path === "/_evonet_sec/admin/status" && method === "GET") {
      const policy = await loadDefensePolicy(env, true);
      const actorHashParam = (url.searchParams.get("actor_hash") || "").trim().toLowerCase();
      let actor: ActorDefenseSnapshot | undefined;
      if (actorHashParam) {
        if (!ACTOR_HASH_REGEX.test(actorHashParam)) {
          return jsonResponse(
            {
              schema: EVONET_SECURITY_SCHEMA,
              error: "invalid_actor_hash",
              detail: "Query parameter 'actor_hash' must match ^[a-f0-9_-]{8,128}$.",
            },
            400
          );
        }
        const actorStub = env.AGENT_DEFENSE_DO.getByName(`actor:${actorHashParam}`);
        actor = await actorStub.inspectActor(actorHashParam, Date.now(), policy);
      }

      const payload: Record<string, unknown> = {
        ok: true,
        schema: EVONET_SECURITY_SCHEMA,
        service: "evonet-security-edge",
        defense_enabled: defenseEnabled && policy.enabled,
        upstream_configured: upstreamConfigured,
        policy,
      };
      if (actor !== undefined) {
        payload.actor = actor;
      }
      return jsonResponse(payload, 200);
    }

    if (path === "/_evonet_sec/admin/policy" && method === "PUT") {
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return jsonResponse(
          { schema: EVONET_SECURITY_SCHEMA, error: "invalid_json", detail: "Malformed JSON policy body." },
          400
        );
      }
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        return jsonResponse(
          { schema: EVONET_SECURITY_SCHEMA, error: "invalid_policy", detail: "Policy body must be a JSON object." },
          400
        );
      }
      const policyStub = env.AGENT_DEFENSE_DO.getByName("policy:global");
      const updated = await policyStub.setPolicy(body as Partial<DefensePolicyV1>);
      invalidateDefensePolicyCache();
      return jsonResponse({
        ok: true,
        schema: EVONET_SECURITY_SCHEMA,
        policy: updated,
      });
    }

    if (path === "/_evonet_sec/admin/reset-actor" && method === "POST") {
      let actorHash = (url.searchParams.get("actor_hash") || "").trim().toLowerCase();
      if (!actorHash) {
        try {
          const parsed = (await request.json()) as Record<string, unknown>;
          if (parsed && typeof parsed === "object" && typeof parsed.actor_hash === "string") {
            actorHash = parsed.actor_hash.trim().toLowerCase();
          }
        } catch {
          actorHash = "";
        }
      }
      if (!actorHash || !ACTOR_HASH_REGEX.test(actorHash)) {
        return jsonResponse(
          {
            schema: EVONET_SECURITY_SCHEMA,
            error: "invalid_actor_hash",
            detail: "Missing or invalid 'actor_hash'.",
          },
          400
        );
      }

      const actorStub = env.AGENT_DEFENSE_DO.getByName(`actor:${actorHash}`);
      const resetRes = await actorStub.resetActor(actorHash);

      const policyStub = env.AGENT_DEFENSE_DO.getByName("policy:global");
      const currentPolicy = await policyStub.getPolicy();
      if (currentPolicy.blocked_actor_hashes.includes(actorHash)) {
        await policyStub.setPolicy({
          blocked_actor_hashes: currentPolicy.blocked_actor_hashes.filter((h) => h !== actorHash),
        });
        invalidateDefensePolicyCache();
      }

      return jsonResponse({
        ok: true,
        schema: EVONET_SECURITY_SCHEMA,
        ...resetRes,
      });
    }

    return jsonResponse(
      { schema: EVONET_SECURITY_SCHEMA, error: "method_not_allowed" },
      405
    );
  }

  return jsonResponse(
    { schema: EVONET_SECURITY_SCHEMA, error: "not_found", detail: "Control plane endpoint not found." },
    404
  );
}

/**
 * Full Edge Anti-Agent Defense + Upstream Reverse Proxy Handler.
 */
export async function handleEdgeReverseProxy(
  request: Request,
  env: Env,
  upstreamFetcher: typeof fetch = fetch,
  turnstileFetcher: typeof fetch = fetch
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();

  if (path === "/_evonet_sec" || path.startsWith("/_evonet_sec/")) {
    return handleControlPlane(request, env, url, path, method);
  }

  const nowMs = Date.now();
  const policy = await loadDefensePolicy(env);
  const defenseActive = isAgentDefenseEnvEnabled(env) && policy.enabled && Boolean(env.AGENT_DEFENSE_DO);

  const { actorHash, clientIp } = await computeRequestActorHash(request, env);
  const actorStub = env.AGENT_DEFENSE_DO ? env.AGENT_DEFENSE_DO.getByName(`actor:${actorHash}`) : null;

  let actorSnapshot: ActorDefenseSnapshot | null = null;
  let signalAlreadyRecorded = false;
  let turnstileVerifiedOnRequest = false;
  let pendingDefenseHeader: DefenseAction | null = null;

  if (defenseActive && actorStub) {
    // 1. Canary / Honeypot Trap (403 decoy, NEVER forwarded to upstream)
    if (isCanaryPath(path, policy)) {
      const canaryToken = (await sha256Hex(`canary:${method}:${path}:${actorHash}`)).slice(0, 16);
      const snap = await actorStub.recordSignal({
        actorHash,
        category: "canary_hit",
        riskDelta: 100,
        pathPattern: path,
        evidenceDigest: canaryToken,
        nowMs,
        policy,
      });
      await applyBoundedTarpitDelay(resolveTarpitDelayMs(env, policy));
      return buildCanaryDecoyResponse(path, canaryToken, snap.action);
    }

    // 2. Automated scanner / exploit probe detection (+45 risk)
    const probe = detectAutomatedScannerProbe(request, url);
    if (probe.matched) {
      const probeDigest = (await sha256Hex(`scanner:${probe.reason}:${method}:${path}`)).slice(0, 16);
      const snap = await actorStub.recordSignal({
        actorHash,
        category: "scanner_probe",
        riskDelta: probe.riskDelta,
        pathPattern: path,
        evidenceDigest: probeDigest,
        nowMs,
        policy,
      });
      signalAlreadyRecorded = true;
      actorSnapshot = snap;
      if (snap.action === "block") {
        return jsonResponse(
          {
            schema: EVONET_SECURITY_SCHEMA,
            error: "Blocked by EvoNet Edge Anti-Agent Shield",
            action: "block",
            reason: probe.reason,
          },
          403,
          { "X-EvoNet-Defense-Action": "block" }
        );
      }
      if (snap.action === "tarpit") {
        await applyBoundedTarpitDelay(resolveTarpitDelayMs(env, policy));
        return jsonResponse(
          {
            schema: EVONET_SECURITY_SCHEMA,
            error: "Rate limited by EvoNet Edge Anti-Agent Shield",
            action: "tarpit",
            reason: probe.reason,
          },
          429,
          { "Retry-After": "60", "X-EvoNet-Defense-Action": "tarpit" }
        );
      }
      if (snap.action === "challenge") {
        pendingDefenseHeader = "challenge";
      }
    }

    // 3. Explicit policy blocklist
    if (policy.blocked_actor_hashes.includes(actorHash)) {
      return jsonResponse(
        {
          schema: EVONET_SECURITY_SCHEMA,
          error: "Blocked by EvoNet Edge Anti-Agent Shield",
          action: "block",
          reason: "policy_block",
        },
        403,
        { "X-EvoNet-Defense-Action": "block" }
      );
    }

    // 4. Sharded SQLite per-actor state check
    if (!actorSnapshot) {
      actorSnapshot = await actorStub.inspectActor(actorHash, nowMs, policy);
    }
    if (actorSnapshot.action === "block") {
      return jsonResponse(
        {
          schema: EVONET_SECURITY_SCHEMA,
          error: "Blocked by EvoNet Edge Anti-Agent Shield",
          action: "block",
        },
        403,
        { "X-EvoNet-Defense-Action": "block" }
      );
    }
    if (actorSnapshot.action === "tarpit") {
      await applyBoundedTarpitDelay(resolveTarpitDelayMs(env, policy));
      const persistDigest = (await sha256Hex(`tarpit:${method}:${path}:${nowMs}`)).slice(0, 16);
      await actorStub.recordSignal({
        actorHash,
        category: "recon_burst",
        riskDelta: 25,
        pathPattern: path,
        evidenceDigest: persistDigest,
        nowMs,
        policy,
        is4xxRecon: false,
      });
      return jsonResponse(
        {
          schema: EVONET_SECURITY_SCHEMA,
          error: "Rate limited by EvoNet Edge Anti-Agent Shield",
          action: "tarpit",
        },
        429,
        { "Retry-After": "60", "X-EvoNet-Defense-Action": "tarpit" }
      );
    }
    if (actorSnapshot.action === "challenge") {
      if (isTurnstileConfigured(env)) {
        const routeKey = `${method} ${sanitizePathPattern(path)}`;
        const challengeAction = policy.turnstile_protected_routes[routeKey] || "edge_challenge";
        const bodyToken = await extractTurnstileBodyToken(request);
        const tsRes = await verifyTurnstileIfEnabled(
          request,
          env,
          challengeAction,
          clientIp,
          bodyToken,
          turnstileFetcher
        );
        if (!tsRes.ok) {
          const failDigest = (await sha256Hex(`turnstile_challenge:${path}:${tsRes.reason || "fail"}`)).slice(0, 16);
          await actorStub.recordSignal({
            actorHash,
            category: "turnstile_fail",
            riskDelta: 25,
            pathPattern: path,
            evidenceDigest: failDigest,
            nowMs,
            policy,
          });
          return jsonResponse(
            {
              schema: EVONET_SECURITY_SCHEMA,
              error: "Turnstile verification required",
              action: "challenge",
              reason: tsRes.reason || "turnstile_failed",
            },
            403,
            { "X-EvoNet-Defense-Action": "challenge" }
          );
        }
        turnstileVerifiedOnRequest = true;
      } else {
        pendingDefenseHeader = "challenge";
      }
    }
  }

  // 5. Canonical fail-closed Turnstile verification on protected routes (when TURNSTILE_SECRET is set)
  if (!turnstileVerifiedOnRequest && isTurnstileConfigured(env)) {
    const routeKey = `${method} ${sanitizePathPattern(path)}`;
    const expectedTurnstileAction = policy.turnstile_protected_routes[routeKey];
    if (expectedTurnstileAction) {
      const bodyToken = await extractTurnstileBodyToken(request);
      const tsRes = await verifyTurnstileIfEnabled(
        request,
        env,
        expectedTurnstileAction,
        clientIp,
        bodyToken,
        turnstileFetcher
      );
      if (!tsRes.ok) {
        if (defenseActive && actorStub) {
          const failDigest = (await sha256Hex(`turnstile:${routeKey}:${tsRes.reason || "fail"}`)).slice(0, 16);
          await actorStub.recordSignal({
            actorHash,
            category: "turnstile_fail",
            riskDelta: 25,
            pathPattern: path,
            evidenceDigest: failDigest,
            nowMs,
            policy,
          });
        }
        return jsonResponse(
          {
            schema: EVONET_SECURITY_SCHEMA,
            error: "Turnstile verification failed",
            action: "challenge",
            reason: tsRes.reason || "turnstile_failed",
          },
          403,
          { "X-EvoNet-Defense-Action": "challenge" }
        );
      }
    }
  }

  // 5B. Dedicated EvoNet-Security Web Hub on GET / (when EDGE_UI_HOME !== "false")
  if (
    (path === "/" || path === "/index.html") &&
    (method === "GET" || method === "HEAD") &&
    isEdgeUiHomeEnabled(env)
  ) {
    return buildSecurityHubResponse(request, env, url, method);
  }

  // 6. Validate UPSTREAM_ORIGIN (fail closed 502 if unset or placeholder example.invalid)
  const upstreamOrigin = parseUpstreamOrigin(env.UPSTREAM_ORIGIN);
  if (!upstreamOrigin) {
    return jsonResponse(
      {
        schema: EVONET_SECURITY_SCHEMA,
        error: "upstream_not_configured",
        detail: "UPSTREAM_ORIGIN must be configured to a valid http(s) origin (cannot be empty or example.invalid).",
      },
      502
    );
  }

  // 7. Forward clean request stream to upstream origin
  const targetUrl = new URL(`${url.pathname}${url.search}`, upstreamOrigin);
  const forwardHeaders = buildCleanUpstreamHeaders(request, url);
  const forwardInit: RequestInit = {
    method,
    headers: forwardHeaders,
    redirect: "manual",
  };
  if (method !== "GET" && method !== "HEAD" && request.body !== null) {
    forwardInit.body = request.body;
  }

  let upstreamResp: Response;
  try {
    upstreamResp = await upstreamFetcher(targetUrl.toString(), forwardInit);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    return jsonResponse(
      {
        schema: EVONET_SECURITY_SCHEMA,
        error: "upstream_fetch_failed",
        detail: `Failed to reach upstream origin: ${detail}`,
      },
      502
    );
  }

  // 8. Record post-upstream distinct 401/403/404 recon signals into sharded actor DO
  if (
    defenseActive &&
    actorStub &&
    !signalAlreadyRecorded &&
    (upstreamResp.status === 401 || upstreamResp.status === 403 || upstreamResp.status === 404)
  ) {
    const reconDigest = (await sha256Hex(`recon:${upstreamResp.status}:${method}:${path}`)).slice(0, 16);
    await actorStub.recordSignal({
      actorHash,
      category: "recon_burst",
      riskDelta: 6,
      pathPattern: path,
      evidenceDigest: reconDigest,
      nowMs,
      policy,
      is4xxRecon: true,
    });
  }

  return buildCleanDownstreamResponse(upstreamResp, pendingDefenseHeader);
}
