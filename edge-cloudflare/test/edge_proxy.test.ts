import {
  createExecutionContext,
  evictDurableObject,
  waitOnExecutionContext,
} from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, describe, expect, it, vi } from "vitest";
import worker, { invalidateDefensePolicyCache } from "../src/index";
import { handleEdgeReverseProxy } from "../src/proxy";
import {
  clearPublicFeedCaches,
  fetchPublicDesktopReleases,
  fetchPublicThreatIntelSummary,
} from "../src/public-feeds";
import { EVONET_SECURITY_SCHEMA, type ActorDefenseSnapshot, type DefensePolicyV1 } from "../src/security/contracts";
import { computeRequestActorHash } from "../src/security/policy-cache";
import { verifyTurnstileIfEnabled } from "../src/security/turnstile";

const EDGE_BASE = "https://edge.evonetai.cloud";

async function callWorkerFetch(
  path: string,
  init: RequestInit = {},
  envOverrides: Partial<Env> = {}
): Promise<Response> {
  const ctx = createExecutionContext();
  const req = new Request(`${EDGE_BASE}${path}`, init);
  const res = await worker.fetch(req, { ...env, ...envOverrides } as Env, ctx);
  await waitOnExecutionContext(ctx);
  return res;
}

afterEach(() => {
  vi.restoreAllMocks();
  invalidateDefensePolicyCache();
  clearPublicFeedCaches();
});

describe("EvoNet-Security Standalone Cloudflare Edge Reverse Proxy (Real SQLite AgentDefenseDO)", () => {
  it("1. GET /_evonet_sec/health returns 200 valid evonet-security/v1 telemetry & rejects placeholder example.invalid upstream", async () => {
    const healthRes = await callWorkerFetch("/_evonet_sec/health");
    expect(healthRes.status).toBe(200);
    expect(healthRes.headers.get("X-EvoNet-Edge-Shield")).toBe("v1");
    expect(healthRes.headers.get("Cache-Control")).toBe("no-store");

    const body = await healthRes.json<{
      ok: boolean;
      schema: string;
      service: string;
      defense_enabled: boolean;
      upstream_configured: boolean;
    }>();
    expect(body.ok).toBe(true);
    expect(body.schema).toBe(EVONET_SECURITY_SCHEMA);
    expect(body.service).toBe("evonet-security-edge");
    expect(body.defense_enabled).toBe(true);
    expect(body.upstream_configured).toBe(true);

    // Unset UPSTREAM_ORIGIN (secret not configured yet) reports upstream_configured=false & fails closed with 502
    const unsetHealth = await callWorkerFetch("/_evonet_sec/health", {}, { UPSTREAM_ORIGIN: undefined });
    const unsetJson = await unsetHealth.json<{ upstream_configured: boolean }>();
    expect(unsetJson.upstream_configured).toBe(false);

    const unsetProxyRes = await callWorkerFetch(
      "/api/v1/models",
      { headers: { "CF-Connecting-IP": "198.51.100.4", "User-Agent": "EvoNet-SDK/1.0" } },
      { UPSTREAM_ORIGIN: undefined }
    );
    expect(unsetProxyRes.status).toBe(502);
    const unsetProxyBody = await unsetProxyRes.json<{ schema: string; error: string }>();
    expect(unsetProxyBody.schema).toBe(EVONET_SECURITY_SCHEMA);
    expect(unsetProxyBody.error).toBe("upstream_not_configured");

    // Placeholder UPSTREAM_ORIGIN ("https://example.invalid") reports upstream_configured=false & fails closed with 502
    const unconfiguredHealth = await callWorkerFetch("/_evonet_sec/health", {}, { UPSTREAM_ORIGIN: "https://example.invalid" });
    const unconfJson = await unconfiguredHealth.json<{ upstream_configured: boolean }>();
    expect(unconfJson.upstream_configured).toBe(false);

    const badProxyRes = await callWorkerFetch(
      "/api/v1/models",
      { headers: { "CF-Connecting-IP": "198.51.100.5", "User-Agent": "EvoNet-SDK/1.0" } },
      { UPSTREAM_ORIGIN: "https://example.invalid" }
    );
    expect(badProxyRes.status).toBe(502);
    const badProxyBody = await badProxyRes.json<{ schema: string; error: string }>();
    expect(badProxyBody.schema).toBe(EVONET_SECURITY_SCHEMA);
    expect(badProxyBody.error).toBe("upstream_not_configured");
  });

  it("2. Admin control-plane endpoints fail closed 401 without valid token; authenticated admin inspects/updates policy and resets actors", async () => {
    // Missing token -> 401
    expect((await callWorkerFetch("/_evonet_sec/admin/status")).status).toBe(401);
    expect(
      (
        await callWorkerFetch("/_evonet_sec/admin/policy", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ block_threshold: 95 }),
        })
      ).status
    ).toBe(401);
    expect(
      (
        await callWorkerFetch("/_evonet_sec/admin/reset-actor", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ actor_hash: "a".repeat(64) }),
        })
      ).status
    ).toBe(401);

    // Wrong token -> 401
    expect(
      (
        await callWorkerFetch("/_evonet_sec/admin/status", {
          headers: { "X-EvoNet-Security-Token": "wrong-token" },
        })
      ).status
    ).toBe(401);

    // Unset EVONET_SEC_ADMIN_TOKEN -> fail-closed 401 even when caller sends a header
    expect(
      (
        await callWorkerFetch(
          "/_evonet_sec/admin/status",
          { headers: { "X-EvoNet-Security-Token": "unit-test-edge-admin-token" } },
          { EVONET_SEC_ADMIN_TOKEN: "" }
        )
      ).status
    ).toBe(401);

    const adminHeaders = {
      "X-EvoNet-Security-Token": String(env.EVONET_SEC_ADMIN_TOKEN),
      "Content-Type": "application/json",
    };

    // Authenticated GET status
    const statusRes = await callWorkerFetch("/_evonet_sec/admin/status", { headers: adminHeaders });
    expect(statusRes.status).toBe(200);
    const statusJson = await statusRes.json<{ ok: boolean; schema: string; policy: DefensePolicyV1 }>();
    expect(statusJson.ok).toBe(true);
    expect(statusJson.schema).toBe(EVONET_SECURITY_SCHEMA);
    expect(statusJson.policy.block_threshold).toBe(100);

    // Authenticated PUT policy (also test Bearer header form)
    const updateRes = await callWorkerFetch("/_evonet_sec/admin/policy", {
      method: "PUT",
      headers: {
        Authorization: `Bearer ${env.EVONET_SEC_ADMIN_TOKEN}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        challenge_threshold: 35,
        tarpit_threshold: 65,
        block_threshold: 95,
        rag_injection_action: "block",
      }),
    });
    expect(updateRes.status).toBe(200);
    const updateJson = await updateRes.json<{ ok: boolean; policy: DefensePolicyV1 }>();
    expect(updateJson.ok).toBe(true);
    expect(updateJson.policy.block_threshold).toBe(95);
    expect(updateJson.policy.rag_injection_action).toBe("block");

    // Trap an attacker actor via canary, inspect via admin status, then reset and verify recovery
    const attackerHeaders = {
      "CF-Connecting-IP": "198.51.100.77",
      "User-Agent": "Mozilla/5.0 Chrome/131.0.1",
    };
    const upstreamMock = vi.fn(async () => new Response(JSON.stringify({ ok: true }), { status: 200 }));
    const trapped = await handleEdgeReverseProxy(
      new Request(`${EDGE_BASE}/.env`, { headers: attackerHeaders }),
      env,
      upstreamMock
    );
    expect(trapped.status).toBe(403);
    expect(upstreamMock).toHaveBeenCalledTimes(0);

    const { actorHash } = await computeRequestActorHash(
      new Request(`${EDGE_BASE}/api/v1/models`, { headers: attackerHeaders }),
      env
    );
    const actorStatusRes = await callWorkerFetch(`/_evonet_sec/admin/status?actor_hash=${actorHash}`, {
      headers: adminHeaders,
    });
    expect(actorStatusRes.status).toBe(200);
    const actorStatusJson = await actorStatusRes.json<{ actor: ActorDefenseSnapshot }>();
    expect(actorStatusJson.actor.action).toBe("block");
    expect(actorStatusJson.actor.canary_hits).toBe(1);

    // Reset actor
    const resetRes = await callWorkerFetch("/_evonet_sec/admin/reset-actor", {
      method: "POST",
      headers: adminHeaders,
      body: JSON.stringify({ actor_hash: actorHash }),
    });
    expect(resetRes.status).toBe(200);
    const resetJson = await resetRes.json<{ ok: boolean; reset: boolean; actor_hash: string }>();
    expect(resetJson.ok).toBe(true);
    expect(resetJson.reset).toBe(true);
    expect(resetJson.actor_hash).toBe(actorHash);

    // Actor can now reach upstream cleanly
    const recovered = await handleEdgeReverseProxy(
      new Request(`${EDGE_BASE}/api/v1/models`, { headers: attackerHeaders }),
      env,
      upstreamMock
    );
    expect(recovered.status).toBe(200);
    expect(upstreamMock).toHaveBeenCalledTimes(1);
  });

  it("3. Canary /.env trapped at Edge (403 + X-EvoNet-Canary-Id, upstream called 0 times) while clean actor proxies 200 with X-EvoNet-Edge-Shield: v1", async () => {
    const attackerHeaders = {
      "CF-Connecting-IP": "198.51.100.11",
      "User-Agent": "Mozilla/5.0 Chrome/131.0.200",
    };
    const cleanHeaders = {
      "CF-Connecting-IP": "198.51.100.88",
      "User-Agent": "Mozilla/5.0 Chrome/131.0.200",
    };

    const capturedUpstreamRequests: Array<{ url: string; headers: Headers }> = [];
    const upstreamFetcher: typeof fetch = vi.fn(async (input, init) => {
      const reqUrl = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      capturedUpstreamRequests.push({ url: reqUrl, headers: new Headers(init?.headers) });
      return new Response(JSON.stringify({ upstream: "ok", path: new URL(reqUrl).pathname }), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          Connection: "keep-alive",
          "X-Upstream-Trace": "edge-test-ok",
        },
      });
    });

    // Attacker hits /.env canary -> 403 decoy, upstream NEVER called
    const canaryRes = await handleEdgeReverseProxy(
      new Request(`${EDGE_BASE}/.env`, { headers: attackerHeaders }),
      env,
      upstreamFetcher
    );
    expect(canaryRes.status).toBe(403);
    expect(canaryRes.headers.get("X-EvoNet-Canary-Id")).toMatch(/^[a-f0-9]{16}$/);
    expect(canaryRes.headers.get("X-EvoNet-Defense-Action")).toBe("block");
    expect(canaryRes.headers.get("X-EvoNet-Edge-Shield")).toBe("v1");
    expect(upstreamFetcher).toHaveBeenCalledTimes(0);

    const canaryText = await canaryRes.text();
    expect(canaryText).not.toContain("198.51.100.11");
    expect(canaryText).not.toContain(String(env.EVONET_SEC_ADMIN_TOKEN));

    // Evict sharded actor DO from memory to prove SQLite durability
    const { actorHash } = await computeRequestActorHash(
      new Request(`${EDGE_BASE}/api/v1/chat`, { headers: attackerHeaders }),
      env
    );
    const actorStub = env.AGENT_DEFENSE_DO.getByName(`actor:${actorHash}`);
    await evictDurableObject(actorStub);

    // Attacker follow-up request blocked 403 at Edge, upstream STILL 0 calls
    const followUp = await handleEdgeReverseProxy(
      new Request(`${EDGE_BASE}/api/v1/chat`, { headers: attackerHeaders }),
      env,
      upstreamFetcher
    );
    expect(followUp.status).toBe(403);
    expect(followUp.headers.get("X-EvoNet-Defense-Action")).toBe("block");
    expect(upstreamFetcher).toHaveBeenCalledTimes(0);

    // Clean actor proxied cleanly to UPSTREAM_ORIGIN with hop-by-hop headers stripped & X-EvoNet-Edge-Shield: v1
    const cleanRes = await handleEdgeReverseProxy(
      new Request(`${EDGE_BASE}/api/v1/chat?model=evonet-8b`, {
        method: "POST",
        headers: {
          ...cleanHeaders,
          "Content-Type": "application/json",
          Connection: "keep-alive, x-custom-hop",
          "x-custom-hop": "should-be-stripped",
        },
        body: JSON.stringify({ prompt: "Xin chao EvoNet!" }),
      }),
      env,
      upstreamFetcher
    );
    expect(cleanRes.status).toBe(200);
    expect(cleanRes.headers.get("X-EvoNet-Edge-Shield")).toBe("v1");
    expect(cleanRes.headers.get("X-Upstream-Trace")).toBe("edge-test-ok");
    expect(cleanRes.headers.get("Connection")).toBeNull();

    const cleanBody = await cleanRes.json<{ upstream: string; path: string }>();
    expect(cleanBody).toEqual({ upstream: "ok", path: "/api/v1/chat" });

    expect(upstreamFetcher).toHaveBeenCalledTimes(1);
    expect(capturedUpstreamRequests[0].url).toBe("https://upstream.evonet.test/api/v1/chat?model=evonet-8b");
    expect(capturedUpstreamRequests[0].headers.get("X-EvoNet-Edge-Shield")).toBe("v1");
    expect(capturedUpstreamRequests[0].headers.get("x-custom-hop")).toBeNull();
    expect(capturedUpstreamRequests[0].headers.get("Connection")).toBeNull();
  });

  it("4. 10-path distinct 404 recon burst escalates to tarpit (429) and block (403) across real SQLite DO state", async () => {
    const reconHeaders = {
      "CF-Connecting-IP": "198.51.100.42",
      "User-Agent": "Mozilla/5.0 Chrome/131.0.10",
    };

    const upstream404Fetcher: typeof fetch = vi.fn(async () => {
      return new Response(JSON.stringify({ detail: "not found" }), {
        status: 404,
        headers: { "Content-Type": "application/json" },
      });
    });

    const statuses: number[] = [];
    const actions: Array<string | null> = [];
    for (let i = 0; i < 10; i++) {
      const res = await handleEdgeReverseProxy(
        new Request(`${EDGE_BASE}/api/v1/hidden-probe-${i}`, { headers: reconHeaders }),
        env,
        upstream404Fetcher
      );
      statuses.push(res.status);
      actions.push(res.headers.get("X-EvoNet-Defense-Action"));
    }

    // Requests 1..7 -> 404 (risk 6..42 -> enters challenge on #8)
    expect(statuses.slice(0, 7)).toEqual([404, 404, 404, 404, 404, 404, 404]);
    // Request 8 -> 404 with challenge header; crosses recon_distinct_4xx_threshold=8 -> tarpit!
    expect(statuses[7]).toBe(404);
    expect(actions[7]).toBe("challenge");
    // Request 9 -> tarpit (429) without calling upstream, escalates persistent offender -> block!
    expect(statuses[8]).toBe(429);
    expect(actions[8]).toBe("tarpit");
    // Request 10 -> hard block (403) without calling upstream!
    expect(statuses[9]).toBe(403);
    expect(actions[9]).toBe("block");

    // Upstream was ONLY reached for the first 8 requests; requests 9 and 10 were stopped at Edge
    expect(upstream404Fetcher).toHaveBeenCalledTimes(8);
  });

  it("5. Turnstile canonical fail-closed check rejects missing/wrong action/wrong hostname and passes valid verification", async () => {
    const tsEnv: Env = {
      ...env,
      TURNSTILE_SECRET: "1x0000000000000000000000000000000AA",
      TURNSTILE_HOSTNAMES: "edge.evonetai.cloud,api.evonetai.cloud",
    };

    // 5a. Missing token -> fail closed
    const missingRes = await verifyTurnstileIfEnabled(
      new Request(`${EDGE_BASE}/api/login`, { method: "POST" }),
      tsEnv,
      "login",
      "198.51.100.60"
    );
    expect(missingRes.ok).toBe(false);
    expect(missingRes.enforced).toBe(true);
    expect(missingRes.reason).toBe("turnstile_token_missing_or_invalid");

    // 5b. Unconfigured TURNSTILE_HOSTNAMES -> fail closed
    const noHostRes = await verifyTurnstileIfEnabled(
      new Request(`${EDGE_BASE}/api/login`, {
        method: "POST",
        headers: { "cf-turnstile-response": "tok-abc" },
      }),
      { ...tsEnv, TURNSTILE_HOSTNAMES: "" },
      "login",
      "198.51.100.60"
    );
    expect(noHostRes.ok).toBe(false);
    expect(noHostRes.reason).toBe("turnstile_hostnames_unconfigured");

    // 5c. Wrong action returned by siteverify -> fail closed
    const wrongActionFetcher: typeof fetch = vi.fn(async () =>
      new Response(
        JSON.stringify({ success: true, action: "wrong_action", hostname: "edge.evonetai.cloud" }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    );
    const wrongActionRes = await verifyTurnstileIfEnabled(
      new Request(`${EDGE_BASE}/api/login`, {
        method: "POST",
        headers: { "cf-turnstile-response": "tok-wrong-action" },
      }),
      tsEnv,
      "login",
      "198.51.100.60",
      undefined,
      wrongActionFetcher
    );
    expect(wrongActionRes.ok).toBe(false);
    expect(wrongActionRes.reason).toBe("turnstile_action_mismatch");

    // 5d. Wrong hostname returned by siteverify -> fail closed
    const wrongHostFetcher: typeof fetch = vi.fn(async () =>
      new Response(
        JSON.stringify({ success: true, action: "login", hostname: "evil.attacker.invalid" }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    );
    const wrongHostRes = await verifyTurnstileIfEnabled(
      new Request(`${EDGE_BASE}/api/login`, {
        method: "POST",
        headers: { "cf-turnstile-response": "tok-wrong-host" },
      }),
      tsEnv,
      "login",
      "198.51.100.60",
      undefined,
      wrongHostFetcher
    );
    expect(wrongHostRes.ok).toBe(false);
    expect(wrongHostRes.reason).toBe("turnstile_hostname_mismatch");

    // 5e. End-to-end proxy enforcement on protected route POST /api/login
    const upstreamMock = vi.fn(async () => new Response(JSON.stringify({ logged_in: true }), { status: 200 }));
    const validTsFetcher: typeof fetch = vi.fn(async () =>
      new Response(
        JSON.stringify({ success: true, action: "login", hostname: "edge.evonetai.cloud" }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      )
    );

    // Rejected without token (upstream NOT called)
    const blockedLogin = await handleEdgeReverseProxy(
      new Request(`${EDGE_BASE}/api/login`, {
        method: "POST",
        headers: {
          "CF-Connecting-IP": "198.51.100.61",
          "User-Agent": "Mozilla/5.0 Chrome/131.0.1",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ email: "user@example.com" }),
      }),
      tsEnv,
      upstreamMock,
      validTsFetcher
    );
    expect(blockedLogin.status).toBe(403);
    expect(blockedLogin.headers.get("X-EvoNet-Defense-Action")).toBe("challenge");
    expect(upstreamMock).toHaveBeenCalledTimes(0);

    // Passes with valid Turnstile token (upstream called cleanly)
    const allowedLogin = await handleEdgeReverseProxy(
      new Request(`${EDGE_BASE}/api/login`, {
        method: "POST",
        headers: {
          "CF-Connecting-IP": "198.51.100.62",
          "User-Agent": "Mozilla/5.0 Chrome/131.0.1",
          "Content-Type": "application/json",
          "cf-turnstile-response": "valid-turnstile-token",
        },
        body: JSON.stringify({ email: "user@example.com" }),
      }),
      tsEnv,
      upstreamMock,
      validTsFetcher
    );
    expect(allowedLogin.status).toBe(200);
    expect(upstreamMock).toHaveBeenCalledTimes(1);
    expect(validTsFetcher).toHaveBeenCalledTimes(1);
  });

  it("6. GET / and GET /_evonet_sec serve CSP-nonced EvoNet-Security Web Hub by default; EDGE_UI_HOME=false proxies / to upstream", async () => {
    const upstreamFetcher: typeof fetch = vi.fn(async (input: RequestInfo | URL) => {
      return new Response(JSON.stringify({ upstream_home: true, url: String(input) }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    // Default (EDGE_UI_HOME="true"): GET / renders EvoNet-Security Edge Shield UI without touching upstream
    const homeRes = await handleEdgeReverseProxy(
      new Request(`${EDGE_BASE}/`, {
        headers: { "CF-Connecting-IP": "198.51.100.88", "User-Agent": "Mozilla/5.0 Chrome/131.0" },
      }),
      env,
      upstreamFetcher
    );
    expect(homeRes.status).toBe(200);
    expect(homeRes.headers.get("Content-Type")).toContain("text/html");
    expect(homeRes.headers.get("X-EvoNet-Edge-Shield")).toBe("v1");
    expect(homeRes.headers.get("X-Frame-Options")).toBe("DENY");
    expect(homeRes.headers.get("Content-Security-Policy")).toMatch(/script-src 'nonce-[A-Za-z0-9_-]+'/);
    expect(upstreamFetcher).toHaveBeenCalledTimes(0);

    const homeHtml = await homeRes.text();
    expect(homeHtml).toContain("EvoNet-Security");
    expect(homeHtml).toContain("Tải Security cho Desktop");
    expect(homeHtml).toContain('id="sandbox"');
    expect(homeHtml).toContain('id="mcp-auditor"');
    expect(homeHtml).toContain('id="threat-radar"');
    expect(homeHtml).toContain('id="downloads"');
    expect(homeHtml).toContain('id="pricing"');
    expect(homeHtml).toContain("Sẵn sàng kiểm toán");
    expect(homeHtml).toContain("KHÔNG tự quét file trên máy bạn");
    expect(homeHtml).toContain("KHÔNG phải lỗ hổng quét từ máy của bạn");
    expect(homeHtml).toContain("/_evonet_sec/public/threat-intel");
    expect(homeHtml).toContain("/_evonet_sec/public/releases");
    expect(homeHtml).toContain("/_evonet_sec/health");
    expect(homeHtml).not.toContain("ACTIVE 24/7");
    expect(homeHtml).not.toContain("Turnstile Optional");
    expect(homeHtml).not.toContain("EVONET_SEC_ADMIN_TOKEN");
    expect(homeHtml).not.toContain('id="admin-token"');
    expect(homeHtml).not.toContain('id="btn-reset"');
    expect(homeHtml).not.toContain(String(env.EVONET_SEC_ADMIN_TOKEN));
    expect(homeHtml).not.toContain("upstream.evonet.test");

    // Dedicated unlisted Admin SOC Console lives strictly at GET /_evonet_sec/console
    const consoleRes = await handleEdgeReverseProxy(
      new Request(`${EDGE_BASE}/_evonet_sec/console`, {
        headers: { "CF-Connecting-IP": "198.51.100.88", "User-Agent": "Mozilla/5.0 Chrome/131.0" },
      }),
      env,
      upstreamFetcher
    );
    expect(consoleRes.status).toBe(200);
    expect(consoleRes.headers.get("Content-Type")).toContain("text/html");
    const consoleHtml = await consoleRes.text();
    expect(consoleHtml).toContain("SOC Admin Console");
    expect(consoleHtml).not.toContain(String(env.EVONET_SEC_ADMIN_TOKEN));
    expect(upstreamFetcher).toHaveBeenCalledTimes(0);

    // GET /_evonet_sec ALWAYS serves the Security Hub even when EDGE_UI_HOME="false"
    const hubRes = await handleEdgeReverseProxy(
      new Request(`${EDGE_BASE}/_evonet_sec`, {
        headers: { "CF-Connecting-IP": "198.51.100.88", "User-Agent": "Mozilla/5.0 Chrome/131.0" },
      }),
      { ...env, EDGE_UI_HOME: "false" } as Env,
      upstreamFetcher
    );
    expect(hubRes.status).toBe(200);
    expect(hubRes.headers.get("Content-Type")).toContain("text/html");
    expect(upstreamFetcher).toHaveBeenCalledTimes(0);

    // Pure Reverse Proxy mode (EDGE_UI_HOME="false"): GET / forwards transparently to UPSTREAM_ORIGIN
    const proxiedHome = await handleEdgeReverseProxy(
      new Request(`${EDGE_BASE}/`, {
        headers: { "CF-Connecting-IP": "198.51.100.88", "User-Agent": "Mozilla/5.0 Chrome/131.0" },
      }),
      { ...env, EDGE_UI_HOME: "false" } as Env,
      upstreamFetcher
    );
    expect(proxiedHome.status).toBe(200);
    expect(upstreamFetcher).toHaveBeenCalledTimes(1);
    const proxiedBody = await proxiedHome.json<{ upstream_home: boolean }>();
    expect(proxiedBody.upstream_home).toBe(true);
  });

  it("7. Public Threat Intel & GitHub Releases edge aggregators return structured cached summaries and fail-safe fallbacks", async () => {
    const mockPortalFetch: typeof fetch = vi.fn(async () => {
      return new Response(
        JSON.stringify({
          schema: EVONET_SECURITY_SCHEMA,
          scheme: "pqc-hybrid-v4",
          kid: "k-portal-2026",
          algorithms: ["Ed25519", "ML-DSA-65"],
          payload: {
            source_mode: "cloudflare_radar_live",
            snapshot_id: "ti-edge-test-001",
            generated_at_utc: "2026-12-28T10:00:00Z",
            expires_at_utc: "2026-12-29T10:00:00Z",
            radar_cves: [
              {
                cve_id: "CVE-2024-21626",
                description: "runc escape",
                cvss: 8.6,
                epss: 0.892,
                kev: true,
                cwe: ["CWE-668"],
                affected_products: ["runc"],
              },
            ],
            l7_attack_trends: {
              top_mitigation_product: "WAF",
              mitigation_product_shares: { WAF: 60.5, DDoS: 39.5 },
            },
            ai_bot_trends: {
              top_user_agents: { GPTBot: 41.2, ClaudeBot: 29.8 },
            },
          },
          signature: { ed25519_sig: "ab".repeat(64), mldsa65_sig: "AAAA" },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    });

    const ti = await fetchPublicThreatIntelSummary("https://portal.test/latest.json", mockPortalFetch, true);
    expect(ti.ok).toBe(true);
    expect(ti.pqc_signed).toBe(true);
    expect(ti.source_mode).toBe("cloudflare_radar_live");
    expect(ti.kev_count).toBe(1);
    expect(ti.radar_cves[0].cve_id).toBe("CVE-2024-21626");
    expect(ti.l7_shares.WAF).toBe(60.5);
    expect(ti.ai_bot_top_agents.GPTBot).toBe(41.2);

    // Cached second call does not re-fetch upstream
    await fetchPublicThreatIntelSummary("https://portal.test/latest.json", mockPortalFetch, false);
    expect(mockPortalFetch).toHaveBeenCalledTimes(1);

    // Direct Cloudflare Radar API v4 live feed when Portal is 404 & CLOUDFLARE_RADAR_API_TOKEN is set
    const mockRadarFetch: typeof fetch = vi.fn(async (input) => {
      const u = String(input);
      if (u.includes("portal.test")) return new Response("not found", { status: 404 });
      if (u.includes("/radar/cves")) {
        return new Response(
          JSON.stringify({
            success: true,
            result: {
              cves: [
                {
                  id: "CVE-2026-99901",
                  description: "AI Gateway critical RCE",
                  cvss: { score: 9.8 },
                  epss: { score: 0.91 },
                  kev: { inKev: true, dateAdded: "2026-12-26" },
                  affected: [{ product: "gateway-runtime" }],
                },
              ],
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (u.includes("/attacks/layer7")) {
        return new Response(
          JSON.stringify({ success: true, result: { summary_0: { WAF: "62.4", DDoS: "37.6" } } }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (u.includes("/ai/bots")) {
        return new Response(
          JSON.stringify({ success: true, result: { summary_0: { GPTBot: "44.1", ClaudeBot: "28.9" } } }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response("not found", { status: 404 });
    });
    const radarTi = await fetchPublicThreatIntelSummary(
      "https://portal.test/latest.json",
      mockRadarFetch,
      true,
      "cf-radar-unit-test-token"
    );
    expect(radarTi.ok).toBe(true);
    expect(radarTi.source_mode).toBe("cloudflare_radar_live");
    expect(radarTi.radar_cves[0].cve_id).toBe("CVE-2026-99901");
    expect(radarTi.radar_cves[0].date_added).toBe("2026-12-26");
    expect(radarTi.l7_is_live).toBe(true);
    expect(radarTi.l7_shares.WAF).toBe(62.4);
    expect(radarTi.ai_bots_is_live).toBe(true);
    expect(radarTi.ai_bot_top_agents.GPTBot).toBe(44.1);

    // Official CISA KEV live catalog + FIRST.org EPSS fallback when Portal 404 & no Radar token
    const mockCisaFetch: typeof fetch = vi.fn(async (input) => {
      const u = String(input);
      if (u.includes("portal.test")) return new Response("not found", { status: 404 });
      if (u.includes("known_exploited_vulnerabilities.json")) {
        return new Response(
          JSON.stringify({
            catalogVersion: "2026.12.23",
            dateReleased: "2026-12-23T17:48:01Z",
            vulnerabilities: [
              {
                cveID: "CVE-2023-44487",
                vendorProject: "IETF",
                product: "HTTP/2",
                dateAdded: "2023-10-10",
                shortDescription: "Older HTTP/2 KEV",
                cwes: ["CWE-400"],
              },
              {
                cveID: "CVE-2026-156442",
                vendorProject: "Quantum",
                product: "CatDV",
                dateAdded: "2026-12-23",
                shortDescription: "Newest 2026 CISA KEV SQL injection",
                cwes: ["CWE-89"],
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      if (u.includes("api.first.org/data/v1/epss")) {
        return new Response(
          JSON.stringify({
            status: "OK",
            data: [{ cve: "CVE-2026-156442", epss: "0.7842" }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } }
        );
      }
      return new Response("not found", { status: 404 });
    });
    const cisaTi = await fetchPublicThreatIntelSummary("https://portal.test/latest.json", mockCisaFetch, true);
    expect(cisaTi.ok).toBe(true);
    expect(cisaTi.source_mode).toBe("cisa_kev_live");
    expect(cisaTi.catalog_version).toBe("2026.12.23");
    expect(cisaTi.kev_count).toBe(2);
    // Must sort newest dateAdded (2026-12-23) FIRST!
    expect(cisaTi.radar_cves[0].cve_id).toBe("CVE-2026-156442");
    expect(cisaTi.radar_cves[0].date_added).toBe("2026-12-23");
    expect(cisaTi.radar_cves[0].epss).toBe(0.7842);
    expect(cisaTi.l7_is_live).toBe(false);

    // Fallback on upstream error stays 200 ok with safe baseline CVEs
    const failingFetch: typeof fetch = vi.fn(async () => new Response("error", { status: 503 }));
    const fallbackTi = await fetchPublicThreatIntelSummary("https://portal.test/latest.json", failingFetch, true);
    expect(fallbackTi.ok).toBe(true);
    expect(fallbackTi.source_mode).toBe("edge_fallback");
    expect(fallbackTi.radar_cves.length).toBeGreaterThanOrEqual(2);

    // GitHub releases aggregator classifies Windows/macOS/Linux installers & checksums
    const mockGhFetch: typeof fetch = vi.fn(async () => {
      return new Response(
        JSON.stringify({
          tag_name: "desktop-v0.1.0",
          name: "EvoNet Security Desktop v0.1.0",
          published_at: "2026-12-28T12:00:00Z",
          html_url: "https://github.com/phonghhd/EvoNet-Security/releases/tag/desktop-v0.1.0",
          assets: [
            { name: "EvoNet_Security_0.1.0_x64.msi", size: 8400000, browser_download_url: "https://github.com/phonghhd/EvoNet-Security/releases/download/desktop-v0.1.0/win.msi" },
            { name: "EvoNet_Security_0.1.0_aarch64.dmg", size: 9100000, browser_download_url: "https://github.com/phonghhd/EvoNet-Security/releases/download/desktop-v0.1.0/mac.dmg" },
            { name: "EvoNet_Security_0.1.0_amd64.deb", size: 4582490, browser_download_url: "https://github.com/phonghhd/EvoNet-Security/releases/download/desktop-v0.1.0/linux.deb" },
            { name: "SHA256SUMS.txt", size: 512, browser_download_url: "https://github.com/phonghhd/EvoNet-Security/releases/download/desktop-v0.1.0/SHA256SUMS.txt" },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    });

    const rel = await fetchPublicDesktopReleases("https://api.github.com/repos/test/releases/latest", mockGhFetch, true);
    expect(rel.ok).toBe(true);
    expect(rel.has_release).toBe(true);
    expect(rel.tag_name).toBe("desktop-v0.1.0");
    expect(rel.assets.map((a) => a.platform)).toEqual(["windows", "macos", "linux_deb", "checksums"]);

    // 403 GitHub API rate-limit falls back cleanly to releases/latest redirect + expanded_assets HTML
    const rateLimitedGh: typeof fetch = vi.fn(async (input) => {
      const u = String(input);
      if (u.includes("api.github.com")) return new Response("rate limited", { status: 403 });
      if (u.endsWith("/releases/latest")) {
        return new Response(null, {
          status: 302,
          headers: { Location: "https://github.com/phonghhd/EvoNet-Security/releases/tag/desktop-v0.1.0" },
        });
      }
      if (u.includes("/releases/expanded_assets/desktop-v0.1.0")) {
        return new Response(
          '<a href="/phonghhd/EvoNet-Security/releases/download/desktop-v0.1.0/EvoNet.Security_0.1.0_amd64.deb">deb</a>' +
            '<a href="/phonghhd/EvoNet-Security/releases/download/desktop-v0.1.0/linuxdeploy-x86_64.AppImage">skip</a>' +
            '<a href="/phonghhd/EvoNet-Security/releases/download/desktop-v0.1.0/EvoNet.Security_0.1.0_x64_en-US.msi">msi</a>',
          { status: 200, headers: { "Content-Type": "text/html" } }
        );
      }
      return new Response("not found", { status: 404 });
    });
    const htmlRel = await fetchPublicDesktopReleases(
      "https://api.github.com/repos/phonghhd/EvoNet-Security/releases/latest",
      rateLimitedGh,
      true
    );
    expect(htmlRel.ok).toBe(true);
    expect(htmlRel.has_release).toBe(true);
    expect(htmlRel.tag_name).toBe("desktop-v0.1.0");
    expect(htmlRel.assets.map((a) => a.platform)).toEqual(["linux_deb", "other", "windows"]);

    // 404 before first release returns clean has_release=false
    const notFoundGh: typeof fetch = vi.fn(async () => new Response("not found", { status: 404 }));
    const emptyRel = await fetchPublicDesktopReleases("https://api.github.com/repos/test/releases/latest", notFoundGh, true);
    expect(emptyRel.ok).toBe(true);
    expect(emptyRel.has_release).toBe(false);
    expect(emptyRel.assets).toEqual([]);
  });
});
