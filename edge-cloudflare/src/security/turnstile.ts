/**
 * Canonical Fail-Closed Cloudflare Turnstile Server-Side Siteverify.
 *
 * Security invariants:
 * - Inactive (`enforced: false`) ONLY when `env.TURNSTILE_SECRET` is unset/empty.
 * - When `env.TURNSTILE_SECRET` IS set:
 *   - Requires non-empty `env.TURNSTILE_HOSTNAMES` allowlist (fail-closed if missing!).
 *   - Calls `https://challenges.cloudflare.com/turnstile/v0/siteverify` with `AbortSignal.timeout(10_000)`.
 *   - Fail-closed on network errors, timeouts, non-2xx HTTP status, or malformed JSON.
 *   - Verifies ALL THREE: `result.success === true`, `result.action === expectedAction`,
 *     AND `expectedHostnames.has(result.hostname)`.
 */
import { DEFAULT_TURNSTILE_PROTECTED_ROUTES } from "./contracts";

export { DEFAULT_TURNSTILE_PROTECTED_ROUTES };

export const TURNSTILE_SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const TURNSTILE_ACTION_REGEX = /^[A-Za-z0-9_-]{1,32}$/;

export interface TurnstileVerificationResult {
  ok: boolean;
  enforced: boolean;
  reason?: string;
  hostname?: string;
  action?: string;
  error_codes?: string[];
}

export function isTurnstileConfigured(env: Env): boolean {
  return Boolean(String(env.TURNSTILE_SECRET || "").trim());
}

export async function extractTurnstileBodyToken(request: Request): Promise<string | undefined> {
  const headerToken = (request.headers.get("cf-turnstile-response") || "").trim();
  if (headerToken) {
    return headerToken;
  }
  const contentType = (request.headers.get("Content-Type") || "").toLowerCase();
  if (contentType.includes("application/json")) {
    try {
      const cloned = request.clone();
      const body = (await cloned.json()) as Record<string, unknown>;
      if (body && typeof body === "object") {
        const candidate =
          body.turnstile_token ?? body.cf_turnstile_response ?? body["cf-turnstile-response"];
        if (typeof candidate === "string" && candidate.trim()) {
          return candidate.trim();
        }
      }
    } catch {
      return undefined;
    }
  } else if (contentType.includes("application/x-www-form-urlencoded")) {
    try {
      const cloned = request.clone();
      const params = new URLSearchParams(await cloned.text());
      const candidate =
        params.get("cf-turnstile-response") ||
        params.get("cf_turnstile_response") ||
        params.get("turnstile_token");
      if (candidate && candidate.trim()) {
        return candidate.trim();
      }
    } catch {
      return undefined;
    }
  }
  return undefined;
}

export async function verifyTurnstileIfEnabled(
  request: Request,
  env: Env,
  expectedAction: string,
  clientIp: string,
  bodyToken?: string,
  fetcher: typeof fetch = fetch
): Promise<TurnstileVerificationResult> {
  const secret = String(env.TURNSTILE_SECRET || "").trim();
  if (!secret) {
    return { ok: true, enforced: false };
  }

  const expectedHostnames = new Set(
    String(env.TURNSTILE_HOSTNAMES || "")
      .split(",")
      .map((hostname) => hostname.trim().toLowerCase())
      .filter(Boolean)
  );
  if (expectedHostnames.size === 0) {
    return { ok: false, enforced: true, reason: "turnstile_hostnames_unconfigured" };
  }

  if (!expectedAction || !TURNSTILE_ACTION_REGEX.test(expectedAction)) {
    return { ok: false, enforced: true, reason: "turnstile_invalid_expected_action" };
  }

  const headerToken = (request.headers.get("cf-turnstile-response") || "").trim();
  const token = headerToken || (typeof bodyToken === "string" ? bodyToken.trim() : "");
  if (typeof token !== "string" || token.length < 1 || token.length > 2048) {
    return { ok: false, enforced: true, reason: "turnstile_token_missing_or_invalid" };
  }

  const form = new URLSearchParams({
    secret,
    response: token,
  });
  const cleanIp = String(clientIp || "").trim();
  if (cleanIp && cleanIp !== "local" && cleanIp !== "unknown") {
    form.set("remoteip", cleanIp);
  }

  let data: Record<string, unknown>;
  try {
    const resp = await fetcher(TURNSTILE_SITEVERIFY_URL, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      signal: AbortSignal.timeout(10_000),
      body: form,
    });
    if (!resp.ok) {
      return { ok: false, enforced: true, reason: `siteverify_http_${resp.status}` };
    }
    const parsed = await resp.json();
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, enforced: true, reason: "siteverify_invalid_json" };
    }
    data = parsed as Record<string, unknown>;
  } catch {
    return { ok: false, enforced: true, reason: "siteverify_network_or_parse_error" };
  }

  const success = data.success === true;
  const returnedAction = typeof data.action === "string" ? data.action.trim() : "";
  const returnedHostname = typeof data.hostname === "string" ? data.hostname.trim().toLowerCase() : "";
  const errorCodes = Array.isArray(data["error-codes"])
    ? data["error-codes"].map((code) => String(code))
    : undefined;

  if (!success) {
    return {
      ok: false,
      enforced: true,
      reason: "turnstile_verification_failed",
      hostname: returnedHostname || undefined,
      action: returnedAction || undefined,
      error_codes: errorCodes,
    };
  }
  if (returnedAction !== expectedAction) {
    return {
      ok: false,
      enforced: true,
      reason: "turnstile_action_mismatch",
      hostname: returnedHostname || undefined,
      action: returnedAction || undefined,
    };
  }
  if (!returnedHostname || !expectedHostnames.has(returnedHostname)) {
    return {
      ok: false,
      enforced: true,
      reason: "turnstile_hostname_mismatch",
      hostname: returnedHostname || undefined,
      action: returnedAction || undefined,
    };
  }

  return {
    ok: true,
    enforced: true,
    hostname: returnedHostname,
    action: returnedAction,
  };
}
