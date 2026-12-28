/**
 * Isolate-local Defense Policy Cache & Standalone Actor-Hash Helpers.
 * Zero coupling to Portal D1 or licensing state.
 */
import { computeActorHash } from "./canary-tarpit";
import { DEFAULT_DEFENSE_POLICY, normalizeDefensePolicy, type DefensePolicyV1 } from "./contracts";

const DEFENSE_POLICY_CACHE_TTL_MS = 15_000;
let cachedDefensePolicy: { expiresAt: number; policy: DefensePolicyV1 } | null = null;

export function invalidateDefensePolicyCache(): void {
  cachedDefensePolicy = null;
}

export function isAgentDefenseEnvEnabled(env: Env): boolean {
  const raw = env.AGENT_DEFENSE_ENABLED;
  return String(raw ?? "true").trim().toLowerCase() !== "false";
}

export function getClientIp(request: Request): string {
  const cfIp = (request.headers.get("CF-Connecting-IP") || "").trim();
  if (cfIp) return cfIp;
  const xff = (request.headers.get("X-Forwarded-For") || "").trim();
  if (xff) {
    const first = xff.split(",", 1)[0]?.trim();
    if (first) return first;
  }
  return "unknown";
}

export async function loadDefensePolicy(env: Env, bypassCache = false): Promise<DefensePolicyV1> {
  const nowMs = Date.now();
  if (!bypassCache && cachedDefensePolicy && nowMs < cachedDefensePolicy.expiresAt) {
    return cachedDefensePolicy.policy;
  }
  const defenseDo = env.AGENT_DEFENSE_DO;
  if (!defenseDo) {
    return DEFAULT_DEFENSE_POLICY;
  }
  try {
    const policyStub = defenseDo.getByName("policy:global");
    const policy = normalizeDefensePolicy(await policyStub.getPolicy());
    cachedDefensePolicy = { expiresAt: nowMs + DEFENSE_POLICY_CACHE_TTL_MS, policy };
    return policy;
  } catch {
    return cachedDefensePolicy?.policy ?? DEFAULT_DEFENSE_POLICY;
  }
}

export async function computeRequestActorHash(
  request: Request,
  env: Env
): Promise<{
  actorHash: string;
  clientIp: string;
  userAgent: string;
}> {
  const clientIp = getClientIp(request);
  const userAgent = request.headers.get("User-Agent") || "";
  const rawSalt = String(env.ACTOR_HASH_SALT || env.EVONET_SEC_ADMIN_TOKEN || "evonet-edge-defense-v1").trim();
  const salt = (rawSalt || "evonet-edge-defense-v1").slice(0, 64);
  const actorHash = await computeActorHash(clientIp, userAgent, salt);
  return { actorHash, clientIp, userAgent };
}
