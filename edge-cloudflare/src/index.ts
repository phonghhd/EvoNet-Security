/**
 * EvoNet-Security Standalone Cloudflare Edge Reverse Proxy Entrypoint (`evonet-security/v1`).
 *
 * Thin Worker entrypoint (< 100 LOC): delegates control-plane, anti-agent defense,
 * Turnstile verification, and upstream reverse-proxying to `src/proxy.ts` and `src/security/*`.
 */

import { handleEdgeReverseProxy } from "./proxy";
import { AgentDefenseDO } from "./security/agent-defense-do";
import { EVONET_SECURITY_SCHEMA } from "./security/contracts";
import { invalidateDefensePolicyCache } from "./security/policy-cache";

export { AgentDefenseDO, invalidateDefensePolicyCache };

export default {
  async fetch(request: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    try {
      return await handleEdgeReverseProxy(request, env);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error(JSON.stringify({ message: "edge_shield_unhandled_error", error: msg }));
      return new Response(
        JSON.stringify({
          schema: EVONET_SECURITY_SCHEMA,
          error: "internal_edge_error",
        }),
        {
          status: 500,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "no-store",
            "X-EvoNet-Edge-Shield": "v1",
          },
        }
      );
    }
  },
} satisfies ExportedHandler<Env>;
