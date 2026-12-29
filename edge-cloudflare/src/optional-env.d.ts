// Optional runtime secrets & configuration overrides for EvoNet-Security Edge Shield.
// Merged with generated Wrangler bindings in `worker-configuration.d.ts`.
interface Env {
  UPSTREAM_ORIGIN?: string;
  EDGE_UI_HOME?: string;
  EVONET_SEC_ADMIN_TOKEN?: string;
  AGENT_DEFENSE_TARPIT_MS?: string;
  TURNSTILE_SECRET?: string;
  TURNSTILE_HOSTNAMES?: string;
  ACTOR_HASH_SALT?: string;
  CLOUDFLARE_RADAR_API_TOKEN?: string;
}

declare namespace Cloudflare {
  interface Env {
    UPSTREAM_ORIGIN?: string;
    EDGE_UI_HOME?: string;
    EVONET_SEC_ADMIN_TOKEN?: string;
    AGENT_DEFENSE_TARPIT_MS?: string;
    TURNSTILE_SECRET?: string;
    TURNSTILE_HOSTNAMES?: string;
    ACTOR_HASH_SALT?: string;
    CLOUDFLARE_RADAR_API_TOKEN?: string;
  }
}
