import { listDurableObjectIds, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach } from "vitest";
import { invalidateDefensePolicyCache } from "../src/index";

// Isolate sharded SQLite Durable Object state & isolate policy cache between independent tests
afterEach(async () => {
  invalidateDefensePolicyCache();
  if (env.AGENT_DEFENSE_DO) {
    const ids = await listDurableObjectIds(env.AGENT_DEFENSE_DO);
    for (const id of ids) {
      const stub = env.AGENT_DEFENSE_DO.get(id);
      await runInDurableObject(stub, async (_instance, state) => {
        state.storage.sql.exec("DELETE FROM actor_state");
        state.storage.sql.exec("DELETE FROM probe_paths");
        state.storage.sql.exec("DELETE FROM security_events");
        state.storage.sql.exec("DELETE FROM policy_store");
      });
    }
  }
});
