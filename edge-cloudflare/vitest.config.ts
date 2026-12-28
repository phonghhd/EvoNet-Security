import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        bindings: {
          AGENT_DEFENSE_TARPIT_MS: "10",
          EVONET_SEC_ADMIN_TOKEN: "unit-test-edge-admin-token",
          UPSTREAM_ORIGIN: "https://upstream.evonet.test",
        },
      },
    }),
  ],
  test: {
    setupFiles: ["./test/setup.ts"],
    testTimeout: 15000,
  },
});
