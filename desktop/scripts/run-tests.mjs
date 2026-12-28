#!/usr/bin/env node
/**
 * Zero-dependency frontend unit & IPC-parity test runner for EvoNet Security Desktop.
 * Compiles TypeScript test suites under `tests/frontend/` with `esbuild` (bundled with Vite)
 * into a temporary directory and runs them with Node 22's built-in `node --test`.
 */

import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const __dirname = fileURLToPath(new URL(".", import.meta.url));
const rootDir = resolve(__dirname, "..");
const testsDir = join(rootDir, "tests", "frontend");

const testFiles = readdirSync(testsDir)
  .filter((f) => /\.test\.tsx?$/.test(f))
  .sort()
  .map((f) => join(testsDir, f));

if (testFiles.length === 0) {
  console.error(`No frontend test files found in ${testsDir}`);
  process.exit(1);
}

const outDir = mkdtempSync(join(tmpdir(), "evonet-security-fe-tests-"));

try {
  await esbuild.build({
    entryPoints: testFiles,
    outdir: outDir,
    outExtension: { ".js": ".mjs" },
    bundle: true,
    format: "esm",
    platform: "node",
    target: "node22",
    jsx: "automatic",
    jsxImportSource: "preact",
    sourcemap: "inline",
    define: {
      __EVONET_SECURITY_DESKTOP_ROOT__: JSON.stringify(rootDir),
    },
    external: ["@tauri-apps/*"],
  });

  const compiledTests = testFiles.map((f) =>
    join(outDir, `${basename(f).replace(/\.tsx?$/, "")}.mjs`)
  );

  const res = spawnSync(process.execPath, ["--test", ...compiledTests], {
    cwd: rootDir,
    stdio: "inherit",
  });

  process.exit(res.status ?? 1);
} finally {
  rmSync(outDir, { recursive: true, force: true });
}
