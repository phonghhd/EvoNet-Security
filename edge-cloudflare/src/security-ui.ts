/**
 * Zero-CDN, CSP-Nonced Dark SOC Web Hub & Separate Admin Console (`evonet-security/v1`).
 *
 * - `GET /` (when `EDGE_UI_HOME !== "false"`) & `GET /_evonet_sec`: Clean public EvoNet-Security
 *   product landing & live public health status (ZERO admin inputs, ZERO internal status clutter).
 * - `GET /_evonet_sec/console`: Dedicated unlisted Admin SOC Console (token kept strictly in RAM).
 *
 * Security invariants:
 * - Zero external CDN fonts, scripts, or stylesheets
 * - Fresh per-request CSPRNG CSP nonce (`script-src 'nonce-...'`)
 * - Never embeds secrets, admin tokens, or UPSTREAM_ORIGIN into rendered HTML
 */

import { EVONET_SECURITY_SCHEMA } from "./security/contracts";

function generateCspNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let bin = "";
  for (const b of bytes) {
    bin += String.fromCharCode(b);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export interface SecurityHubRenderOptions {
  host: string;
  defenseEnabled: boolean;
  upstreamConfigured: boolean;
  turnstileConfigured: boolean;
  adminConfigured: boolean;
}

const SHARED_CSS = `
    :root {
      --bg: #070c16;
      --bg2: #0d1526;
      --card: rgba(15, 23, 42, 0.86);
      --border: rgba(148, 163, 184, 0.16);
      --text: #e2e8f0;
      --muted: #94a3b8;
      --emerald: #10b981;
      --cyan: #06b6d4;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: var(--sans);
      color: var(--text);
      background:
        radial-gradient(circle at 15% 10%, rgba(16, 185, 129, 0.14), transparent 38%),
        radial-gradient(circle at 85% 15%, rgba(6, 182, 212, 0.14), transparent 40%),
        linear-gradient(180deg, var(--bg) 0%, var(--bg2) 100%);
      min-height: 100vh;
      line-height: 1.55;
    }
    .nav {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 12px;
      max-width: 1120px;
      margin: 0 auto;
      padding: 18px 20px;
      border-bottom: 1px solid var(--border);
    }
    .brand {
      display: flex;
      align-items: center;
      gap: 10px;
      font-weight: 700;
      font-size: 1.08rem;
      letter-spacing: -0.01em;
      color: var(--text);
      text-decoration: none;
    }
    .brand-mark {
      width: 32px;
      height: 32px;
      border-radius: 9px;
      background: linear-gradient(135deg, var(--emerald), var(--cyan));
      display: grid;
      place-items: center;
      color: #031512;
      font-weight: 800;
      font-size: 0.95rem;
    }
    .nav-links {
      display: flex;
      flex-wrap: wrap;
      gap: 16px;
      font-size: 0.9rem;
    }
    .nav-links a {
      color: var(--muted);
      text-decoration: none;
      transition: color 0.15s;
    }
    .nav-links a:hover { color: #fff; }
    .container {
      max-width: 1120px;
      margin: 0 auto;
      padding: 42px 20px 64px;
    }
    .hero {
      text-align: center;
      margin-bottom: 38px;
    }
    h1 {
      margin: 0 0 14px;
      font-size: clamp(1.95rem, 3.8vw, 2.95rem);
      line-height: 1.18;
      letter-spacing: -0.025em;
    }
    .grad {
      background: linear-gradient(90deg, #34d399 0%, #22d3ee 55%, #818cf8 100%);
      -webkit-background-clip: text;
      background-clip: text;
      color: transparent;
    }
    .subtitle {
      max-width: 760px;
      margin: 0 auto 26px;
      color: var(--muted);
      font-size: 1rem;
    }
    .cta-row {
      display: flex;
      flex-wrap: wrap;
      justify-content: center;
      gap: 12px;
    }
    .btn {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 11px 18px;
      border-radius: 10px;
      font-weight: 600;
      font-size: 0.92rem;
      text-decoration: none;
      cursor: pointer;
      border: 1px solid var(--border);
      background: var(--card);
      color: var(--text);
      transition: transform 0.12s, border-color 0.15s, background 0.15s;
    }
    .btn:hover { transform: translateY(-1px); border-color: rgba(56, 189, 248, 0.5); }
    .btn.primary {
      background: linear-gradient(135deg, var(--emerald), var(--cyan));
      color: #031512;
      border-color: transparent;
    }
    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 20px;
      backdrop-filter: blur(8px);
    }
    .card h2, .card h3 {
      margin: 0 0 8px;
      font-size: 1.05rem;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .card p {
      margin: 0;
      color: var(--muted);
      font-size: 0.9rem;
    }
    .tag-list {
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-top: 12px;
    }
    .tag {
      font-family: var(--mono);
      font-size: 0.74rem;
      padding: 3px 8px;
      border-radius: 6px;
      background: rgba(30, 41, 59, 0.9);
      border: 1px solid var(--border);
      color: #cbd5e1;
    }
    .status-panel {
      margin-top: 24px;
    }
    .controls {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin: 14px 0;
    }
    input[type="password"], input[type="text"] {
      flex: 1 1 240px;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: rgba(2, 6, 23, 0.85);
      color: var(--text);
      font-family: var(--mono);
      font-size: 0.85rem;
    }
    pre {
      margin: 12px 0 0;
      padding: 14px;
      border-radius: 10px;
      background: rgba(2, 6, 23, 0.92);
      border: 1px solid var(--border);
      overflow-x: auto;
      font-family: var(--mono);
      font-size: 0.82rem;
      color: #a7f3d0;
      max-height: 320px;
    }
    .footer {
      margin-top: 40px;
      padding-top: 18px;
      border-top: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      gap: 10px;
      color: var(--muted);
      font-size: 0.82rem;
    }
    .footer a { color: #38bdf8; text-decoration: none; }
`;

function htmlResponse(html: string, nonce: string): Response {
  return new Response(html, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "X-EvoNet-Edge-Shield": "v1",
      "Content-Security-Policy": `default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
    },
  });
}

/** Clean public EvoNet-Security landing & live public status page (zero admin inputs). */
export function renderSecurityEdgeHubResponse(opts: SecurityHubRenderOptions): Response {
  const nonce = generateCspNonce();
  const safeHost = escapeHtml(opts.host || "security.evonetai.cloud");

  const html = `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>EvoNet-Security — Lá Chắn Phòng Thủ AI Agent Hacking</title>
  <style>${SHARED_CSS}</style>
</head>
<body>
  <header class="nav">
    <a class="brand" href="/">
      <div class="brand-mark">ES</div>
      <span>EvoNet-Security</span>
    </a>
    <nav class="nav-links">
      <a href="https://github.com/phonghhd/EvoNet-Security" target="_blank" rel="noopener">GitHub Open-Core</a>
      <a href="https://github.com/phonghhd/EvoNet-Security/releases" target="_blank" rel="noopener">Tải Security cho Desktop</a>
      <a href="https://portal.evonetai.cloud" target="_blank" rel="noopener">EvoNet Portal</a>
      <a href="https://github.com/phonghhd/EvoNet-Studio" target="_blank" rel="noopener">EvoNet-Studio</a>
    </nav>
  </header>

  <main class="container">
    <section class="hero">
      <h1>Lá Chắn Phòng Thủ <span class="grad">AI Agent Hacking 24/7</span></h1>
      <p class="subtitle">
        Nền tảng bảo mật AI mã nguồn mở của hệ sinh thái <strong>EvoNet AI</strong> (Cloudflare Edge + Sidecar + Desktop App).
        Chặn AI Scanner, bẫy Canary/Tarpit, bảo vệ MCP &amp; DLP Nghị định 13 và đồng bộ bản quyền hậu lượng tử <strong>PQC FIPS 204</strong>.
      </p>
      <div class="cta-row">
        <a class="btn primary" href="https://github.com/phonghhd/EvoNet-Security/releases" target="_blank" rel="noopener">
          ⬇ Tải Security cho Desktop (&lt; 15 MB)
        </a>
        <a class="btn" href="https://portal.evonetai.cloud/#pricing" target="_blank" rel="noopener">
          🔑 Nâng cấp 1-License Pro / Enterprise
        </a>
        <a class="btn" href="https://github.com/phonghhd/EvoNet-Security" target="_blank" rel="noopener">
          📦 Xem mã nguồn MIT Open-Core
        </a>
      </div>
    </section>

    <section class="grid">
      <article class="card">
        <h3>☁️ 1. Cloudflare Edge Shield</h3>
        <p>Sharded SQLite <code>AgentDefenseDO</code> tách biệt theo từng tác nhân, bẫy Canary 0% rò rỉ về máy chủ gốc, leo thang 429 Tarpit → 403 Block và mã hóa kín origin.</p>
        <div class="tag-list">
          <span class="tag">Smart Placement</span>
          <span class="tag">Canary Honeypot</span>
          <span class="tag">SQLite Durable Objects</span>
        </div>
      </article>
      <article class="card">
        <h3>⚙️ 2. On-Prem Sidecar &amp; Radar CVE</h3>
        <p>Reverse Proxy thuần ASGI (<code>USER 1000:1000</code>), chặn Indirect Prompt Injection / Unicode Tag Smuggling, đối chiếu CycloneDX 1.5 SBOM với <strong>Cloudflare Radar KEV/EPSS</strong> &amp; OSV.dev.</p>
        <div class="tag-list">
          <span class="tag">evonet-sec CLI</span>
          <span class="tag">PQC Hybrid v4</span>
          <span class="tag">Air-Gapped Ready</span>
        </div>
      </article>
      <article class="card">
        <h3>💻 3. EvoNet Security cho Desktop</h3>
        <p>Ứng dụng bản địa <strong>Tauri v2 + Rust (&lt; 15 MB)</strong> chạy ngầm System Tray trên Windows, macOS &amp; Ubuntu: Local AI/MCP Firewall (<code>127.0.0.1:8090</code>), MCP Auditor, DLP Nghị định 13 và Purple-Team.</p>
        <div class="tag-list">
          <span class="tag">Windows .msi</span>
          <span class="tag">macOS .dmg</span>
          <span class="tag">Ubuntu .deb (4.4 MB)</span>
        </div>
      </article>
    </section>

    <section class="card status-panel">
      <h2>🛰️ Trạng Thái Nút Bảo Mật Trực Tuyến (${safeHost})</h2>
      <p>Kiểm tra nhanh trạng thái hoạt động công khai của nút biên <code>evonet-security-edge</code> theo thời gian thực.</p>
      <div class="controls">
        <button id="btn-health" class="btn primary" type="button">Kiểm tra sức khỏe hệ thống</button>
      </div>
      <pre id="health-output">// Đang kiểm tra trạng thái nút biên...</pre>
    </section>

    <footer class="footer">
      <span>© 2026 EvoNet AI Ecosystem · Schema <code>${EVONET_SECURITY_SCHEMA}</code> · Nghị định 13 / GDPR Zero-Raw-IP</span>
      <span><a href="/_evonet_sec/health">JSON Health Endpoint</a> · <a href="https://portal.evonetai.cloud/api/security/threat-intel/latest.json" target="_blank" rel="noopener">PQC Threat Intel Feed</a></span>
    </footer>
  </main>

  <script nonce="${nonce}">
    (function () {
      const out = document.getElementById("health-output");
      async function checkHealth() {
        const t0 = performance.now();
        try {
          const res = await fetch("/_evonet_sec/health", { method: "GET" });
          const ms = Math.round(performance.now() - t0);
          let body;
          try { body = await res.json(); } catch { body = { raw: await res.text() }; }
          out.textContent = "GET /_evonet_sec/health -> HTTP " + res.status + " (" + ms + " ms)\\n" + JSON.stringify(body, null, 2);
        } catch (err) {
          out.textContent = "Không thể kết nối: " + String(err);
        }
      }
      document.getElementById("btn-health").addEventListener("click", checkHealth);
      checkHealth();
    })();
  </script>
</body>
</html>`;

  return htmlResponse(html, nonce);
}

/** Dedicated unlisted Admin SOC Console at `GET /_evonet_sec/console` (never linked on public `/`). */
export function renderSecurityAdminConsoleResponse(opts: SecurityHubRenderOptions): Response {
  const nonce = generateCspNonce();
  const safeHost = escapeHtml(opts.host || "security.evonetai.cloud");

  const html = `<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>EvoNet-Security — SOC Admin Console</title>
  <style>${SHARED_CSS}</style>
</head>
<body>
  <header class="nav">
    <a class="brand" href="/">
      <div class="brand-mark">ES</div>
      <span>EvoNet-Security <span style="color:var(--muted);font-weight:500;">SOC Admin Console</span></span>
    </a>
    <nav class="nav-links">
      <a href="/">Trang chủ</a>
      <a href="/_evonet_sec/health">Health JSON</a>
    </nav>
  </header>

  <main class="container">
    <section class="card">
      <h2>🔐 Quản Trị Chính Sách Edge Shield (${safeHost})</h2>
      <p>Nhập <code>EVONET_SEC_ADMIN_TOKEN</code> để kiểm tra chính sách phòng thủ hoặc gỡ khóa <code>actor_hash</code>. Token chỉ giữ tạm trong RAM trình duyệt và tuyệt đối không lưu ổ đĩa.</p>
      <div class="controls">
        <input id="admin-token" type="password" placeholder="EVONET_SEC_ADMIN_TOKEN..." autocomplete="off" />
        <button id="btn-status" class="btn primary" type="button">Xem Admin Status &amp; Policy</button>
      </div>
      <div class="controls">
        <input id="actor-hash" type="text" placeholder="actor_hash (64 ký tự hex)..." autocomplete="off" />
        <button id="btn-reset" class="btn" type="button">Reset Actor</button>
      </div>
      <pre id="soc-output">// Chờ thao tác quản trị viên...</pre>
    </section>
  </main>

  <script nonce="${nonce}">
    (function () {
      const out = document.getElementById("soc-output");
      const tokInput = document.getElementById("admin-token");
      const actorInput = document.getElementById("actor-hash");

      async function callJson(path, opts) {
        const t0 = performance.now();
        try {
          const res = await fetch(path, opts);
          const ms = Math.round(performance.now() - t0);
          let body;
          try { body = await res.json(); } catch { body = { raw: await res.text() }; }
          out.textContent = (opts && opts.method ? opts.method : "GET") + " " + path + " -> HTTP " + res.status + " (" + ms + " ms)\\n" + JSON.stringify(body, null, 2);
        } catch (err) {
          out.textContent = "Request failed: " + String(err);
        }
      }

      document.getElementById("btn-status").addEventListener("click", function () {
        const token = (tokInput.value || "").trim();
        if (!token) { out.textContent = "Vui lòng nhập EVONET_SEC_ADMIN_TOKEN."; return; }
        const ah = (actorInput.value || "").trim();
        const q = ah ? ("?actor_hash=" + encodeURIComponent(ah)) : "";
        callJson("/_evonet_sec/admin/status" + q, {
          method: "GET",
          headers: { "X-EvoNet-Security-Token": token }
        });
      });

      document.getElementById("btn-reset").addEventListener("click", function () {
        const token = (tokInput.value || "").trim();
        const ah = (actorInput.value || "").trim();
        if (!token || !ah) { out.textContent = "Cần nhập cả EVONET_SEC_ADMIN_TOKEN và actor_hash."; return; }
        callJson("/_evonet_sec/admin/reset-actor", {
          method: "POST",
          headers: { "X-EvoNet-Security-Token": token, "Content-Type": "application/json" },
          body: JSON.stringify({ actor_hash: ah })
        });
      });
    })();
  </script>
</body>
</html>`;

  return htmlResponse(html, nonce);
}
