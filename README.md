# 🛡️ EvoNet-Security (`evonet-security/v1`)

Nền tảng **Bảo mật AI Chống AI Agent Hacking (Open-Core MIT + Unified 1-License `pqc-hybrid-v4`)** gồm **3 lớp phòng thủ 24/7** bảo vệ khép kín cả **Hạ tầng Cloud/Server** lẫn **Máy trạm Windows / Ubuntu / macOS** — tương thích nguyên bản với hệ sinh thái **EvoNet AI** và bất kỳ backend OpenAI / Anthropic / FastAPI / RAG / MCP nào.

---

## 🏗️ Kiến trúc 3 Lớp Phòng thủ 24/7

```text
  ┌─────────────────────────────────────────────────────────────────────┐
  │ 1. CLOUDFLARE EDGE SHIELD  (edge-cloudflare/ -> security.evonetai.cloud)
  │    Sharded SQLite AgentDefenseDO · Canary/Tarpit · Turnstile Fail-Closed
  └──────────────────────────────────┬──────────────────────────────────┘
                                     ▼ (chỉ cho traffic sạch đi qua)
  ┌─────────────────────────────────────────────────────────────────────┐
  │ 2. ON-PREM / DOCKER SIDECAR & CLI  (evonet_security/ + deploy/)     │
  │    Reverse Proxy ASGI · Prompt Injection / Unicode Smuggling Shield │
  │    MCP Tool-Chain Guard · Cloudflare Radar KEV/EPSS + OSV.dev SBOM  │
  │    Authorized Purple-Team CLI · Prometheus & Grafana SOC Dashboard  │
  └──────────────────────────────────┬──────────────────────────────────┘
                                     ▼
          Upstream AI API / EvoNet-Studio / RAG / MCP Backend

  ┌─────────────────────────────────────────────────────────────────────┐
  │ 3. EVO-NET SECURITY DESKTOP APP  (desktop/ — Windows / Ubuntu / macOS)
  │    Tauri v2 + Rust (< 15 MB) · System Tray 24/7 · OS Keychain       │
  │    Local AI & MCP Firewall (127.0.0.1:8090) · DLP Nghị định 13      │
  │    MCP Config Auditor · Project Secret & CycloneDX 1.5 SBOM/CVE     │
  │    PQC Hybrid v4 Radar Threat Intel · 1-Click Purple-Team & Edge SOC│
  └─────────────────────────────────────────────────────────────────────┘
```

### Bảo vệ chống các thủ thuật tấn công hiện đại
- **AI Agent Recon & Directory Scanners**: Phát hiện `sqlmap`, `nuclei`, `nikto`, traversal/SQLi/JNDI probes và bùng nổ dò đường dẫn `4xx` với cơ chế suy giảm rủi ro theo thời gian (`allow → challenge → tarpit 429 → block 403`).
- **Canary / Honeypot Traps**: Bẫy tức thì `/.env`, `/.git/config`, `/api/admin/debug-keys`, v.v. ngay tại Edge hoặc Sidecar với phản hồi mồi giả + trì hoãn giới hạn — **0 request lọt vào upstream**.
- **Indirect Prompt Injection & Unicode Smuggling**: Chặn/làm sạch `U+E0000..U+E007F` Unicode Tags, Bidi overrides, Zero-Width steganography, HTML/CSS ẩn, Markdown image exfiltration beacons, và chỉ dẫn chiếm quyền tiếng Anh/Việt (**0% False Positive** trên văn bản pháp lý tiếng Việt).
- **MCP Tool-Chain Abuse & Config Audit**: Kiểm toán cấu hình MCP cục bộ (Claude Desktop, Cursor, Windsurf, VS Code, Antigravity) và chặn runtime SSRF (`169.254.169.254`/loopback), path traversal, shell injection, và chuỗi **Read-Sensitive → Outbound-Exfil**.
- **Cloudflare Radar CVE (KEV/EPSS) + OSV.dev CycloneDX 1.5 SBOM**: Quét phụ thuộc (`pypi`, `npm`, `cargo`), ưu tiên hóa lỗ hổng `0–100` theo **CISA KEV** và xác thực chữ ký hậu lượng tử **PQC Hybrid v4 (`Ed25519 + NIST FIPS 204 ML-DSA-65`)** kể cả **100% Offline / Air-Gapped**.
- **Tuân thủ Nghị định 13 / GDPR**: Không lưu IP gốc, PII hay khóa bí mật — chỉ ghi `actor_hash` (SHA-256 có muối) và `evidence_digest` rút gọn.

> **Ranh giới minh bạch (Desktop App):** Ứng dụng desktop chạy 100% ở tầng **Userspace** (không cài Kernel Driver) — bảo vệ chuyên sâu tầng **AI, MCP, Secrets, Code & CVE** (bổ trợ cho Windows Defender / macOS XProtect chứ không thay thế trình diệt virus cấp nhân hệ điều hành).

---

## 🔑 Mô hình Open-Core & 1 `license.key` Thống nhất Toàn Hệ sinh thái

Mở khóa các tính năng Pro & Enterprise bằng **chính xác cùng 1 file `license.key` (`pqc-hybrid-v4`)** cấp từ [portal.evonetai.cloud](https://portal.evonetai.cloud/#pricing) (dùng chung cho **EvoNet-Studio + EvoNet Desktop + EvoNet-Security**). Toàn bộ mã nguồn trong repo này chạy chế độ **Verify-Only 100%** (không chứa bất kỳ khóa ký bí mật nào).

| Khả năng bảo mật | Community (MIT Free) | Pro (`security_shield`, `security_threat_intel`) | Enterprise (`+ security_edge_cf`, `+ security_purple_team`) |
| --- | :---: | :---: | :---: |
| Sidecar Reverse Proxy + Canary / Tarpit / Recon Shield | Có | Có | Có |
| Desktop App (Windows / Ubuntu / macOS, System Tray 24/7) | Có | Có | Có |
| Prompt Injection & DLP Nghị định 13 chế độ **Sanitize** | Có | Có | Có |
| Prompt Injection & DLP Nghị định 13 chế độ **Strict Block (403)** | — | Có | Có |
| MCP Config Auditor & MCP Tool-Chain Runtime Guard | Có | Có | Có |
| Multi-Pod **Redis HA** đồng bộ actor/policy (`EVONET_REDIS_URL`) | — | Có | Có |
| Quét Project Secret + CycloneDX 1.5 SBOM + OSV.dev | Cơ bản | Đầy đủ (+ Radar KEV/EPSS) | Đầy đủ (+ Air-Gapped PQC) |
| Bản tin Cloudflare Radar CVE ký **PQC Hybrid v4** | Baseline cục bộ | Đồng bộ trực tuyến | Đồng bộ + Nhập file Offline |
| Authorized **Purple-Team** CLI & 1-Click Self-Audit | **Lite (3 kịch bản)** | Lite (3 kịch bản) | **Full (8 kịch bản + xuất JSON/HTML)** |
| Quản trị Cloudflare Edge Shield (`security.evonetai.cloud`) | Health công khai | Xem trạng thái | Quản trị toàn phần (Policy / Reset Actor) |

---

## 💻 1. Ứng dụng Bảo mật Desktop (`desktop/` — Windows / Ubuntu / macOS)

Ứng dụng native siêu nhẹ bằng **Tauri v2 + Rust (`sec-core`) + Preact Zero-CDN** (bộ cài Ubuntu `.deb` thực tế chỉ **`4.37 MiB`**, binary release **`9.65 MiB` < 15 MB**, gói UI thô **`101.36 KiB` < 500 KB**). Xem chi tiết đầy đủ tại [desktop/README.md](./desktop/README.md).

```bash
cd desktop
# Kiểm tra Rust + UI
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --manifest-path src-tauri/Cargo.toml
npm ci && npm run typecheck && npm test && npm run build

# Build gói cài đặt bản địa (Ubuntu cần libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf)
npx tauri build --bundles deb   # Ubuntu .deb (~4.4 MiB)
# Hoặc build tất cả bundle trên HĐH hiện tại (.msi/.exe Windows, .dmg macOS, .deb/.AppImage Ubuntu):
npm run tauri:build
```

CI đóng gói tự động đa nền tảng nằm tại [`.github/workflows/build-security-desktop.yml`](.github/workflows/build-security-desktop.yml) (kích hoạt khi push tag `v*` / `desktop-v*` hoặc chạy tay qua `workflow_dispatch`, có cổng kiểm định `< 15 MB`, `< 500 KB` UI, `SHA256SUMS.txt` và `sbom-security-desktop.cdx.json`).

---

## ⚙️ 2. Sidecar Reverse Proxy, Threat Intel & Purple-Team CLI (`evonet_security/`)

### Cài đặt & Sử dụng CLI `evonet-sec`
```bash
pip install -e ".[dev]"

# 1. Kiểm tra trạng thái bản quyền thống nhất (Verify-Only)
evonet-sec status
evonet-sec status --license ./license.key --json

# 2. Chạy Sidecar Reverse Proxy trước EvoNet-Studio / AI API
export EVONET_SECURITY_ADMIN_TOKEN="$(openssl rand -hex 32)"
evonet-sec serve --upstream http://127.0.0.1:7860 --host 127.0.0.1 --port 8090 --license ./license.key

# 3. Quét CycloneDX 1.5 SBOM (Offline hoặc kết hợp OSV.dev + gói Threat Intel ký PQC)
evonet-sec scan-sbom --sbom ./sbom.cdx.json --offline --json
evonet-sec sync-radar --portal-url https://portal.evonetai.cloud/api/security/threat-intel/latest.json --json

# 4. Chạy Authorized Purple-Team (Free Lite 3 kịch bản / Enterprise Full 8 kịch bản)
evonet-sec purple-team --mode lite
evonet-sec purple-team --mode full --license ./license.key
```

### Triển khai Docker Compose (Hardened `USER 1000:1000`, Zero `:latest`)
```bash
export EVONET_UPSTREAM_URL="http://evonet-studio:8080"
export EVONET_SECURITY_ADMIN_TOKEN="$(openssl rand -hex 32)"
export EVONET_AGENT_DEFENSE_SALT="$(openssl rand -hex 32)"

# Single-Node Production
docker compose -f deploy/docker-compose.security-sidecar.yml up -d

# High Availability Multi-Pod với Redis Sync (Pro/Enterprise)
EVONET_REDIS_URL="redis://redis:6379/0" \
  docker compose -f deploy/docker-compose.security-sidecar.yml --profile ha up -d
```

### Bảng Endpoint Control Plane (`/_evonet_sec/*`)
| Endpoint | Xác thực | Chức năng |
| --- | --- | --- |
| `GET /_evonet_sec/health` | Công khai | Kiểm tra sức khỏe, edition, tier, trạng thái upstream (0 secret) |
| `GET /_evonet_sec/metrics` | Admin Token (`401` fail-closed) | Prometheus metrics khớp 100% 2 chiều với `deploy/grafana-security-soc.json` |
| `GET /_evonet_sec/admin/status` | Admin Token | Trạng thái bản quyền, `DefensePolicyV1`, counters, tùy chọn `?actor_hash=...` |
| `PUT /_evonet_sec/admin/policy` | Admin Token | Cập nhật policy nóng (khóa cổng Pro/Enterprise bằng `403`) |
| `POST /_evonet_sec/admin/reset-actor` | Admin Token | Gỡ khóa & đặt lại điểm rủi ro cho `actor_hash` |
| `POST /_evonet_sec/admin/license/reload` | Admin Token | Nạp nóng `license.key` mới không cần khởi động lại Sidecar |
| `GET/POST /_evonet_sec/admin/threat-intel*` | Admin Token | Xem & đồng bộ Threat Intel Snapshot (Pro/Enterprise) |

---

## ☁️ 3. Cloudflare Edge Reverse Proxy Auto-Deploy (`edge-cloudflare/`)

Mỗi lần push lên nhánh `main`, [`.github/workflows/ci-security.yml`](.github/workflows/ci-security.yml) tự động test Python + Edge Worker (Miniflare SQLite DO), quét Trivy `CRITICAL,HIGH` fail-closed trước khi push Docker multi-arch + ký Cosign keyless, đồng thời **tự động deploy Worker `evonet-security-edge` và đồng bộ nguyên tử mọi secret mã hóa qua `--secrets-file`** (an toàn bỏ qua trên PR và fork cộng đồng chưa cấu hình Cloudflare token).

Cấu hình trong GitHub → **Settings → Secrets and variables → Actions**:
- **Repository Secrets** *(mã hóa hoàn toàn — không bao giờ lưu trong `wrangler.jsonc` hay in ra log)*:
  - `CLOUDFLARE_API_TOKEN` *(quyền `Workers Scripts:Edit`, thêm `Zone:Workers Routes:Edit` khi dùng custom domain)*
  - `CLOUDFLARE_ACCOUNT_ID`
  - `UPSTREAM_ORIGIN` *(URL máy chủ đích được mã hóa ẩn sau Edge Shield, ví dụ `https://studio-origin.evonetai.cloud` — **không** đặt trùng `security.evonetai.cloud` hay `localhost`)*
  - `EVONET_SEC_ADMIN_TOKEN` *(khóa quản trị 256-bit cho `/_evonet_sec/admin/*`)*
  - `ACTOR_HASH_SALT` *(khuyến nghị, muối 256-bit cho Nghị định 13 / GDPR)*
  - `TURNSTILE_SECRET` & `TURNSTILE_HOSTNAMES` *(tùy chọn chống bot Turnstile fail-closed)*
  - `AGENT_DEFENSE_TARPIT_MS` *(tùy chọn, độ trễ tarpit ms)*
- **Repository Variables** *(tùy chọn)*:
  - `EDGE_CUSTOM_DOMAIN` *(ví dụ `security.evonetai.cloud`)*
  - `EDGE_SMOKE_URL` *(ví dụ `https://security.evonetai.cloud` để CI tự xác minh `GET /_evonet_sec/health` sau deploy)*

---

## 🧪 Kiểm định Chất lượng & Hợp đồng Chuẩn

- **Hợp đồng chuẩn**: Toàn bộ telemetry, defense policy, threat snapshot, purple-team report và entitlement tuân thủ [`contracts/evonet-security-v1.schema.json`](contracts/evonet-security-v1.schema.json) (`schema: "evonet-security/v1"`).
- **Tổng hợp kiểm thử đã xác minh**: **59/59 PASS** (`14` Python Pytest + `5` Cloudflare Edge Miniflare SQLite DO + `23` Rust `sec-core` gồm xác thực chéo bit-for-bit Python↔Rust `pqc-hybrid-v4` + `9` Rust `src-tauri` + `8` Preact UI & `23/23` IPC parity), **0 cảnh báo Clippy/TypeScript/Ruff**, **935 thành phần CycloneDX 1.5 SBOM** (`PyPI + npm + Cargo`).

## 📄 Giấy phép (License)

Phát hành theo mô hình **Open-Core [MIT License](https://opensource.org/licenses/MIT)** — Copyright (c) 2026 Phong / EvoNet.
