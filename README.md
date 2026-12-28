<div align="center">
  <h1>🛡️ EvoNet-Security</h1>
  <p><b>Open-Core AI Security &amp; Anti-Agent Defense Platform — Cloud Edge, On-Prem Sidecar &amp; Native Desktop App</b></p>
  <p><em>Phòng thủ AI Agent Hacking 24/7. Bảo vệ MCP &amp; DLP Nghị định 13. Chuẩn Hậu Lượng Tử PQC FIPS 204.</em></p>

  <p>
    <a href="#-kiến-trúc-phòng-thủ-3-tầng-247--ranh-giới-minh-bạch">Kiến trúc</a> •
    <a href="#-6-năng-lực-bảo-mật-chống-ai-agent-hacking">Tính năng</a> •
    <a href="#-so-sánh-phiên-bản-open-core-unified-1-license">Phiên bản</a> •
    <a href="#-cài-đặt--triển-khai-nhanh">Cài đặt</a> •
    <a href="#-triển-khai-cloudflare-edge-auto-deploy">Cloudflare Edge</a> •
    <a href="#-cicd-ma-trận-3-hđh--chuỗi-cung-ứng-bảo-mật">CI/CD</a> •
    <a href="#-số-liệu-đo-kiểm-thực-tế-zero-mock">Benchmark</a>
  </p>

  <img src="https://img.shields.io/badge/Schema-evonet--security%2Fv1-0ea5e9" alt="Contract Schema">
  <img src="https://img.shields.io/badge/License-MIT%20Open--Core-10b981" alt="License">
  <img src="https://img.shields.io/badge/Desktop-Windows%20%7C%20macOS%20%7C%20Ubuntu%20(%3C15MB)-6366f1" alt="Cross-Platform Desktop">
  <img src="https://img.shields.io/badge/Edge-Cloudflare%20Workers%20%2B%20SQLite%20DO-f97316" alt="Cloudflare Edge">
  <img src="https://img.shields.io/badge/PQC-FIPS%20204%20ML--DSA--65%20%2B%20Ed25519-purple" alt="Post-Quantum Cryptography">
  <img src="https://img.shields.io/badge/Tests-59%2F59%20Passed-brightgreen" alt="Tests">
  <img src="https://img.shields.io/badge/Compliance-Ngh%E1%BB%8B%20%C4%91%E1%BB%8Bnh%2013%20%7C%20GDPR-red" alt="Decree 13 Ready">
</div>

---

**EvoNet-Security** là nền tảng bảo mật AI mã nguồn mở (**Open-Core MIT**) chuyên phòng thủ chống các chiến dịch **AI Agent Hacking** tự động, rò rỉ dữ liệu nhạy cảm (**DLP Nghị định 13/2023/NĐ-CP**), tấn công **Indirect Prompt Injection / Unicode Smuggling**, lạm dụng **MCP Tool-Chain**, và lỗ hổng chuỗi cung ứng phần mềm (**Cloudflare Radar CISA KEV/EPSS + OSV.dev CycloneDX 1.5 SBOM**).

Hệ thống hoạt động đồng bộ trên **3 bề mặt phòng thủ 24/7** — tương thích nguyên bản với [**EvoNet-Studio**](https://github.com/phonghhd/EvoNet-Studio), [**EvoNet Desktop**](https://github.com/phonghhd/EvoNet-Desktop), [**vietnamese-ai**](https://github.com/phonghhd/vietnamese-ai) và bất kỳ hạ tầng OpenAI / Anthropic / FastAPI / RAG / MCP nào — mở khóa Pro & Enterprise bằng **chính xác 1 tệp `license.key` (`pqc-hybrid-v4`) duy nhất** ở chế độ **Verify-Only 100%** (không chứa bất kỳ khóa bí mật nào trong mã nguồn).

---

## ⚡ Kiến Trúc Phòng Thủ 3 Tầng 24/7 & Ranh Giới Minh Bạch

| Tầng phòng thủ | Vị trí triển khai | Công nghệ cốt lõi | Phạm vi bảo vệ 24/7 |
| --- | --- | --- | --- |
| **1. Cloudflare Edge Shield** (`edge-cloudflare/`) | Mạng biên toàn cầu (`security.evonetai.cloud`) | Cloudflare Workers + Sharded SQLite `AgentDefenseDO` + Turnstile | Chặn AI scanner, bẫy Canary (`0` request lọt origin), Tarpit `429` → Block `403`, giấu kín `UPSTREAM_ORIGIN` bằng Secret mã hóa |
| **2. On-Prem / Docker Sidecar & CLI** (`evonet_security/`) | Máy chủ AI / Kubernetes / CI (`USER 1000:1000`) | Pure ASGI FastAPI Reverse Proxy + Redis HA + `vietnamese_ai` + OSV/Radar | Bảo vệ API LLM/RAG/MCP, chặn Prompt Injection/Unicode Tag, quét SBOM/CVE, chạy Authorized Purple-Team, xuất Prometheus & Grafana SOC |
| **3. EvoNet Security Desktop App** (`desktop/`) | Máy trạm người dùng (**Windows / Ubuntu / macOS**) | Tauri v2 + Rust (`sec-core`, `< 15 MB`) + Preact Zero-CDN (`101 KiB`) | System Tray 24/7, Local AI/MCP Firewall (`127.0.0.1:8090`), DLP Nghị định 13, MCP Config Auditor, Project Secret & SBOM/CVE, Remote Edge SOC |

```text
  Internet / AI Agent Scanner
              │
              ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ 1. CLOUDFLARE EDGE SHIELD  (security.evonetai.cloud)                │
  │    Sharded SQLite AgentDefenseDO · Canary/Tarpit · Turnstile        │
  └──────────────────────────────────┬──────────────────────────────────┘
                                     ▼ (chỉ chuyển traffic sạch tới origin mã hóa)
  ┌─────────────────────────────────────────────────────────────────────┐
  │ 2. ON-PREM / DOCKER SIDECAR & CLI  (evonet-sec / Docker USER 1000)  │
  │    Body Cap 413 · Canary · Prompt Injection · MCP Guard · Redis HA  │
  └──────────────────────────────────┬──────────────────────────────────┘
                                     ▼
            Upstream AI API / EvoNet-Studio / RAG / MCP Backend

  ┌─────────────────────────────────────────────────────────────────────┐
  │ 3. EVO-NET SECURITY DESKTOP APP  (Windows / Ubuntu / macOS < 15 MB) │
  │    System Tray 24/7 · Local Firewall 127.0.0.1:8090 · OS Keychain   │
  │    MCP Config Auditor · Project Secret & SBOM/KEV · Remote Edge SOC │
  └─────────────────────────────────────────────────────────────────────┘
```

> **Ranh giới minh bạch (Desktop Userspace vs Kernel Antivirus):** Ứng dụng desktop chạy 100% ở tầng **Userspace** (không cài Kernel Driver) nhằm bảo vệ chuyên sâu tầng **AI, MCP, Code, Secrets & CVE** trên Windows/macOS/Ubuntu — đóng vai trò **bổ trợ** cho Windows Defender / macOS XProtect chứ không thay thế trình diệt virus cấp nhân hệ điều hành.

---

## ✨ 6 Năng Lực Bảo Mật Chống AI Agent Hacking

### 1. ☁️ Cloudflare Edge Anti-Agent Shield (`edge-cloudflare/`)
- **Sharded SQLite Durable Object (`AgentDefenseDO`)**: Cô lập trạng thái rủi ro theo từng `actor:<hash>`, suy giảm điểm rủi ro theo hàm mũ thời gian, tự leo thang `allow → challenge → tarpit (429) → block (403)` khi phát hiện chuỗi dò 404/recon.
- **Canary / Honeypot Traps**: Bẫy ngay tại biên các đường dẫn nhạy cảm (`/.env`, `/.git/config`, `/api/admin/debug-keys`, v.v.) kèm phản hồi mồi giả & độ trễ giới hạn — **0% request lọt về máy chủ gốc**.
- **Turnstile Fail-Closed & Encrypted `UPSTREAM_ORIGIN`**: Xác thực đầy đủ `success + action + hostname allowlist`, mã hóa hoàn toàn `UPSTREAM_ORIGIN` và `EVONET_SEC_ADMIN_TOKEN` qua Cloudflare Secrets (`--secrets-file`).

### 2. 💻 Ứng Dụng Bảo Mật Đa Nền Tảng 24/7 (`desktop/` — Windows / Ubuntu / macOS)
- **Siêu nhẹ & Chạy ngầm 24/7**: Biên dịch native bằng **Tauri v2 + Rust** (gói cài Ubuntu `.deb` chỉ **`4.37 MiB`**, binary release **`9.65 MiB`**, UI Preact Zero-CDN **`101.36 KiB`**), đóng cửa sổ tự thu gọn xuống **System Tray**, hỗ trợ **Autostart** cùng HĐH và cảnh báo desktop tức thì khi chặn rò rỉ.
- **Local AI & MCP Firewall (`127.0.0.1:8090`) + 1-Click Setup**: Bảo vệ trực tiếp **Cursor, Claude Code, Terminal (OpenAI/Anthropic SDK), Ollama & LiteLLM** với nút sao chép cấu hình 1-Click.
- **OS Keychain Native (`keyring`)**: Lưu token quản trị SOC trong Windows Credential Manager / macOS Keychain / Linux Secret Service — tuyệt đối không ghi secret ra file cấu hình. Xem hướng dẫn chi tiết tại [desktop/README.md](desktop/README.md).

### 3. 🧬 Deep AI Indirect Prompt Injection, Unicode Smuggling & DLP Nghị Định 13
- **Chống Prompt Injection & Giấu Lệnh Unicode**: Phát hiện & làm sạch/chặn **Unicode Tags (`U+E0000..U+E007F`)**, **Bidi Trojan overrides**, **Zero-Width steganography**, chỉ thị HTML/CSS ẩn, Markdown image exfiltration beacons, và câu lệnh chiếm quyền tiếng Anh/Việt (**0/10 False Positive** trên văn bản pháp lý tiếng Việt).
- **DLP Nghị Định 13 & Quét Bí Mật**: Tự động phát hiện và che/chặn khóa API (OpenAI, AWS, GitHub PAT, Cloudflare, Stripe), khóa riêng tư PEM, CCCD 12 số, MST, thẻ ngân hàng (kiểm định Luhn) — telemetry chỉ lưu `actor_hash` (SHA-256 có muối) và `evidence_digest` rút gọn.

### 4. 🔌 MCP Config Auditor & MCP Tool-Chain Runtime Guard
- **Kiểm Toán Cấu Hình MCP Đa HĐH**: Tự động quét cấu hình MCP của **Claude Desktop, Cursor, Windsurf, VS Code, Antigravity** trên Windows/macOS/Linux để phát hiện token ghi trần, lệnh shell nguy hiểm (`sh -c`, `cmd /c`), gói `npx -y ...@latest` không ghim phiên bản, và mount thư mục nhạy cảm (`~/.ssh`, `~/.aws`, `/`).
- **Runtime Tool-Chain Guard**: Chặn SSRF (`169.254.169.254`, `localhost`, `file://`), path traversal, shell injection, vượt ngưỡng gọi công cụ và chuỗi tấn công có trạng thái **Read-Sensitive → Outbound-Exfiltration**.

### 5. 📡 Cloudflare Radar CVE (KEV/EPSS), OSV.dev CycloneDX 1.5 SBOM & Air-Gapped PQC
- **Đối Chiếu Lỗ Hổng Không Nhiễu (`evonet-sec scan-sbom`)**: Sinh và đọc **CycloneDX 1.5 SBOM** đa hệ sinh thái (`PyPI`, `npm`, `Cargo`), tra cứu lô qua **OSV.dev `/v1/querybatch`** và chấm điểm rủi ro `0–100` theo **CISA KEV + FIRST EPSS + CVSS** (*Immediate Action KEV / High Priority / Watch List*).
- **Xác Thực Chữ Ký Hậu Lượng Tử Lai (`pqc-hybrid-v4`)**: Kiểm chứng **bit-for-bit** chữ ký kép **Ed25519 + NIST FIPS 204 ML-DSA-65** (miền `evonet-artifact-pqc-hybrid-v4:`) từ `portal.evonetai.cloud/api/security/threat-intel/latest.json` trên cả Python và Rust — hoạt động hoàn hảo ở chế độ **100% Air-Gapped / Offline**.

### 6. 🧪 Authorized Continuous Purple-Team & Remote SOC Console
- **Fail-Closed Target Authorization**: Tự động kiểm thử tấn công phòng thủ vào hệ thống loopback hoặc mục tiêu đã ký HMAC-SHA256 hợp lệ (chặn tuyệt đối quét trái phép tên miền ngoài với exit code `2`).
- **Lite (3 kịch bản Free) & Full (8 kịch bản Enterprise)**: Đánh giá tự động Canary, Recon Burst, Auth/Traversal, Prompt Injection RAG, Unicode Smuggling, MCP Exfil SSRF, PQC Replay và Denial-of-Wallet, xuất báo cáo JSON/HTML kèm đề xuất policy phòng thủ.
- **Prometheus & Grafana SOC**: `GET /_evonet_sec/metrics` khớp 100% 2 chiều với dashboard [deploy/grafana-security-soc.json](deploy/grafana-security-soc.json).

---

## 💼 So Sánh Phiên Bản Open-Core (Unified 1-License)

Mở khóa Pro và Enterprise bằng **chính xác 1 tệp `license.key` (`pqc-hybrid-v4`)** từ [portal.evonetai.cloud](https://portal.evonetai.cloud/#pricing) — dùng chung cho toàn bộ hệ sinh thái **EvoNet-Studio + EvoNet Desktop + EvoNet-Security** (Verify-Only 100%, không cần máy chủ license phụ).

| Tính năng bảo mật | Community (MIT — Miễn phí) | Pro (`security_shield`, `security_threat_intel`) | Enterprise (`+ security_edge_cf`, `+ security_purple_team`) |
| --- | :---: | :---: | :---: |
| Sidecar Reverse Proxy + Canary / Tarpit / Recon Shield | ✅ Đầy đủ | ✅ Đầy đủ | ✅ Đầy đủ |
| EvoNet Security Desktop App (Windows / Ubuntu / macOS, System Tray 24/7) | ✅ Đầy đủ | ✅ Đầy đủ | ✅ Đầy đủ |
| Prompt Injection & DLP Nghị định 13 chế độ **Sanitize** | ✅ Đầy đủ | ✅ Đầy đủ | ✅ Đầy đủ |
| Prompt Injection & DLP Nghị định 13 chế độ **Strict Block (`403`)** | ❌ | ✅ Đầy đủ | ✅ Đầy đủ |
| MCP Config Auditor & MCP Tool-Chain Runtime Guard | ✅ Đầy đủ | ✅ Đầy đủ | ✅ Đầy đủ |
| Multi-Pod **Redis HA** đồng bộ actor/policy (`EVONET_REDIS_URL`) | ❌ | ✅ Đầy đủ | ✅ Đầy đủ |
| Project Secret Scanner + CycloneDX 1.5 SBOM + OSV.dev | ✅ Cơ bản | ✅ + Radar KEV/EPSS | ✅ + Air-Gapped PQC |
| Bản tin Cloudflare Radar CVE ký **PQC Hybrid v4** | ✅ Baseline cục bộ | ✅ Đồng bộ trực tuyến | ✅ Online + Offline Bundle |
| Authorized **Purple-Team** CLI & 1-Click Self-Audit | ✅ **Lite (3 kịch bản)** | ✅ Lite (3 kịch bản) | ✅ **Full (8 kịch bản + JSON/HTML)** |
| Quản trị Cloudflare Edge (`security.evonetai.cloud` Policy / Reset Actor) | ✅ Health công khai | ✅ Xem trạng thái | ✅ Quản trị toàn phần |

---

## ⚙️ Cài Đặt & Triển Khai Nhanh

### 1. Chạy Ứng Dụng Desktop (Windows / Ubuntu / macOS)

```bash
git clone https://github.com/phonghhd/EvoNet-Security.git
cd EvoNet-Security/desktop

# Kiểm tra lõi Rust & giao diện Preact Zero-CDN
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test --manifest-path src-tauri/Cargo.toml
npm ci && npm run typecheck && npm test && npm run build

# Đóng gói bộ cài bản địa (Ubuntu cần: libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf)
npx tauri build --bundles deb   # Gói cài Ubuntu .deb (~4.37 MiB)
# npm run tauri:build           # Build đầy đủ cho HĐH hiện tại (.msi/.exe / .dmg / .deb/.AppImage)
```

### 2. Chạy CLI `evonet-sec` & Sidecar Reverse Proxy

```bash
pip install -e ".[dev]"

# Kiểm tra trạng thái bản quyền thống nhất (Verify-Only)
evonet-sec status --license ./license.key --json

# Khởi chạy Sidecar Reverse Proxy bảo vệ EvoNet-Studio / AI API
export EVONET_SECURITY_ADMIN_TOKEN="$(openssl rand -hex 32)"
evonet-sec serve --upstream http://127.0.0.1:7860 --host 127.0.0.1 --port 8090 --license ./license.key

# Quét CycloneDX 1.5 SBOM & đồng bộ Cloudflare Radar Threat Intel (PQC Verified)
evonet-sec scan-sbom --sbom ./sbom.cdx.json --offline --json
evonet-sec sync-radar --portal-url https://portal.evonetai.cloud/api/security/threat-intel/latest.json --json

# Chạy Authorized Purple-Team Self-Audit
evonet-sec purple-team --mode lite
evonet-sec purple-team --mode full --license ./license.key
```

### 3. Triển Khai Docker Compose Production (`USER 1000:1000`, Zero `:latest`)

```bash
export EVONET_UPSTREAM_URL="http://evonet-studio:8080"
export EVONET_SECURITY_ADMIN_TOKEN="$(openssl rand -hex 32)"
export EVONET_AGENT_DEFENSE_SALT="$(openssl rand -hex 32)"

# Single-Node Sidecar (tự mở khóa Pro/Enterprise theo ./license.key)
docker compose -f deploy/docker-compose.security-sidecar.yml up -d

# High Availability Multi-Pod kèm Redis Sync (Pro/Enterprise)
EVONET_REDIS_URL="redis://redis:6379/0" \
  docker compose -f deploy/docker-compose.security-sidecar.yml --profile ha up -d
```

### Bảng Endpoint Control Plane (`/_evonet_sec/*`)

| Endpoint | Xác thực | Chức năng |
| --- | --- | --- |
| `GET /_evonet_sec/health` | Công khai | Kiểm tra sức khỏe, edition, tier, trạng thái upstream (0 secret) |
| `GET /_evonet_sec/metrics` | Admin Token (`401` fail-closed) | Prometheus exposition khớp 100% 2 chiều với Grafana SOC |
| `GET /_evonet_sec/admin/status` | Admin Token | Bản quyền, `DefensePolicyV1`, counters, tùy chọn `?actor_hash=...` |
| `PUT /_evonet_sec/admin/policy` | Admin Token | Cập nhật policy nóng (khóa cổng Pro/Enterprise bằng `403`) |
| `POST /_evonet_sec/admin/reset-actor` | Admin Token | Gỡ khóa & đặt lại điểm rủi ro cho `actor_hash` |
| `POST /_evonet_sec/admin/license/reload` | Admin Token | Nạp nóng `license.key` mới không cần khởi động lại |
| `GET/POST /_evonet_sec/admin/threat-intel*` | Admin Token | Xem & đồng bộ Cloudflare Radar Threat Intel Snapshot |

---

## ☁️ Triển Khai Cloudflare Edge Auto-Deploy

Mỗi khi push lên nhánh `main`, workflow [`.github/workflows/ci-security.yml`](.github/workflows/ci-security.yml) tự động chạy toàn bộ kiểm thử, đồng bộ nguyên tử mọi secret mã hóa qua `wrangler deploy --secrets-file` và kiểm chứng live `GET /_evonet_sec/health` (tự bỏ qua an toàn trên PR và fork chưa nạp token).

Cấu hình tại **GitHub → Settings → Secrets and variables → Actions**:

| Loại | Tên biến | Bắt buộc | Mô tả |
| --- | --- | :---: | --- |
| **Secret** | `CLOUDFLARE_API_TOKEN` | ✅ | Quyền `Workers Scripts:Edit` (thêm `Zone:Workers Routes:Edit` khi dùng custom domain) |
| **Secret** | `CLOUDFLARE_ACCOUNT_ID` | ✅ | Account ID Cloudflare của bạn |
| **Secret** | `UPSTREAM_ORIGIN` | ✅ | URL origin thật cần bảo vệ, mã hóa ẩn hoàn toàn khỏi `wrangler.jsonc` (không đặt trùng domain Edge hay `localhost`) |
| **Secret** | `EVONET_SEC_ADMIN_TOKEN` | ✅ | Khóa quản trị 256-bit cho `/_evonet_sec/admin/*` (`openssl rand -hex 32`) |
| **Secret** | `ACTOR_HASH_SALT` | Khuyến nghị | Muối 256-bit cho băm ẩn danh Nghị định 13 / GDPR |
| **Secret** | `TURNSTILE_SECRET` & `TURNSTILE_HOSTNAMES` | Tùy chọn | Kiểm tra anti-bot Turnstile fail-closed (bắt buộc khai báo đủ cả 2 nếu bật) |
| **Secret** | `AGENT_DEFENSE_TARPIT_MS` | Tùy chọn | Độ trễ tarpit giới hạn (ms) khi bẫy AI scanner |
| **Variable** | `EDGE_CUSTOM_DOMAIN` | Tùy chọn | Subdomain Edge (ví dụ `security.evonetai.cloud`) gắn tự động qua `--domain` |
| **Variable** | `EDGE_SMOKE_URL` | Tùy chọn | URL kiểm chứng sau deploy (ví dụ `https://security.evonetai.cloud`) |

---

## 🛡️ CI/CD, Ma Trận 3 HĐH & Chuỗi Cung Ứng Bảo Mật

- **[`.github/workflows/ci-security.yml`](.github/workflows/ci-security.yml)**:
  - **`python-shield-and-purple`**: Chạy toàn bộ bộ kiểm thử Sidecar, Threat Intel & Purple-Team + xuất CycloneDX 1.5 SBOM (`sbom-security.cdx.json`).
  - **`edge-cloudflare-worker`**: Chạy `wrangler types`, `tsc --noEmit`, Miniflare SQLite `AgentDefenseDO` Vitest và `wrangler deploy --dry-run`.
  - **`docker-trivy-cosign`**: Kiểm định `USER 1000:1000`, quét **Trivy `CRITICAL,HIGH` (`exit-code: "1"`) nghiêm ngặt trước khi push**, build multi-arch `linux/amd64,linux/arm64` lên GHCR và ký **Sigstore Cosign keyless**.
  - **`deploy-edge-cloudflare`**: Cô lập tuyệt đối khỏi PR (`if: github.event_name != 'pull_request'`), đồng bộ secret nguyên tử `--secrets-file` & smoke test live.
- **[`.github/workflows/build-security-desktop.yml`](.github/workflows/build-security-desktop.yml)**:
  - Kiểm định Rust `clippy -D warnings` + `cargo test` + Preact `< 500 KB` budget + xuất CycloneDX 1.5 SBOM (`sbom-security-desktop.cdx.json`).
  - Ma trận đóng gói đa nền tảng **Ubuntu (`ubuntu-22.04` → `.deb` / `.AppImage`)**, **macOS (`aarch64-apple-darwin` → `.dmg`)**, và **Windows (`x86_64-pc-windows-msvc` → `.msi` / `.exe`)** kèm cổng kích thước `< 15 MB` và `SHA256SUMS.txt`.

---

## 📁 Cấu Trúc Mã Nguồn

```text
evonet-security/
├── evonet_security/                        # Lõi Python Sidecar, Threat Intel & Purple-Team CLI
│   ├── edition.py                          # Verify-Only Unified 1-License Gate (pqc-hybrid-v4 / Ed25519 / Schnorr)
│   ├── sidecar_proxy.py                    # Pure ASGI Reverse Proxy, Canary, Prompt Injection, MCP Guard, Redis HA
│   ├── threat_intel.py                     # Cloudflare Radar v4 Client, OSV.dev Batch Correlator & PQC Artifact Verifier
│   ├── purple_cli.py                       # Authorized Purple-Team Runner (Lite 3 / Full 8)
│   └── cli.py                              # CLI entry point `evonet-sec`
├── edge-cloudflare/                        # Standalone Cloudflare Workers Edge Reverse Proxy
│   ├── wrangler.jsonc                      # Cấu hình SQLite AgentDefenseDO (0 plaintext UPSTREAM_ORIGIN)
│   ├── src/                                # Proxy, Canary/Tarpit, Turnstile fail-closed, Policy Cache
│   └── test/edge_proxy.test.ts             # Kiểm thử Miniflare SQLite DO thực tế
├── desktop/                                # EvoNet Security Desktop App (Windows / Ubuntu / macOS — < 15 MB)
│   ├── crates/sec-core/                    # 8 module Rust thuần (PQC FIPS 204, DLP, MCP Auditor, SBOM/KEV, Local Proxy)
│   ├── src-tauri/                          # Tauri v2 Shell: System Tray 24/7, Autostart, OS Keychain, 23 IPC commands
│   └── src/                                # Giao diện Dark SOC 6 màn hình (Preact + TS Zero-CDN, 101 KiB)
├── contracts/                              # Hợp đồng JSON Schema chuẩn `evonet-security/v1` & sample policy
├── deploy/                                 # Hardened Dockerfile (UID 1000), Compose HA, Grafana SOC Dashboard JSON
├── tests/                                  # Bộ kiểm thử Python toàn diện (Edition, Sidecar, Threat Intel, Purple-Team, CI)
├── .github/workflows/                      # ci-security.yml & build-security-desktop.yml
└── LICENSE                                 # MIT License
```

---

## 📊 Số Liệu Đo Kiểm Thực Tế (Zero-Mock — Local & Miniflare)

| Hạng mục kiểm định EvoNet-Security | Số liệu thực đo | Ghi chú |
| :--- | :--- | :--- |
| **Bộ kiểm thử tự động (`make test-security`)** | **`59 / 59 PASSED`** (`0` cảnh báo) | `14` Python + `5` Edge Miniflare SQLite DO + `23` Rust `sec-core` + `9` Rust `src-tauri` + `8` Preact UI & `23/23` IPC parity |
| **Tương thích PQC Hybrid v4 đa ngôn ngữ** | **Bit-for-bit `PASSED`** | Kiểm chứng chéo **Portal TS ↔ Python ↔ Rust `sec-core`** (`Ed25519 + NIST FIPS 204 ML-DSA-65`) cho cả `license.key` & Threat Intel |
| **Authorized Purple-Team (Full 8 kịch bản)** | **`8/8 PASS` \| `0/10` FP (`0.00%`)** | Độ trễ phòng thủ Sidecar `p50 = 0.62 ms` / `p95 = 2.13 ms` trên bộ văn bản pháp lý tiếng Việt |
| **Gói cài đặt Ubuntu Desktop (`.deb`)** | **`4.37 MiB`** (`4,582,490 bytes`) | Dưới xa trần `< 15 MB`; binary release Rust **`9.65 MiB`** (`opt-level="z"`, LTO, strip) |
| **Giao diện Desktop Preact Zero-CDN** | **`101.36 KiB`** (`103,789 bytes`) | Dưới xa trần `< 500 KB` (`14.99 kB` CSS + `88.80 kB` JS; 0 external CDN) |
| **Độ phủ CycloneDX 1.5 SBOM (`sbom-security`)** | **`935` thành phần** | `Cargo: 625` · `npm: 302` · `PyPI: 8` · Kiểm toán Supply-Chain `6/6 PASS (0 warning)` |

---

## 🌐 Hệ Sinh Thái EvoNet AI

- **[vietnamese-ai](https://github.com/phonghhd/vietnamese-ai)** — Core AI & Cryptography Framework thuần tiếng Việt (`v31.3.0`).
- **[EvoNet-Studio](https://github.com/phonghhd/EvoNet-Studio)** — Nền tảng LLMOps & Fine-Tuning Đa Chip (Pure Native Zero-Gradio).
- **[EvoNet-Desktop](https://github.com/phonghhd/EvoNet-Desktop)** — Ứng dụng AI Copilot siêu nhẹ (`< 15 MB`) cho Windows / macOS / Ubuntu.
- **[EvoNet Portal](https://portal.evonetai.cloud)** — Cổng Bản quyền Hậu Lượng Tử (`pqc-hybrid-v4`) & Threat Intel Feed.

## 📜 License

Dự án phát hành theo giấy phép **MIT License** — xem tệp [LICENSE](LICENSE).

---

## 💖 Ủng Hộ Dự Án (Donate)

- **Ngân hàng:** MB BANK
- **Số tài khoản:** 0948622661
- **Tên người thụ hưởng:** HUYNH DUONG PHONG
- **Nội dung:** Donate EvoNet Security
