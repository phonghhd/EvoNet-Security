# 🛡️ EvoNet Security Desktop (`evonet-security/desktop/`)

**Ứng dụng Bảo mật AI & MCP Đa nền tảng (`< 15 MB`) cho Windows, Ubuntu & macOS** — xây dựng bằng **Tauri v2 + Rust (`sec-core`) + Preact/TypeScript Zero-CDN**.

---

## ✨ 6 Trung tâm Bảo vệ 24/7 (Chạy ngầm System Tray)

1. **Tổng quan 24/7 (`Dashboard`)**: Theo dõi trạng thái lá chắn cục bộ & Cloudflare Edge, bật/tắt nhanh **Local AI Firewall** và **Tự khởi động cùng hệ điều hành (Autostart)**, nhật ký sự kiện chuẩn **Nghị định 13** (chỉ ghi `actor_hash` & `evidence_digest`, không lưu PII/secret thô).
2. **AI & MCP Firewall (`127.0.0.1:8090`)**: Proxy thuần Rust tốc độ cao chặn/làm sạch rò rỉ Secret (OpenAI, AWS, GitHub, PEM), DLP Nghị định 13 (CCCD, MST, thẻ Luhn), Indirect Prompt Injection & Unicode Tag Smuggling. Đi kèm nút **Sao chép Cấu hình 1-Click** cho **Cursor, Claude Code, Terminal (OpenAI/Anthropic SDK) và Ollama/LiteLLM**.
3. **MCP Config Auditor**: Tự động tìm và kiểm toán file cấu hình MCP trên Windows/macOS/Linux (Claude Desktop, Cursor, Windsurf, VS Code, Antigravity), phát hiện token ghi trần, lệnh shell nguy hiểm, gói `npx @latest` không ghim và mount thư mục nhạy cảm (`~/.ssh`, `~/.aws`, `/`).
4. **Quét Dự án & CycloneDX 1.5 SBOM / CVE**: Quét thư mục dự án phát hiện secret lộ, tự sinh **CycloneDX 1.5 SBOM** (`package-lock.json`, `Cargo.lock`, `requirements.txt`, `pyproject.toml`) và đối chiếu **OSV.dev + Cloudflare Radar KEV/EPSS** theo thang rủi ro `0–100`.
5. **Threat Intel Radar (PQC Hybrid v4)**: Kéo bản tin từ `https://portal.evonetai.cloud/api/security/threat-intel/latest.json` hoặc nạp file **Air-Gapped/Offline `.json`**, xác thực chữ ký **Ed25519 + NIST FIPS 204 ML-DSA-65** trực tiếp trong Rust.
6. **Purple-Team Self-Audit, Remote SOC & Bản quyền Thống nhất**:
   - Chạy kiểm thử tấn công tự vệ 1-Click (**Lite 3 kịch bản** Free / **Full 8 kịch bản** Enterprise + xuất báo cáo JSON/HTML).
   - Quản trị trực tiếp Cloudflare Edge Shield (`https://security.evonetai.cloud`) với admin token lưu an toàn trong **OS Keychain** (`keyring` — không ghi ra đĩa).
   - Nạp chung **1 file `license.key` (`pqc-hybrid-v4`)** với `EvoNet-Studio` và `EvoNet Desktop` (chế độ **Verify-Only**).

---

## 🛠️ Lệnh Phát triển, Kiểm thử & Đóng gói

### Yêu cầu môi trường
- **Rust** (`>= 1.85`, đã kiểm định trên `1.95.0`) + `clippy`
- **Node.js** (`>= 20`, đã kiểm định trên `22.x`)
- **Ubuntu/Debian** (khi build `.deb`/`.AppImage`):
  ```bash
  sudo apt-get install -y libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf
  ```

### Kiểm thử toàn phần (0 phút GitHub Actions)
```bash
cd /home/phong/EvoNet-EcoSystem/evonet-security/desktop

# 1. Rust Core (sec-core) & Tauri Native Shell (src-tauri)
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml

# 2. Frontend Preact Zero-CDN (< 500 KB) & 23/23 IPC Contract Parity
npm ci
npm run typecheck
npm test
npm run build
```

### Chạy phát triển & Đóng gói bộ cài đặt
```bash
# Chạy chế độ phát triển (hot-reload UI + Rust Tauri)
npm run tauri:dev

# Đóng gói gói cài Ubuntu .deb (thực tế ~4.37 MiB, binary release ~9.65 MiB)
npx tauri build --bundles deb

# Đóng gói đầy đủ cho HĐH hiện tại (Windows .msi/.exe, macOS .dmg, Ubuntu .deb/.AppImage)
npm run tauri:build
```

---

## 📊 Dung lượng & Tiêu chuẩn Kiểm định Thực tế
- **Binary Release Rust (`evonet-security-desktop`)**: `9.65 MiB` (`< 15 MB`)
- **Gói cài đặt Ubuntu `.deb`**: `4.37 MiB` (`< 15 MB`)
- **Gói UI Preact Zero-CDN (`dist/assets`)**: `101.36 KiB` thô (`< 500 KB`, zero external CDN)
- **Kiểm thử tự động**: `23/23` `sec-core` (bao gồm verify chéo **Python ↔ Rust `pqc-hybrid-v4`**) + `9/9` `src-tauri` + `8/8` Frontend & `23/23` IPC Parity PASS (`0` cảnh báo).
