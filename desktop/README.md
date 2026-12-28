<div align="center">
  <h1>🛡️ EvoNet Security Desktop</h1>
  <p><b>Lightweight (&lt; 15 MB) Cross-Platform AI &amp; MCP Endpoint Firewall — Windows, Ubuntu &amp; macOS</b></p>
  <p><em>Chạy ngầm System Tray 24/7. Bảo vệ Cursor, Claude Code, Ollama &amp; MCP cục bộ. Xác thực PQC FIPS 204.</em></p>

  <img src="https://img.shields.io/badge/Shell-Tauri%20v2%20%2B%20Rust-f97316" alt="Tauri v2 + Rust">
  <img src="https://img.shields.io/badge/UI-Preact%20Zero--CDN%20(101%20KiB)-0ea5e9" alt="Preact Zero-CDN">
  <img src="https://img.shields.io/badge/Ubuntu%20.deb-4.37%20MiB-10b981" alt="Ubuntu deb Size">
  <img src="https://img.shields.io/badge/PQC-FIPS%20204%20ML--DSA--65-purple" alt="PQC FIPS 204">
  <img src="https://img.shields.io/badge/Tests-40%2F40%20Passed-brightgreen" alt="Tests">
</div>

---

**EvoNet Security Desktop** là ứng dụng bảo mật bản địa nằm trong kho mã nguồn [**EvoNet-Security**](../README.md), đóng gói siêu nhẹ cho **Windows (`.msi`/`.exe`)**, **macOS (`.dmg`)** và **Ubuntu/Linux (`.deb`/`.AppImage`)**. Toàn bộ logic phòng thủ chạy ở tầng **Rust thuần (`sec-core`)**, lưu khóa bí mật trong **OS Keychain (`keyring`)** và dùng chung **1 file `license.key` (`pqc-hybrid-v4`)** với EvoNet-Studio & EvoNet Desktop.

---

## ✨ 6 Màn Hình Trung Tâm Bảo Vệ 24/7

| # | Phân khu | Chức năng cốt lõi |
| :-: | --- | --- |
| **1** | **📊 Tổng quan 24/7** | Bật/tắt Local AI Firewall & Tự khởi động cùng HĐH (Autostart), đếm mối đe dọa thời gian thực, nhật ký Nghị định 13 (chỉ lưu `actor_hash` & `evidence_digest`, 0 PII/secret thô) |
| **2** | **🔥 AI & MCP Firewall** | Reverse proxy cục bộ `127.0.0.1:8090` chặn/che API key, PEM, CCCD/MST/Luhn, Prompt Injection & Unicode Smuggling; kèm nút **Sao chép Cấu hình 1-Click** cho Cursor, Claude Code, Terminal & Ollama |
| **3** | **🔌 MCP Config Auditor** | Tự tìm và kiểm toán file cấu hình MCP trên Windows/macOS/Linux (Claude Desktop, Cursor, Windsurf, VS Code, Antigravity) phát hiện token ghi trần, `npx @latest`, lệnh shell và mount nhạy cảm |
| **4** | **🔍 Project & SBOM/CVE** | Chọn thư mục dự án trên máy → quét lộ bí mật, sinh CycloneDX 1.5 SBOM (`npm`/`Cargo`/`PyPI`) và đối chiếu **OSV.dev + Cloudflare Radar KEV/EPSS** theo thang điểm `0–100` |
| **5** | **📡 Threat Intel Radar** | Đồng bộ trực tuyến từ `portal.evonetai.cloud` hoặc nạp file **Air-Gapped `.json`**, xác thực chữ ký **PQC Hybrid v4 (`Ed25519 + ML-DSA-65`)** trực tiếp trong Rust |
| **6** | **🧪 Purple-Team & SOC** | Chạy **Self-Audit 1-Click** (Lite 3 kịch bản Free / Full 8 kịch bản Enterprise + xuất JSON/HTML), quản trị `security.evonetai.cloud` qua OS Keychain và nạp `license.key` |

---

## 🛠️ Phát Triển, Kiểm Thử & Đóng Gói

### Yêu cầu môi trường
- **Rust** (`>= 1.85`, đã kiểm định `1.95.0`) + `clippy` · **Node.js** (`>= 20`, đã kiểm định `22.x`)
- **Ubuntu/Debian** *(khi build bộ cài `.deb`/`.AppImage`)*:
  ```bash
  sudo apt-get install -y libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf
  ```

### Kiểm thử toàn phần (0 phút GitHub Actions)
```bash
cd desktop

# 1. Rust Core (sec-core: 23 tests) & Tauri Native Shell (src-tauri: 9 tests)
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml

# 2. Preact UI TypeScript, 8/8 unit & 23/23 IPC parity tests, build Zero-CDN (< 500 KB)
npm ci
npm run typecheck
npm test
npm run build
```

### Chạy phát triển & Đóng gói bộ cài đặt
```bash
# Chạy chế độ phát triển (hot-reload UI + Tauri v2)
npm run tauri:dev

# Đóng gói Ubuntu .deb (thực đo 4.37 MiB; binary release 9.65 MiB)
npx tauri build --bundles deb

# Đóng gói đầy đủ cho HĐH hiện tại (.msi/.exe Windows, .dmg macOS, .deb/.AppImage Ubuntu)
npm run tauri:build
```

---

## 📁 Cấu Trúc Thư Mục

```text
desktop/
├── Cargo.toml                      # Workspace tối ưu dung lượng (opt-level="z", lto, strip)
├── package.json & vite.config.ts   # Preact + TypeScript + Vite (127.0.0.1:1421, Zero-CDN)
├── crates/sec-core/                # Lõi bảo mật Rust thuần (Verify-Only PQC, DLP, MCP, SBOM, Proxy, Purple, SOC)
├── src-tauri/                      # Vỏ native Tauri v2 (System Tray 24/7, Autostart, OS Keychain, 23 IPC commands)
├── src/                            # Giao diện Dark SOC 6 phân khu (App.tsx, components/*, lib/ipc.ts)
└── scripts/run-tests.mjs           # Bộ kiểm thử UI & xác minh 23/23 IPC parity tự động
```
