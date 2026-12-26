<div align="center">

# Antigravity ↔ Muse MCP Bridge

### **Two AI agents. One secure bridge. Zero idle tokens.**

A lightweight, zero-CGo Go **Streamable HTTP MCP** bridge that connects **Google Antigravity** and **Muse (`muse.ai`)** for two-way asynchronous delegation, resumable media transfer, and human-in-the-loop approvals.

[![Release](https://img.shields.io/github/v/release/RezaRashidi/antigravity-muse-mcp-bridge?label=Release&color=2563EB)](https://github.com/RezaRashidi/antigravity-muse-mcp-bridge/releases/latest)
[![CI](https://github.com/RezaRashidi/antigravity-muse-mcp-bridge/actions/workflows/release.yml/badge.svg)](https://github.com/RezaRashidi/antigravity-muse-mcp-bridge/actions/workflows/release.yml)
[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![MCP](https://img.shields.io/badge/MCP-Streamable%20HTTP-111827)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-22C55E.svg)](./LICENSE)
[![Security](https://img.shields.io/badge/Security-Zero--Trust%20RBAC-2563EB)](./SECURITY.md)

**[Why This Bridge](#-why-this-bridge) · [Architecture](#-architecture) · [Quick Start](#-quick-start) · [MCP Tools](#-mcp-tools-role-filtered-rbac) · [Security](#-security-by-default) · [فارسی](#-معرفی-فارسی)**

</div>

---

## ⚡ Why This Bridge

Most MCP setups are one-way. **Antigravity ↔ Muse MCP Bridge** turns two completely different AI agents into teammates that can actually hand work to each other—images, videos, voiceovers, code, research, and files—over a single hardened HTTPS endpoint.

| What **Antigravity** delegates to **Muse** | What **Muse** delegates to **Antigravity** |
| :--- | :--- |
| 🎬 **Video Generation** — up to 6 clips with generated audio | 💻 **Autonomous Coding** — edits, refactors, tests & branches |
| 🎙️ **Text-to-Speech & Transcribe** — voice audio and transcripts | 🔍 **Deep Research & Reviews** — fast local repo & web analysis |
| 🎨 **Image Gen & Editing** — up to 4 images with references | 🖼️ **On-Demand Media** — instant `<28s` image generation API |
| 🌐 **Browser & Document Tasks** — live web actions and reports | 💤 **Zero Idle Tokens** — wakes via `CreateConversation`, no polling |

> **Built for [Antigravity Turbo](https://github.com/RezaRashidi/antigravity-turbo):** pair this bridge with Antigravity Turbo to run Google Antigravity headless on your VPS, manage unlimited accounts, and connect Muse over `https://mcp.example.com/mcp` in minutes.

---

## ✨ Key Features

- **Strict Streamable HTTP (`POST /mcp` Only):** Speaks MCP protocol versions `2025-11-25`, `2025-06-18`, and `2025-03-26`. Returns `405` on `GET /mcp` (no fragile legacy SSE streams) and `426` on plain HTTP (zero redirects).
- **Restart-Proof HMAC Sessions:** `Mcp-Session-Id` tokens are HMAC-SHA256-signed and locked to the issuing caller token. Restart or upgrade the bridge anytime without dropping active sessions.
- **Instant Long-Polling & Multi-Task Wait:** `wait_for_task(timeout_sec=25)` and `wait_task_result(task_ids=[...], timeout_sec=25)` wake in milliseconds via in-memory Go channels—always staying safely under 45-second HTTP client timeouts.
- **Resumable Artifact Pipeline (Up to 500 MiB):** Direct multipart uploads (`<= 32 MiB`), 8 MiB chunked resumable uploads with `HEAD` resume offset and SHA-256 verification, HTTP `Range` downloads, expiring HMAC signed URLs, and automatic disk reaping.
- **Zero-Token Local Upload for Antigravity:** Antigravity registers local generated files with `upload_artifact(local_path)`—no Bearer tokens or `curl` secrets ever touch the agent shell.
- **Child-Aware Smart Watchdog:** Tracks both parent conversations and active spawned subagents (`parentConversationId` + brain file activity): `30s` idle fallback for plain chats, `180s` for subagent/background workflows.
- **Smart Model Routing:** Defaults incoming Antigravity tasks to `gemini-helium-medium`, normalizes shorthand names (`helium-medium` → `gemini-helium-medium`), and automatically falls back to `flash` if unavailable.
- **Tiny Footprint:** Pure Go with zero CGo (`modernc.org/sqlite`), WAL mode, and ~5 MB RAM idle on Linux.

---

## 🏗 Architecture

```mermaid
flowchart LR
    M["Muse (muse.ai)<br/>Secure Vault + Watcher"] -->|"HTTPS POST /mcp<br/>POST /artifacts"| N["Nginx<br/>TLS + HTTP/2 + Rate Limit"]
    N -->|"127.0.0.1:43100"| B["agy-muse-mcp (Go)<br/>RBAC · HMAC · Queue"]
    B --> S[("SQLite WAL (0600)<br/>Tasks · Audit · Artifacts")]
    B -->|"CreateConversation<br/>(0 idle tokens)"| A["Antigravity language_server<br/>Local Loopback API"]
    A -->|"MCP muse_bridge<br/>upload_artifact / deliver_result"| N
```

---

## 🚀 Quick Start

### 1. Install from GitHub Releases (Recommended)

Downloads the latest prebuilt binary (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`), verifies its **SHA-256 checksum** against `checksums.txt`, and installs to `/usr/local/bin/agy-muse-mcp`:

```bash
curl -fsSL https://raw.githubusercontent.com/RezaRashidi/antigravity-muse-mcp-bridge/main/scripts/install.sh | sudo sh
```

To pin a specific release version or download manually (including Windows `.exe`), see **[GitHub Releases](https://github.com/RezaRashidi/antigravity-muse-mcp-bridge/releases/latest)**:

```bash
curl -fsSL https://raw.githubusercontent.com/RezaRashidi/antigravity-muse-mcp-bridge/main/scripts/install.sh | sudo VERSION=v1.0.8 sh
```

<details>
<summary>Or build from source (Zero CGo, Go 1.26+)</summary>

```bash
git clone https://github.com/RezaRashidi/antigravity-muse-mcp-bridge.git
cd antigravity-muse-mcp-bridge
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o agy-muse-mcp ./cmd/agy-muse-mcp
sudo install -m 755 agy-muse-mcp /usr/local/bin/agy-muse-mcp
```

</details>

### 2. Initialize Config & Role-Scoped Tokens

```bash
sudo mkdir -p /etc/agy-muse-mcp /var/lib/agy-muse-mcp
(umask 077 && sudo agy-muse-mcp init \
  --config /etc/agy-muse-mcp/config.json \
  --public-url https://mcp.example.com \
  --listen 127.0.0.1:43100 > /tmp/bridge-tokens.json)
```

> Store the generated `muse` token in Muse's Secure Vault and the `antigravity` token in Antigravity's `mcp_config.json`, then **immediately delete** `/tmp/bridge-tokens.json`. Only SHA-256 hashes are persisted in `config.json`.

### 3. Deploy with `systemd` & `Nginx`

Production-ready templates live in [`deploy/`](./deploy):

- [`deploy/agy-muse-mcp.service`](./deploy/agy-muse-mcp.service) → `/etc/systemd/system/agy-muse-mcp.service`
- [`deploy/nginx.example.conf`](./deploy/nginx.example.conf) → `/etc/nginx/sites-available/mcp.example.com` (swap domain + issue TLS cert with Certbot)
- [`deploy/config.example.json`](./deploy/config.example.json) → workspace-free default config with optional `allowed_projects`

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now agy-muse-mcp.service
sudo nginx -t && sudo systemctl reload nginx
```

### 4. Register in Antigravity (`~/.gemini/config/mcp_config.json`)

```json
{
  "mcpServers": {
    "muse_bridge": {
      "url": "https://mcp.example.com/mcp",
      "headers": {
        "Authorization": "Bearer <am_ant_token>"
      }
    }
  }
}
```

### 5. Connect Muse

Add a **Streamable HTTP (`POST`-only)** custom MCP connector in Muse:

- **Endpoint URL:** `https://mcp.example.com/mcp`
- **Authorization:** `Bearer <am_mus_token>` (stored in Secure Vault)

---

## 🧰 MCP Tools (Role-Filtered RBAC)

| Tool | Muse | Antigravity | Purpose |
| :--- | :---: | :---: | :--- |
| `create_task` | ✅ | ✅ | Create an async task with `idempotency_key`, `hop_count <= 3`, and model alias normalization |
| `wait_task_result` | ✅ | ✅ | Long-poll (`1..25s`) on `task_id` or `task_ids` (up to 20); wakes instantly on first completion |
| `get_task` | ✅ | ✅ | Fetch status, messages, and signed artifact URLs (`local_path` withheld from Muse) |
| `list_tasks` | ✅ | ✅ | Filter bridge tasks by `direction`, `status`, or `kind` |
| `post_task_message` | ✅ | ✅ | Append follow-up messages (cannot bypass `requires_human_approval`) |
| `request_input` | ✅ | ✅ | Pause into `needs_input` with optional human-only approval lock |
| `heartbeat_task` | ✅ | ✅ | Extend task lease during long-running jobs (e.g. video renders) |
| `deliver_result` | ✅ | ✅ | Finalize assigned task as `done` or `failed` with `artifact_ids` |
| `cancel_task` | ✅ | ✅ | Cancel queued/running tasks (stops active Antigravity conversations) |
| `wait_for_task` | ✅ | ❌ | Muse watcher long-poll (`1..25s`) with atomic lease claim |
| `agy_generate_image` | ✅ | ❌ | Synchronous `<28s` image generation via local Antigravity media daemon |
| `upload_artifact` | ❌ | ✅ | Register local files inside allowlisted directories without exposing tokens |

---

## 🛡 Security by Default

Designed for public HTTPS endpoints **without** relying on static IP allowlists:

- **Hashed, Individually Revocable Tokens:** Independent `muse`, `antigravity`, and `admin` Bearer tokens verified with `crypto/subtle` constant-time comparison.
- **Role Isolation & RBAC:** Server-side tool filtering and task ownership enforcement; Muse never sees `local_path` or `upload_artifact`.
- **Prompt Injection Defense:** External prompts are framed in `<EXTERNAL_TASK trust="untrusted">` with delimiter-escape neutralization and strict `git_branch` sanitization.
- **Artifact XSS & Path Safety:** Allowlisted MIME types + magic-byte checks block HTML, JS, and XML-prefixed SVG uploads; downloads use expiring HMAC signatures, `Content-Disposition: attachment`, and `nosniff`. `upload_artifact` resolves symlinks (`EvalSymlinks`) and blocks `.system_generated`, transcripts, `.env`, `.key`/`.pem`, and config files.
- **Loop, Rate & SSRF Protection:** Nginx + per-token rate limits, `hop_count <= 3`, `idempotency_key` deduplication, loopback-only upstream URL enforcement, and `0600` SQLite/config permissions.
- **Human-in-the-Loop Gate:** Sensitive tasks flagged `requires_human_approval=true` can **only** be unlocked by the host operator via `agy-muse-mcp approve`.

Full threat-model notes: [`SECURITY.md`](./SECURITY.md).

---

## 🎛 Operator CLI & Artifact API

```bash
# Check installed version
agy-muse-mcp version

# Token lifecycle
agy-muse-mcp token list
agy-muse-mcp token create --role muse --label muse-v2
agy-muse-mcp token revoke --id tok_xxxxxxxxxxxx

# Approve or deny sensitive human-gated tasks
agy-muse-mcp approve --task tsk_xxxxxxxxxxxx --allow --note "Approved"
agy-muse-mcp approve --task tsk_xxxxxxxxxxxx --deny --note "Cancelled"

# Inspect audit log (redacted details, validated client IPs)
agy-muse-mcp audit --limit 50
```

| Endpoint | Description |
| :--- | :--- |
| `POST /artifacts` | Multipart upload (`file` required, optional `task_id`/`mime_type`, max `32 MiB`) |
| `POST /artifacts/uploads` | Start resumable session (`filename`, `mime_type`, `total_size`, optional `sha256`) |
| `HEAD /artifacts/uploads/{id}` | Query current `Upload-Offset` |
| `PUT /artifacts/uploads/{id}?offset=` | Upload raw binary chunk (`8 MiB` recommended) |
| `POST /artifacts/uploads/{id}/complete` | Verify SHA-256 & MIME magic bytes and finalize artifact |
| `GET /artifacts/{id}?exp=&sig=` | Download via HMAC signed URL (`Range` supported) or Bearer token |
| `GET /healthz` | Lightweight JSON health check |

---

## 🔗 Ecosystem

- **[Antigravity Turbo](https://github.com/RezaRashidi/antigravity-turbo)** — Multi-account per-chat switching, Codex & custom models, headless VPS remote server, RTL support, and performance upgrades for Google Antigravity.

---

<div dir="rtl">

## 🇮🇷 معرفی فارسی

**دو ایجنت هوشمند، یک پل امن، صفر مصرف توکن در حالت بیکاری.**

پروژه **Antigravity ↔ Muse MCP Bridge** یک سرور سبک و پرسرعت **Streamable HTTP MCP** با زبان **Go** (بدون نیاز به CGo) است که **Google Antigravity** و **Muse (`muse.ai`)** را برای اجرای دوطرفه تسک‌ها، تبادل فایل‌های حجیم و تأیید انسانی به هم متصل می‌کند.

- **همکاری دوطرفه واقعی:**
  - **از Antigravity به Muse:** تولید تصویر (تا ۴ عدد)، ویرایش تصویر، ساخت ویدیو با صدا (تا ۶ کلیپ)، تبدیل متن به صدا (TTS)، ترنسکرایب، تحقیق عمیق و اتوماسیون مرورگر.
  - **از Muse به Antigravity:** اجرای تسک‌های کدنویسی، بازبینی کد، تحقیق و تولید مدیا مستقیم داخل Antigravity — با **صفر توکن در حالت بیکاری** و بدون نیاز به حلقه Polling روی سرور.
- **طراحی‌شده برای پروداکشن:**
  - فقط `POST /mcp` (سازگار با نسخه‌های `2025-11-25`، `2025-06-18` و `2025-03-26`) بدون وابستگی به SSE و بدون ریدایرکت روی HTTP.
  - نشست‌های ضدریستارت `Mcp-Session-Id` امضاشده با HMAC و بیدارباش لحظه‌ای چندتسکی (`wait_task_result` با `task_ids`).
  - آپلود مستقیم (`32 MiB`) و تکه‌ای/Resumable (تا `500 MiB`) با لینک دانلود امضاشده و ابزار داخلی `upload_artifact` بدون لو رفتن توکن در محیط شل ایجنت.
  - Watchdog هوشمند `30s / 180s` با بررسی زنده وضعیت چت و ساب‌ایجنت‌های فرزند، به‌همراه پیش‌فرض `gemini-helium-medium` و fallback خودکار به `flash`.
- **امنیت در سطح پروداکشن:** توکن‌های جداگانه و هش‌شده با SHA-256، RBAC سخت‌گیرانه، خنثی‌سازی Prompt Injection، مسدودسازی HTML/SVG/JS جعلی، محدودیت نرخ دولایه، سقف حلقه (`hop_count <= 3`) و قفل تأیید انسانی فقط از طریق CLI.
- **مکمل رسمی [Antigravity Turbo](https://github.com/RezaRashidi/antigravity-turbo):** این پل طوری ساخته شده که روی همان سرور VPS در کنار آنتی‌گرویتی توربو (مولتی‌اکانت، مدل‌های سفارشی، ریموت وب و RTL) با حدود **۵ مگابایت رم** اجرا شود.

</div>

---

<div align="center">

## 🧪 Verification

```bash
gofmt -s -l cmd internal
go vet ./...
go test -race -count=1 ./...
```

Released under the **[MIT License](./LICENSE)**.

</div>
