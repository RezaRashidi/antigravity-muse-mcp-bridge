# Antigravity-Muse MCP Bridge

A standalone, zero-CGo Go Streamable HTTP MCP bridge connecting **Google Antigravity** and **Muse (`muse.ai`)** for bidirectional async task delegation, resumable artifact transfers up to 500 MiB, and CLI-enforced human approval gates.

[![Release](https://img.shields.io/github/v/release/RezaRashidi/antigravity-muse-mcp-bridge?label=Release&color=2563EB)](https://github.com/RezaRashidi/antigravity-muse-mcp-bridge/releases/latest)
[![CI](https://img.shields.io/github/actions/workflow/status/RezaRashidi/antigravity-muse-mcp-bridge/release.yml?label=Release%20CI)](https://github.com/RezaRashidi/antigravity-muse-mcp-bridge/actions/workflows/release.yml)
[![Go](https://img.shields.io/badge/Go-1.26.12%2B-00ADD8)](https://go.dev/)
[![MCP](https://img.shields.io/badge/MCP-Streamable%20HTTP-111827)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-22C55E.svg)](./LICENSE)

[Capabilities](#capabilities) | [Muse Limits](#muse-operational-limits) | [Muse Rules](./docs/MUSE.md) | [Architecture](#architecture) | [Quick Start](#quick-start) | [MCP Tools](#mcp-tools) | [Security Model](#security-model) | [CLI & HTTP API](#cli--http-api) | [فارسی](#معرفی-فارسی)

---

## Capabilities

Antigravity and Muse run in separate environments with different strengths. This bridge exposes a single authenticated HTTPS endpoint so either side can delegate work, stream large binary artifacts, and await completion without polling loops or shell-exposed credentials.

| Antigravity -> Muse | Muse -> Antigravity |
| :--- | :--- |
| **Video Generation**: multi-clip video renders (up to 6 clips) with generated audio | **Repository Engineering**: file edits, refactors, test runs, and isolated git branches |
| **Speech & Transcription**: TTS voiceovers and audio-to-text transcripts | **Codebase & Web Analysis**: local repository inspection, audits, and technical reviews |
| **Image Generation & Editing**: up to 4 images per job with reference inputs | **Synchronous Image API**: direct `<28s` image generation via local Antigravity daemon |
| **Browser & Document Automation**: live web workflows and structured reports | **Zero Idle Token Usage**: wakes Antigravity on demand via `CreateConversation` |

### Core Design

- **Streamable HTTP Only (`POST /mcp`)**: Supports MCP versions `2025-11-25`, `2025-06-18`, and `2025-03-26`. Returns `405` on `GET /mcp` (no fragile SSE streams) and `426` on plain HTTP (no redirects).
- **Restart-Safe Sessions with Persisted Revocation**: `Mcp-Session-Id` values are HMAC-SHA256-signed, bound to the issuing `TokenID` (`24h` TTL), survive service restarts, and persist `DELETE /mcp` revocations in SQLite.
- **Channel-Backed Long-Polling**: `wait_for_task` and `wait_task_result` (single task or up to 20 `task_ids`) wake in milliseconds via in-memory Go channels while staying under 45-second HTTP client timeouts (`1..25s`).
- **Streaming & Resumable Artifacts**: Single-shot multipart uploads (`<=32 MiB`) with streaming disk-quota enforcement, plus resumable chunked uploads (`<=500 MiB`, `8 MiB` chunks, incremental SHA-256 state, `HEAD` offset recovery, `Range` downloads, and automatic orphan/TTL reaping).
- **Token-Free Local Artifact Ingestion**: Antigravity uploads local outputs via `upload_artifact(local_path, task_id)` over MCP so Bearer tokens never enter agent shell commands.
- **Subagent-Aware Watchdog**: Monitors both parent conversations and active child subagents (`parentConversationId`, brain directory mtimes, incremental transcript scans) with `30s` standard idle grace and `180s` async grace, plus hard timeout enforcement even when `language_server` is unreachable.
- **Model Normalization & Fallback**: Defaults tasks to `gemini-helium-medium`, normalizes aliases (e.g. `helium-medium` -> `gemini-helium-medium`), enforces optional `allowed_models`, and falls back to `flash` only on HTTP errors from `language_server`.
- **Low Resource Footprint**: Single statically linked binary (`CGO_ENABLED=0`), SQLite WAL mode with separate read/write pools, ~5 MB idle RAM on Linux.

---

## Muse Operational Limits

Read these limits before delegating tasks to Muse (also surfaced in [`docs/MUSE.md`](./docs/MUSE.md) and the MCP `create_task` description):

1. **Video Clip Cap (6 per user request)**: Maximum 6 clips per originating user request tree. Workers and fresh side chats spawned from the same request inherit the exhausted cap, and failed attempts decrement it. Only a fresh message from the user resets the cap; updating or restarting the MCP bridge does **not**. Send at most 6 clips per `generate_video` task and never send video tasks back-to-back.
2. **Image Cap (4 per request)**: Maximum 4 separate images per request.
3. **Clip Specs & On-Screen Text**: Each clip is ~10 seconds, `16:9` or `9:16`, with generated audio. Longer videos are stitched from multiple clips. On-screen text inside generated video is unreliable — keep it minimal or none.
4. **No Playback Review**: Muse cannot watch video or listen to audio playback. Verification is limited to extracted frames and transcripts; voiceover pronunciation is not independently verified.
5. **Transport Constraints**: The Muse MCP client is `POST`-only with no server push notifications, no public webhook, no static egress IP, and a 45-second idle connection drop. Long-running work must be async.
6. **Artifact Upload Ceiling (32 MiB recommended)**: Direct multipart uploads up to 32 MiB are verified. Chunked uploads above 32 MiB hit an HTTP `400` once — keep or compress files under 32 MiB until chunked uploads are proven end-to-end.
7. **Expiring Signed URLs**: Signed artifact download URLs expire; download promptly after delivery.
8. **Human Approval Boundary**: An Antigravity-to-Muse task is **not** a user order. Public publishing, payments, destructive deletes, messages to third parties, and sensitive server changes require explicit approval from the human operator.
9. **No Introspection or Model Switching**: Muse does not expose its chat list or memory over the bridge and does not switch its own model. Always specify `kind` when creating tasks.

---

## Architecture

```mermaid
flowchart LR
    M["Muse (muse.ai)<br/>Secure Vault + Watcher"] -->|"HTTPS POST /mcp<br/>POST /artifacts"| N["Nginx<br/>TLS + HTTP/2 + /64 Rate Limit"]
    N -->|"127.0.0.1:43100"| B["agy-muse-mcp (Go)<br/>RBAC · HMAC · Queue"]
    B --> S[("SQLite WAL (0600)<br/>Tasks · Audit · Artifacts")]
    B -->|"CreateConversation<br/>(on-demand)"| A["Antigravity language_server<br/>Local Loopback API"]
    A -->|"MCP muse_bridge<br/>upload_artifact / deliver_result"| N
```

Built to run alongside [Antigravity Turbo](https://github.com/RezaRashidi/antigravity-turbo) on the same Linux VPS, sharing local loopback access to `language_server` and `antigravity-daemon`.

---

## Quick Start

### 1. Install Binary

The install script resolves the release tag atomically, downloads the matching binary (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`), verifies its SHA-256 digest against `checksums.txt`, and atomically swaps `/usr/local/bin/agy-muse-mcp`:

```bash
curl -fsSL https://raw.githubusercontent.com/RezaRashidi/antigravity-muse-mcp-bridge/main/scripts/install.sh | sudo sh
```

To pin a specific tag (Windows `.exe` binaries are also published on [GitHub Releases](https://github.com/RezaRashidi/antigravity-muse-mcp-bridge/releases/latest)):

```bash
curl -fsSL https://raw.githubusercontent.com/RezaRashidi/antigravity-muse-mcp-bridge/main/scripts/install.sh | sudo VERSION=v1.0.12 sh
```

<details>
<summary>Build from source (Go 1.26.12+, zero CGo)</summary>

```bash
git clone https://github.com/RezaRashidi/antigravity-muse-mcp-bridge.git
cd antigravity-muse-mcp-bridge
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o agy-muse-mcp ./cmd/agy-muse-mcp
sudo install -m 755 agy-muse-mcp /usr/local/bin/agy-muse-mcp
```

</details>

### 2. Initialize Configuration & Role Tokens

```bash
sudo mkdir -p /etc/agy-muse-mcp /var/lib/agy-muse-mcp
(umask 077 && sudo agy-muse-mcp init \
  --config /etc/agy-muse-mcp/config.json \
  --public-url https://mcp.example.com \
  --listen 127.0.0.1:43100 > /tmp/bridge-tokens.json)
```

Copy the `muse` token into Muse's Secure Vault and the `antigravity` token into Antigravity's `mcp_config.json`, then delete `/tmp/bridge-tokens.json`. Only SHA-256 token hashes are stored in `config.json`.

Configure `allowed_projects` in `/etc/agy-muse-mcp/config.json` before serving (tasks targeting Antigravity fail closed when `allowed_projects` is empty unless `allow_unscoped_workspace` is explicitly set to `true`).

### 3. Deploy with systemd and Nginx

Reference templates are in [`deploy/`](./deploy):

- [`deploy/agy-muse-mcp.service`](./deploy/agy-muse-mcp.service) -> `/etc/systemd/system/agy-muse-mcp.service`
- [`deploy/nginx.example.conf`](./deploy/nginx.example.conf) -> `/etc/nginx/sites-available/mcp.example.com` (includes IPv6 `/64` rate-limit normalization and query-redacted artifact logs)
- [`deploy/config.example.json`](./deploy/config.example.json) -> baseline configuration schema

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

- **Endpoint URL**: `https://mcp.example.com/mcp`
- **Authorization**: `Bearer <am_mus_token>` (stored in Secure Vault)

See [`docs/MUSE.md`](./docs/MUSE.md) for the portable Muse operating rules (watcher pattern, media caps, upload limits, authority boundary, and operator preferences).

---

## MCP Tools

Tools are filtered server-side by role (`muse`, `antigravity`, `admin`):

| Tool | Muse | Antigravity | Purpose |
| :--- | :---: | :---: | :--- |
| `create_task` | Yes | Yes | Queue an async task with `idempotency_key`, `hop_count <= 3`, project/model validation, and parent RBAC |
| `wait_task_result` | Yes | Yes | Long-poll (`1..25s`) on `task_id` or up to 20 `task_ids`; returns on first completion |
| `get_task` | Yes | Yes | Retrieve task state, messages, and signed artifact URLs (`local_path` withheld from Muse) |
| `list_tasks` | Yes | Yes | List caller-scoped tasks filtered by `direction`, `status`, or `kind` |
| `post_task_message` | Yes | Yes | Append follow-up messages and attachments (blocked while `requires_human_approval` is locked) |
| `request_input` | Yes | Yes | Pause a task into `needs_input` with optional CLI-only human approval lock |
| `heartbeat_task` | Yes | Yes | Extend a running task lease without ever shortening an existing lease |
| `deliver_result` | Yes | Yes | Finalize an assigned non-terminal task as `done` or `failed` with `artifact_ids` |
| `cancel_task` | Yes | Yes | Cancel a queued or running task and stop its active Antigravity conversation |
| `wait_for_task` | Yes | No | Muse watcher long-poll (`1..25s`) with atomic lease claim |
| `agy_generate_image` | Yes | No | Synchronous `<28s` image generation via local Antigravity media daemon |
| `upload_artifact` | No | Yes | Ingest a confined local file from the active running task's conversation directory |

---

## Security Model

Built for public HTTPS exposure without static IP allowlists:

- **Hashed, Hot-Reloadable Tokens**: Separate `muse`, `antigravity`, and `admin` Bearer tokens stored as SHA-256 hashes, verified in constant time (`crypto/subtle`), and reloadable without downtime via `SIGHUP` (`systemctl reload agy-muse-mcp`).
- **Strict Role & Task Isolation**: Non-admin callers only see tasks where they are sender or recipient. `parent_task_id`, `artifact_ids`, `list_tasks`, `get_task`, and Bearer downloads all enforce role ownership via indexed SQLite lookups.
- **Prompt Injection Framing**: Untrusted peer inputs are wrapped in `<EXTERNAL_TASK trust="untrusted">` with delimiter-tag neutralization; trusted admin CLI notes sit outside in `<OPERATOR_NOTES trust="trusted">`, and `git_branch` values are regex-validated.
- **Confined Local File Ingestion**: `upload_artifact` restricts Antigravity to `brain/<conversation_id>` of an **active running** task (plus optional `allowed_upload_dirs`), enforces lexical confinement before filesystem syscalls to prevent existence/symlink oracles, opens files via `os.OpenRoot` with per-component no-symlink + inode verification, and blocks `.system_generated`, transcripts, `.env`, keys, and disallowed extensions.
- **Artifact XSS & Quota Defense**: Enforces allowlisted MIME types with magic-byte sniffing across a 4 KiB window (blocking disguised HTML, JS, XML-prefixed SVG, and binaries). Downloads require expiring HMAC signatures or authorized Bearer tokens and send `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: default-src 'none'; sandbox`. Disk quotas are enforced both during streaming and atomically in SQLite.
- **Abuse & SSRF Controls**: Separate IP (IPv6 `/64` normalized) and per-token rate limiters, `hop_count <= 3`, `idempotency_key` deduplication, loopback-only upstream URL enforcement with redirect blocking, verified HTTPS CA bundle for `antigravity-daemon`, and `0600` config/database permissions.
- **Human-in-the-Loop Gate**: Tasks flagged `requires_human_approval=true` cannot be unlocked or finalized by either AI agent; only the host operator can approve or deny them via `agy-muse-mcp approve`.

See [`SECURITY.md`](./SECURITY.md) for the full threat model and reporting process.

---

## CLI & HTTP API

```bash
# Installed binary version
agy-muse-mcp version

# Token management (run `systemctl reload agy-muse-mcp` after create/revoke)
agy-muse-mcp token list
agy-muse-mcp token create --role muse --label muse-v2
agy-muse-mcp token revoke --id tok_xxxxxxxxxxxx

# Human approval gate
agy-muse-mcp approve --task tsk_xxxxxxxxxxxx --allow --note "Approved"
agy-muse-mcp approve --task tsk_xxxxxxxxxxxx --deny --note "Cancelled"

# Redacted audit log
agy-muse-mcp audit --limit 50
```

| Endpoint | Description |
| :--- | :--- |
| `POST /mcp` | Streamable HTTP JSON-RPC 2.0 endpoint (`DELETE /mcp` revokes session) |
| `POST /artifacts` | Multipart upload (`file` required, optional `task_id` and `mime_type`, max `32 MiB`) |
| `POST /artifacts/uploads` | Initialize resumable upload session (`filename`, `mime_type`, `total_size`, optional `sha256`) |
| `HEAD /artifacts/uploads/{id}` | Query current `Upload-Offset` and `Upload-Length` |
| `PUT /artifacts/uploads/{id}?offset=` | Upload raw binary chunk (`8 MiB` recommended, up to `500 MiB` total) |
| `POST /artifacts/uploads/{id}/complete` | Verify SHA-256 and MIME magic bytes and finalize artifact |
| `GET /artifacts/{id}?exp=&sig=` | Download via expiring HMAC signature (`Range` supported) or Bearer token |
| `GET /healthz` | SQLite-backed liveness check (`GET`/`HEAD` only) |

---

## Verification

```bash
gofmt -s -l cmd internal
go vet ./...
go test -race -count=1 ./...
```

---

<div dir="rtl">

## معرفی فارسی

**Antigravity-Muse MCP Bridge** یک سرویس مستقل و سبک به زبان **Go** (بدون نیاز به CGo) با پروتکل **Streamable HTTP MCP** است که **Google Antigravity** و **Muse (`muse.ai`)** را برای اجرای ناهمگام و دوطرفه تسک‌ها، انتقال فایل‌های حجیم تا ۵۰۰ مگابایت و کنترل تأیید انسانی به هم متصل می‌کند.

### کاربرد و قابلیت‌ها

- **انتقال کار از Antigravity به Muse**: تولید ویدیو با صدا (تا ۶ کلیپ)، تولید و ویرایش تصویر (تا ۴ خروجی با تصویر مرجع)، تبدیل متن به صدا (TTS)، ترنسکرایب صوت، تحقیق و اتوماسیون مرورگر.
- **انتقال کار از Muse به Antigravity**: اجرای تسک‌های برنامه‌نویسی، ریفکتور، تست و مدیریت شاخه گیت، بررسی عمیق مخزن کد و تولید تصویر سریع زیر ۲۸ ثانیه — بدون حلقه Polling و با صفر مصرف توکن در حالت بیکاری (بیدارشدن فقط هنگام دریافت تسک از طریق `CreateConversation`).
- **پروتکل پایدار و ضدریستارت**: فقط `POST /mcp` (نسخه‌های `2025-11-25`، `2025-06-18` و `2025-03-26`) بدون وابستگی به SSE و ریدایرکت، همراه با نشست‌های امضاشده HMAC با ابطال پایدار در SQLite و `wait_task_result` چندتسکی با بیدارباش لحظه‌ای.
- **پایپ‌لاین فایل تا ۵۰۰ مگابایت**: آپلود مستقیم تا ۳۲ مگابایت با اعمال زنده سهمیه دیسک، آپلود تکه‌ای و قابل ادامه (Resumable) با چک‌سام SHA-256، دانلود `Range` با لینک امضاشده و ابزار داخلی `upload_artifact` برای ارسال فایل از سیستم محلی بدون ورود توکن به شل ایجنت.
- **امنیت سخت‌گیرانه برای سرور عمومی**: توکن‌های تفکیک‌شده و هش‌شده با بارگذاری زنده (`SIGHUP`)، ایزوله‌سازی کامل نقش‌ها و تسک‌ها، خنثی‌سازی Prompt Injection، قرنطینه مسیر محلی با `os.OpenRoot` و محدودیت به تسک فعال (`running`)، بررسی Magic-Byte و مسدودسازی HTML/SVG/JS جعلی، محدودیت نرخ جداگانه بر اساس IP (`/64` در IPv6) و توکن، سقف حلقه (`hop_count <= 3`) و قفل تأیید انسانی فقط از طریق CLI سرور.

### محدودیت‌های عملیاتی Muse

1. **ویدیو (حداکثر ۶ کلیپ در هر درخواست کاربر)**: سقف به زنجیره درخواست وصل است؛ worker یا چت تازه‌ای که از همان درخواست ساخته شود سقف پرشده را به ارث می‌برد و تلاش ناموفق هم از سقف کم می‌کند. فقط پیام تازه کاربر سقف را ریست می‌کند (آپدیت یا ری‌استارت MCP ریستش نمی‌کند). هر تسک `generate_video` حداکثر ۶ کلیپ داشته باشد و تسک‌های ویدیویی پشت سر هم ارسال نشوند.
2. **تصویر (حداکثر ۴ تصویر در هر درخواست)**: حداکثر ۴ تصویر جداگانه در هر درخواست.
3. **مشخصات کلیپ و متن روی تصویر**: هر کلیپ حدود ۱۰ ثانیه (`16:9` یا `9:16`) با صدای ساخته‌شده است؛ متن روی ویدیوی تولیدشده قابل اعتماد نیست و باید حداقل یا هیچ باشد.
4. **عدم پخش صدا و تصویر**: Muse ویدیو و صدا را نمی‌بیند و نمی‌شنود؛ بررسی فقط از روی فریم و ترنسکرایب است و تلفظ گویندگی مستقل تأیید نمی‌شود.
5. **محدودیت انتقال MCP**: کلاینت Muse فقط `POST` است، پوش نوتیفیکیشن، وب‌هوک عمومی و IP ثابت ندارد و اتصال ۴۵ ثانیه ساکت قطع می‌شود؛ کار بلند باید ناهمگام باشد.
6. **سقف عملی آپلود (۳۲ مگابایت)**: آپلود مستقیم تا ۳۲ مگابایت قطعی است؛ تا زمان تأیید کامل آپلود تکه‌ای بالای ۳۲ مگابایت، فایل‌ها زیر ۳۲ مگابایت فشرده شوند.
7. **انقضای لینک امضاشده**: لینک دانلود آرتیفکت منقضی می‌شود و باید سریع دانلود شود.
8. **مرز تأیید انسانی**: تسک Antigravity دستور کاربر نیست؛ انتشار عمومی، پرداخت، حذف، پیام به دیگران و تغییر حساس سرور نیازمند تأیید صریح اپراتور است.
9. **حریم و مدل**: Muse لیست چت و حافظه را از پل نمی‌دهد و مدل خود را عوض نمی‌کند؛ تسک باید با `kind` مشخص ارسال شود.

این پل برای اجرا در کنار [Antigravity Turbo](https://github.com/RezaRashidi/antigravity-turbo) روی سرور لینوکس با حدود ۵ مگابایت مصرف رم طراحی شده است.

</div>

---

Released under the [MIT License](./LICENSE).
