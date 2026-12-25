# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Report security concerns privately via GitHub Security Advisories on the repository.

## Security Architecture

This bridge is built fail-closed by default for exposing a two-way MCP endpoint over the public internet without static IP allowlists:

- **Separate Role-Scoped Tokens:** `muse`, `antigravity`, and `admin` use independent SHA-256-hashed Bearer tokens (`crypto/subtle` constant-time comparison). Plaintext tokens are never persisted in `config.json` and can be revoked individually.
- **Stateless HMAC Sessions:** `Mcp-Session-Id` values are HMAC-SHA256-signed and bound to the issuing `TokenID` and `signing_secret` (surviving restarts while blocking cross-token hijacking).
- **Zero-Trust Prompt Framing:** Untrusted peer prompts are wrapped in `<EXTERNAL_TASK trust="untrusted">` with delimiter-escape neutralization and `git_branch` sanitization.
- **Artifact & Local Path Isolation:**
  - Single-shot multipart (`<= 32 MiB`) and resumable chunked uploads (`<= 500 MiB`) verify magic bytes and block HTML, SVG (including XML-prefixed SVG), JS, and executables.
  - Downloads require either a valid Bearer token or an expiring HMAC-SHA256 signed URL (`Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`).
  - `upload_artifact` (restricted to `antigravity` / `admin`) resolves symlinks (`EvalSymlinks`), enforces an explicit directory allowlist, and blocks `.system_generated`, transcripts, `.env`, `.key`/`.pem`, and config files.
  - `local_path` is strictly omitted from all `muse` responses.
- **Loop & Resource Guards:** Per-token + Nginx rate limits, `hop_count <= 3`, `idempotency_key` deduplication, `max_concurrent_agy` cap, loopback-only upstream guards (`isLoopbackURL`), and SQLite `0600` permissions.
- **Human-in-the-Loop Lock:** Tasks paused with `requires_human_approval=true` cannot be resumed by either AI role via `post_task_message`; only the host operator can approve or deny via CLI (`approve`).
