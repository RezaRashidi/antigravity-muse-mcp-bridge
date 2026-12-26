---
name: invariant-sweep
description: Mandatory engineering checklist for antigravity-muse-mcp-bridge before committing any security, concurrency, auth, storage, or state-machine change. Prevents point-only patches, stale-generation races, and missed cross-cutting call sites.
---

# Invariant Sweep (Pre-Commit Discipline)

Never patch a single reported line in isolation. Every bug is an instance of a **system invariant**. Before editing or committing, run all three sweeps below across the entire repository.

## 1. Sibling & Call-Site Sweep (No Point-Only Patches)

Whenever fixing a bug in one handler, store method, or helper, grep every sibling that enforces the same boundary and update all of them in the same commit:

- **Auth & Lockout:** Every HTTP entry point (`/mcp`, `POST /artifacts`, `GET /artifacts/*`, `POST /artifacts/uploads`, `PUT/POST /artifacts/uploads/:id`) must apply the exact same `CheckOrigin` -> `AllowIPRate` -> `IsAuthBlocked` -> `AuthenticateDetailed` -> `!staleValidSig` lockout guard. Never update `/mcp` without updating all four `/artifacts*` handlers (and vice versa).
- **Artifact Scoping & Access:** Any change to role/task scoping (`ScopedTaskID`, `task_artifacts`, `IsArtifactRevokedByCanceledTask`) must be checked across `toolCreateTask`, `toolPostMessage`, `toolDeliverResult`, `handleArtifactsRoot`, `handleUploadInit`, `handleUploadByID`, `handleUploadComplete`, and `handleArtifactDownload`.
- **Disk Quota & Free Space:** Any change to disk reservation (`inFlightBytes`, `MaxArtifactDiskBytes`, `MinFreeDiskBytes`) must be checked across all four ingestion paths: `POST /artifacts`, `POST /artifacts/uploads` (`CreateUploadAtomic`), `SaveFromFile`/`SaveFromDaemonFile`, and `SaveBytes`/`SaveReader`.
- **Validation & Redaction:** Any change to secret patterns, MIME sniffing, or ID validation must be checked at every ingress point (HTTP, MCP tools, LS RPC responses, config reload).

## 2. Optimistic Concurrency & State-Machine Guard (`status` + `run_gen`)

Multiple goroutines (`drainQueuedAsync`, `watchRunning`, HTTP handlers, `reaper`) mutate `tasks` concurrently. Enforce these invariants on every write:

- **Guard every background task `UPDATE` with `status` AND `run_gen`:**
  - `SetAgyConversationIfRunning(taskID, runGen, convID)` -> `WHERE id=? AND status='running' AND run_gen=?`
  - `DeliverResultIfRunning(taskID, runGen, status, summary)` -> `WHERE id=? AND status='running' AND run_gen=?`
  - `RecordDispatchFailure(taskID, runGen, ...)` -> `WHERE id=? AND status='running' AND run_gen=?`
  - Never let a slow RPC from generation `N` overwrite, fail, requeue, or finalize generation `N+1` or a `needs_input` task.
- **Invalidate `taskActiveCache` on EVERY transition into or out of `running`:**
  - Claim (`queued -> running`, `run_gen++`): invalidate immediately so fresh `amt.*` tokens are never falsely rejected by a stale `(active=false)` cache entry.
  - Requeue, `request_input`, `deliver_result`, `cancel_task`, `RecordDispatchFailure` (both `requeued` and `failed`), and `watchRunning` timeout/fallback: invalidate immediately so superseded `amt.*` tokens stop working immediately.

## 3. Cross-Cutting Mechanism Checklist

Whenever introducing or modifying a cross-cutting mechanism, audit the full matrix before pushing:

| Mechanism | Required Audit Surface |
| :--- | :--- |
| `amt.*` ephemeral tokens | Minting (`prompt.go`), verification (`task_tokens.go`), redaction (`reSecretPattern`), cache invalidation (all state transitions), `staleValidSig` (all 5 HTTP endpoints), scoping (`ScopedTaskID` in tools + artifacts). |
| `task_artifacts` index | Insert on `CreateTask` & `DeliverResult`, read in `CanRoleAccessArtifact`/`CanTaskAccessArtifact`/`CheckArtifactsAccessForTask`/`IsArtifactRevokedByCanceledTask`, delete in `DeleteArtifact`/`DeleteArtifactsByIDs`. |
| `inFlightBytes` / quotas | Reserve + release on every upload/save path; include `inFlightBytes` in both `checkFreeDiskLocked` AND `MaxArtifactDiskBytes` checks (including `CreateUploadAtomic`). |
| `reqSem` concurrency cap | Release before any long-poll or slow I/O tool (`wait_for_task`, `wait_task_result`, `agy_generate_image`, `upload_artifact`) and release request body buffers as soon as decoded. |
| `CREDENTIALS_DIRECTORY` / hot-reload | Never write loaded credentials back to `config.json` (`LoadRaw` for CLI mutations); validate both current and previous signing secrets on startup and reload; only rebuild TLS clients when CA file stamp changes. |
| SQLite schema migrations (`schema.go`) | NEVER place `CREATE INDEX` referencing a newly added column inside the initial `ddl` block (it executes before `ensureColumn` on existing DBs and crashes startup with `no such column`). Place the index strictly inside its `if schemaVer < N` block and add an upgrade-from-previous-version regression test. |

## 4. Final Pre-Push Verification

1. Run grep across `internal/` and `cmd/` for every modified function/pattern to verify zero missed siblings.
2. Verify all non-test `.go` files remain `<= 500` lines.
3. Add at least one targeted regression test for each invariant fixed.
