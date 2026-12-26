package store

import (
	"path/filepath"
	"testing"

	"agy-muse-mcp/internal/config"
)

func TestClaimExcludingAndAsyncAuditFlush(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	t1, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "first"})
	if err != nil {
		t.Fatal(err)
	}
	t2, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "second"})
	if err != nil {
		t.Fatal(err)
	}

	// Excluding t1 (backed off) must immediately claim t2 without head-of-line blocking.
	claimed, err := st.ClaimNextQueuedTaskExcluding(config.RoleAntigravity, "bridge", 180, []string{t1.ID})
	if err != nil || claimed == nil || claimed.ID != t2.ID {
		t.Fatalf("expected t2 %s claimed while excluding t1, got %+v err=%v", t2.ID, claimed, err)
	}

	// Async audit log flushes cleanly on FlushAudit.
	st.LogAudit(config.RoleMuse, "tok_1", "127.0.0.1", "test_action", t2.ID, "ok", "detail")
	st.FlushAudit()
	entries, err := st.ListAudit(10)
	if err != nil || len(entries) != 1 || entries[0].Action != "test_action" {
		t.Fatalf("expected flushed audit row, got %+v err=%v", entries, err)
	}

	// Idempotency key reused with different payload must fail with ErrIdempotencyConflict.
	_, _, err = st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "one", IdempotencyKey: "k1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "two", IdempotencyKey: "k1"}); err != ErrIdempotencyConflict {
		t.Fatalf("expected ErrIdempotencyConflict, got %v", err)
	}

	// Expired lease reclaim inside ClaimNextQueuedTaskExcluding must clear agy_conversation_id.
	_ = st.SetAgyConversation(t2.ID, "conv-stale")
	if _, err := st.wdb.Exec(`UPDATE tasks SET lease_expires_at=1 WHERE id=?`, t2.ID); err != nil {
		t.Fatal(err)
	}
	reclaimed, err := st.ClaimNextQueuedTaskExcluding(config.RoleAntigravity, "bridge", 180, []string{t1.ID})
	if err != nil || reclaimed == nil || reclaimed.ID != t2.ID || reclaimed.AgyConversationID != "" {
		t.Fatalf("expected reclaimed t2 with cleared convID, got %+v err=%v", reclaimed, err)
	}

	// Lightweight status projection returns accurate roles/status.
	stMap, err := st.GetTaskStatusesByIDs([]string{t1.ID, t2.ID})
	if err != nil || stMap[t1.ID].Status != StatusQueued || stMap[t2.ID].Status != StatusRunning {
		t.Fatalf("unexpected GetTaskStatusesByIDs result: %+v err=%v", stMap, err)
	}

	// Stale run_gen must be rejected by SetAgyConversationIfRunning, DeliverResultIfRunning, and RecordDispatchFailure.
	if ok, err := st.SetAgyConversationIfRunning(t2.ID, reclaimed.RunGen-1, "conv-old-gen"); err != nil || ok {
		t.Fatalf("stale run_gen must not set conversation, got ok=%v err=%v", ok, err)
	}
	if ok, err := st.DeliverResultIfRunning(t2.ID, reclaimed.RunGen-1, StatusDone, "stale"); err != nil || ok {
		t.Fatalf("stale run_gen must not deliver result, got ok=%v err=%v", ok, err)
	}
	if req, err := st.RecordDispatchFailure(t2.ID, reclaimed.RunGen-1, 3, 1, false, "stale"); err != nil || req {
		t.Fatalf("stale run_gen must not record dispatch failure, got req=%v err=%v", req, err)
	}

	// DeliverResultIfRunning must NEVER overwrite needs_input (protects requires_human_approval from watchdog races).
	if _, err := st.RequestInput(t2.ID, config.RoleAntigravity, "approve deploy?", true); err != nil {
		t.Fatal(err)
	}
	if delivered, err := st.DeliverResultIfRunning(t2.ID, reclaimed.RunGen, StatusDone, "spoof"); err != nil || delivered {
		t.Fatalf("DeliverResultIfRunning must not overwrite needs_input, got delivered=%v err=%v", delivered, err)
	}

	// DeleteArtifactsByIDs must also clean up task_artifacts index rows.
	if err := st.SaveArtifact(Artifact{ID: "art_cleanup1", OwnerRole: config.RoleMuse, TaskID: t1.ID, Filename: "a.txt", MimeType: "text/plain", SizeBytes: 1, SHA256: "0", DiskPath: "/tmp/a.txt"}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.wdb.Exec(`INSERT OR IGNORE INTO task_artifacts (artifact_id, task_id) VALUES (?, ?)`, "art_cleanup1", t1.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteArtifactsByIDs([]string{"art_cleanup1"}); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := st.rdb.QueryRow(`SELECT COUNT(*) FROM task_artifacts WHERE artifact_id=?`, "art_cleanup1").Scan(&left); err != nil || left != 0 {
		t.Fatalf("expected 0 orphan task_artifacts rows, got %d err=%v", left, err)
	}

	// Canonical idempotency hash ignores JSON key order / whitespace differences yet rejects changed model.
	if _, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "p", Params: []byte(`{"b":2, "a":1}`), IdempotencyKey: "canon1"}); err != nil {
		t.Fatal(err)
	}
	if _, dedup, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "p", Params: []byte(`{"a":1,"b":2}`), IdempotencyKey: "canon1"}); err != nil || !dedup {
		t.Fatalf("equivalent JSON params must deduplicate, got dedup=%v err=%v", dedup, err)
	}
	if _, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "p", Params: []byte(`{"a":1,"b":2}`), Model: "flash", IdempotencyKey: "canon1"}); err != ErrIdempotencyConflict {
		t.Fatalf("changed model with same idempotency_key must return ErrIdempotencyConflict, got %v", err)
	}

	// Priority + deadline ordering: urgent task must be claimed ahead of older normal tasks.
	tLow, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleMuse, Kind: "research", Priority: PriorityLow, Prompt: "low prio"})
	if err != nil {
		t.Fatal(err)
	}
	tUrg, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleMuse, Kind: "research", Priority: PriorityUrgent, DeadlineAt: "2026-12-26T12:00:00Z", Prompt: "urgent odirect task"})
	if err != nil {
		t.Fatal(err)
	}
	claimedUrg, err := st.ClaimNextQueuedTask(config.RoleMuse, "muse-worker", 180)
	if err != nil || claimedUrg == nil || claimedUrg.ID != tUrg.ID {
		t.Fatalf("expected urgent task %s claimed before %s, got %+v err=%v", tUrg.ID, tLow.ID, claimedUrg, err)
	}

	// DeliverResultIfTimedOut must not kill a task whose lease was extended concurrently by HeartbeatTask.
	if delivered, err := st.DeliverResultIfTimedOut(claimedUrg.ID, claimedUrg.RunGen, 1, false, "timeout"); err != nil || delivered {
		t.Fatalf("DeliverResultIfTimedOut must respect active lease, got delivered=%v err=%v", delivered, err)
	}

	// Search q, ListOpenTopics, GetTaskRunGenAndStatus, and MetricsSnapshot work end-to-end.
	found, err := st.ListTasksSummaryFiltered(config.RoleAdmin, "all", "", "", "odirect", 10)
	if err != nil || len(found) != 1 || found[0].ID != tUrg.ID {
		t.Fatalf("expected search q='odirect' to find %s, got %+v err=%v", tUrg.ID, found, err)
	}
	topics, err := st.ListOpenTopics(config.RoleMuse, "all", 10)
	if err != nil || len(topics) == 0 {
		t.Fatalf("expected non-empty open topics, got %+v err=%v", topics, err)
	}
	if gen, status, err := st.GetTaskRunGenAndStatus(claimedUrg.ID); err != nil || gen != claimedUrg.RunGen || status != StatusRunning {
		t.Fatalf("unexpected GetTaskRunGenAndStatus: gen=%d status=%s err=%v", gen, status, err)
	}
	if snap, err := st.MetricsSnapshot(); err != nil || snap.TotalTasks == 0 {
		t.Fatalf("unexpected MetricsSnapshot: %+v err=%v", snap, err)
	}

	// Non-admin cannot deliver a queued task, and non-owner gets ErrInvalidTransition (never media-kind oracle).
	qMedia, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "media_task", Prompt: "queued media"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.DeliverResultFenced(qMedia.ID, config.RoleAntigravity, 0, StatusDone, "early", nil, false, "", nil); err != ErrInvalidTransition {
		t.Fatalf("delivering queued task as non-admin must return ErrInvalidTransition, got %v", err)
	}
	if _, _, err := st.DeliverResultFenced(qMedia.ID, config.RoleMuse, 0, StatusDone, "probe", nil, false, "", nil); err != ErrInvalidTransition {
		t.Fatalf("non-owner probing media task must return ErrInvalidTransition without kind leak, got %v", err)
	}

	// Overdue deadline_at queued task is automatically expired to StatusFailed on claim.
	tOverdue, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleAntigravity, ToRole: config.RoleMuse, Kind: "research", DeadlineAt: "2020-01-01T00:00:00Z", Prompt: "expired"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st.ClaimNextQueuedTask(config.RoleMuse, "muse-worker", 180)
	if got, err := st.GetTask(tOverdue.ID); err != nil || got.Status != StatusFailed || got.ErrorMsg != "deadline_exceeded" {
		t.Fatalf("expected overdue task failed with deadline_exceeded, got %+v err=%v", got, err)
	}

	// HeartbeatTaskOwned enforces claimed_by ownership for RoleMuse.
	if _, err := st.HeartbeatTaskOwned(claimedUrg.ID, config.RoleMuse, "other-worker", "", 180); err != ErrInvalidTransition {
		t.Fatalf("wrong worker must not heartbeat another worker's muse task, got %v", err)
	}
	if _, err := st.HeartbeatTaskOwned(claimedUrg.ID, config.RoleMuse, "muse-worker", "still working", 180); err != nil {
		t.Fatalf("owning worker heartbeat failed: %v", err)
	}

	// ListMessagesPaged reports hasMore accurately.
	_, _ = st.AddMessage(claimedUrg.ID, config.RoleMuse, "m2", nil)
	if msgs, hasMore, err := st.ListMessagesPaged(claimedUrg.ID, 1, 0); err != nil || len(msgs) != 1 || !hasMore {
		t.Fatalf("expected len=1 hasMore=true, got len=%d hasMore=%v err=%v", len(msgs), hasMore, err)
	}

	// Explicit PriorityLow (0) vs PriorityNormal (1) with same idempotency_key must conflict.
	if _, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Priority: PriorityLow, PrioritySet: true, Prompt: "p", IdempotencyKey: "prio-low-1"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Priority: PriorityNormal, PrioritySet: true, Prompt: "p", IdempotencyKey: "prio-low-1"}); err != ErrIdempotencyConflict {
		t.Fatalf("PriorityLow vs PriorityNormal with same idempotency_key must return ErrIdempotencyConflict, got %v", err)
	}
}
