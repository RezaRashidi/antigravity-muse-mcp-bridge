package store

import (
	"path/filepath"
	"testing"
	"time"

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
	tUrg, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleMuse, Kind: "research", Priority: PriorityUrgent, DeadlineAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339), Prompt: "urgent odirect task"})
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

	// Assigned worker CAN deliver a non-human-gated needs_input task directly (e.g. user answered in peer UI),
	// while human-gated needs_input MUST remain locked with ErrHumanApprovalLocked.
	tkDirect, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleAntigravity, ToRole: config.RoleMuse, Kind: "research", Prompt: "direct deliver"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimNextQueuedTask(config.RoleMuse, "muse-worker", 180); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RequestInput(tkDirect.ID, config.RoleMuse, "need clarification", false); err != nil {
		t.Fatal(err)
	}
	if got, changed, err := st.DeliverResultFenced(tkDirect.ID, config.RoleMuse, 0, StatusDone, "resolved directly", nil, true, "", nil); err != nil || !changed || got.Status != StatusDone {
		t.Fatalf("assigned worker must be able to deliver non-human needs_input directly, got status=%v changed=%v err=%v", got, changed, err)
	}
	tkHuman, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleAntigravity, ToRole: config.RoleMuse, Kind: "research", Prompt: "human gated"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimNextQueuedTask(config.RoleMuse, "muse-worker", 180); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RequestInput(tkHuman.ID, config.RoleMuse, "approve?", true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.DeliverResultFenced(tkHuman.ID, config.RoleMuse, 0, StatusDone, "bypass", nil, true, "", nil); err != ErrHumanApprovalLocked {
		t.Fatalf("human-gated needs_input must still return ErrHumanApprovalLocked, got %v", err)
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

func TestNotificationOutboxInvariants(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "notif.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// 1. Always-mode task enqueues durable outbox row on deliver, once per (task_id, event, run_gen).
	tk, _, err := st.CreateTask(CreateTaskInput{
		FromRole:             config.RoleAntigravity,
		ToRole:               config.RoleMuse,
		Kind:                 "research",
		Prompt:               "deep research",
		NotifyMode:           NotifyModeAlways,
		NotifyModeSet:        true,
		OriginConversationID: "conv_origin_1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimNextQueuedTask(config.RoleMuse, "muse-1", 180); err != nil {
		t.Fatal(err)
	}
	// RequestInput -> needs_input notification (run_gen=1).
	if _, err := st.RequestInput(tk.ID, config.RoleMuse, "clarify scope?", false); err != nil {
		t.Fatal(err)
	}
	n1, err := st.ClaimNextNotification(config.RoleAntigravity, 60)
	if err != nil || n1 == nil || n1.Event != StatusNeedsInput {
		t.Fatalf("expected needs_input notification, got %+v err=%v", n1, err)
	}
	// Muse or Admin reading result MUST NOT mark result_fetched_at for antigravity sender.
	st.MarkResultFetched(tk.ID, config.RoleMuse)
	st.MarkResultFetched(tk.ID, config.RoleAdmin)
	if got, _ := st.GetTask(tk.ID); got.ResultFetchedAt != "" {
		t.Fatalf("muse/admin MarkResultFetched must not suppress antigravity notification, got %q", got.ResultFetchedAt)
	}
	// ListRecentMessages returns newest N messages in chronological order (not oldest N).
	_, _ = st.AddMessage(tk.ID, config.RoleMuse, "msg-2", nil)
	_, _ = st.AddMessage(tk.ID, config.RoleMuse, "msg-3", nil)
	recent, err := st.ListRecentMessages(tk.ID, 2)
	if err != nil || len(recent) != 2 || recent[0].Body != "msg-2" || recent[1].Body != "msg-3" {
		t.Fatalf("ListRecentMessages expected [msg-2, msg-3], got %+v err=%v", recent, err)
	}
	st.MarkResultFetched(tk.ID, config.RoleAntigravity)
	if got, _ := st.GetTask(tk.ID); got.ResultFetchedAt == "" {
		t.Fatal("antigravity MarkResultFetched should record result_fetched_at")
	}
	if err := st.MarkNotificationSent(n1.ID, "conv_notif_1"); err != nil {
		t.Fatal(err)
	}
	// Resume via AddMessage resets result_fetched_at -> claim (run_gen=2) -> deliver done enqueues done notification.
	if _, err := st.AddMessage(tk.ID, config.RoleAntigravity, "focus on Go", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimNextQueuedTask(config.RoleMuse, "muse-1", 180); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.DeliverResultFenced(tk.ID, config.RoleMuse, 0, StatusDone, "all done", nil, true, "", nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.GetTask(tk.ID); got.ResultFetchedAt != "" {
		t.Fatal("deliver_result must reset result_fetched_at for new terminal state")
	}
	n2, err := st.ClaimNextNotification(config.RoleAntigravity, 60)
	if err != nil || n2 == nil || n2.Event != StatusDone {
		t.Fatalf("expected done notification after resume, got %+v err=%v", n2, err)
	}
	// Simulate crash in sending state (expired lease) -> reclaimed on next ClaimNextNotification.
	if _, err := st.wdb.Exec(`UPDATE task_notifications SET lease_expires_at=1, next_attempt_at=0 WHERE id=?`, n2.ID); err != nil {
		t.Fatal(err)
	}
	// Force next_attempt_at=0 after reclaim check by verifying reclaim transitions sending->pending cleanly.
	if _, err := st.ClaimNextNotification(config.RoleAntigravity, 60); err != nil {
		t.Fatal(err)
	}
	var stAfter string
	if err := st.rdb.QueryRow(`SELECT status FROM task_notifications WHERE id=?`, n2.ID).Scan(&stAfter); err != nil || stAfter != NotifyStatusPending {
		t.Fatalf("expired sending lease should reclaim to pending, got %q err=%v", stAfter, err)
	}

	// 2. Self-cancel by from_role does NOT enqueue notification; cancel by muse DOES.
	tkSelf, _, _ := st.CreateTask(CreateTaskInput{FromRole: config.RoleAntigravity, ToRole: config.RoleMuse, Kind: "research", Prompt: "self", NotifyMode: NotifyModeAlways, NotifyModeSet: true})
	_, _, _ = st.CancelTaskByActor(tkSelf.ID, config.RoleAntigravity, "changed mind")
	tkPeer, _, _ := st.CreateTask(CreateTaskInput{FromRole: config.RoleAntigravity, ToRole: config.RoleMuse, Kind: "research", Prompt: "peer", NotifyMode: NotifyModeAlways, NotifyModeSet: true})
	_, _, _ = st.CancelTaskByActor(tkPeer.ID, config.RoleMuse, "cannot process")
	nPeer, err := st.ClaimNextNotification(config.RoleAntigravity, 60)
	if err != nil || nPeer == nil || nPeer.TaskID != tkPeer.ID || nPeer.Event != StatusCanceled {
		t.Fatalf("expected peer-canceled notification for %s (not self-cancel %s), got %+v err=%v", tkPeer.ID, tkSelf.ID, nPeer, err)
	}

	// 3. ExpireOverdueTasks transitions queued overdue task to failed and enqueues notification.
	tkOver, _, _ := st.CreateTask(CreateTaskInput{FromRole: config.RoleAntigravity, ToRole: config.RoleMuse, Kind: "research", Prompt: "late", DeadlineAt: "2020-01-01T00:00:00Z", NotifyMode: NotifyModeAlways, NotifyModeSet: true})
	expired, err := st.ExpireOverdueTasks(config.RoleMuse)
	if err != nil || len(expired) != 1 || expired[0] != tkOver.ID {
		t.Fatalf("expected overdue %s expired, got %v err=%v", tkOver.ID, expired, err)
	}
	nOver, err := st.ClaimNextNotification(config.RoleAntigravity, 60)
	if err != nil || nOver == nil || nOver.TaskID != tkOver.ID || nOver.Event != StatusFailed {
		t.Fatalf("expected failed notification for overdue task, got %+v err=%v", nOver, err)
	}

	// 4. HasWaiter accurately tracks live subscribers.
	if st.HasWaiter("task:w1") {
		t.Fatal("expected HasWaiter=false before Subscribe")
	}
	_, unsub := st.Subscribe("task:w1")
	if !st.HasWaiter("task:w1") {
		t.Fatal("expected HasWaiter=true while subscribed")
	}
	unsub()
	if st.HasWaiter("task:w1") {
		t.Fatal("expected HasWaiter=false after unsub")
	}
}

func TestTaskAutoArchiveAndFilters(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Create tasks covering done, failed, canceled, and needs_input.
	tkDone, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "done task"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimNextQueuedTask(config.RoleAntigravity, "agy-1", 180); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.DeliverResultFenced(tkDone.ID, config.RoleAntigravity, 0, StatusDone, "finished", nil, true, "", nil); err != nil {
		t.Fatal(err)
	}

	// Reading by worker (to_role) must NOT archive.
	st.MarkResultFetchedWithArchive(tkDone.ID, config.RoleAntigravity, true)
	if got, _ := st.GetTask(tkDone.ID); got.ArchivedAt != "" {
		t.Fatalf("worker read must not archive task, got archived_at=%q", got.ArchivedAt)
	}

	// Reading by sender with autoArchive=false must NOT archive.
	st.MarkResultFetchedWithArchive(tkDone.ID, config.RoleMuse, false)
	if got, _ := st.GetTask(tkDone.ID); got.ArchivedAt != "" {
		t.Fatalf("autoArchive=false must not archive task, got archived_at=%q", got.ArchivedAt)
	}

	// Reading by sender with autoArchive=true archives done task even if result_fetched_at was already set.
	st.MarkResultFetchedWithArchive(tkDone.ID, config.RoleMuse, true)
	if got, _ := st.GetTask(tkDone.ID); got.ArchivedAt == "" {
		t.Fatal("sender read with autoArchive=true must archive done task")
	}

	// needs_input must NEVER be archived when read by sender.
	tkInput, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "needs input"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimNextQueuedTask(config.RoleAntigravity, "agy-1", 180); err != nil {
		t.Fatal(err)
	}
	if _, err := st.RequestInput(tkInput.ID, config.RoleAntigravity, "which branch?", false); err != nil {
		t.Fatal(err)
	}
	st.MarkResultFetchedWithArchive(tkInput.ID, config.RoleMuse, true)
	if got, _ := st.GetTask(tkInput.ID); got.ArchivedAt != "" {
		t.Fatalf("needs_input must not be archived on read, got archived_at=%q", got.ArchivedAt)
	}

	// Time-based auto-archive via ArchiveExpiredTasks archives old failed/canceled tasks only.
	tkOldFail, _, _ := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "old fail"})
	_, _ = st.DeliverResult(tkOldFail.ID, config.RoleAdmin, StatusFailed, "boom", nil, "", nil)
	oldTS := time.Now().UTC().Add(-48 * time.Hour).Format(time.RFC3339)
	if _, err := st.wdb.Exec(`UPDATE tasks SET updated_at=? WHERE id=?`, oldTS, tkOldFail.ID); err != nil {
		t.Fatal(err)
	}
	tkRecentCancel, _, _ := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "recent cancel"})
	_, _ = st.CancelTask(tkRecentCancel.ID, "not needed")
	if _, err := st.wdb.Exec(`UPDATE tasks SET updated_at=? WHERE id=?`, time.Now().UTC().Add(-1*time.Hour).Format(time.RFC3339), tkRecentCancel.ID); err != nil {
		t.Fatal(err)
	}

	if n, err := st.ArchiveExpiredTasks(0); err != nil || n != 0 {
		t.Fatalf("ArchiveExpiredTasks(0) must be no-op, got n=%d err=%v", n, err)
	}
	n, err := st.ArchiveExpiredTasks(24)
	if err != nil || n != 1 {
		t.Fatalf("expected 1 expired task archived, got n=%d err=%v", n, err)
	}
	if got, _ := st.GetTask(tkOldFail.ID); got.ArchivedAt == "" {
		t.Fatal("old failed task should be archived")
	}
	if got, _ := st.GetTask(tkRecentCancel.ID); got.ArchivedAt != "" {
		t.Fatal("recent canceled task should not be archived yet")
	}

	// Default list queries exclude archived tasks; includeArchived=true shows all 4.
	sumDefault, err := st.ListTasksSummaryFilteredWithArchived(config.RoleMuse, "all", "", "", "", 25, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range sumDefault {
		if s.ID == tkDone.ID || s.ID == tkOldFail.ID {
			t.Fatalf("default ListTasksSummary must exclude archived task %s", s.ID)
		}
	}
	sumAll, err := st.ListTasksSummaryFilteredWithArchived(config.RoleMuse, "all", "", "", "", 25, true)
	if err != nil || len(sumAll) != 4 {
		t.Fatalf("expected 4 tasks with includeArchived=true, got %d err=%v", len(sumAll), err)
	}
	fullAll, err := st.ListTasksFilteredWithArchived(config.RoleMuse, "all", "", "", "", 25, true)
	if err != nil || len(fullAll) != 4 {
		t.Fatalf("expected 4 full tasks with includeArchived=true, got %d err=%v", len(fullAll), err)
	}

	// ListTopics default returns only open unarchived tasks; includeArchived=true returns all.
	openTopics, err := st.ListTopics(config.RoleMuse, "all", false, 25)
	if err != nil || len(openTopics) != 1 || openTopics[0].ID != tkInput.ID {
		t.Fatalf("expected only needs_input topic when includeArchived=false, got %+v err=%v", openTopics, err)
	}
	allTopics, err := st.ListTopics(config.RoleMuse, "all", true, 25)
	if err != nil || len(allTopics) != 4 {
		t.Fatalf("expected 4 topics when includeArchived=true, got %d err=%v", len(allTopics), err)
	}
}

func TestSchemaV6ToV7Upgrade(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy_v6.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate an existing v6 database before archived_at existed: drop index & column and rewind user_version to 6.
	if _, err := st.wdb.Exec(`DROP INDEX IF EXISTS idx_tasks_archived`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.wdb.Exec(`ALTER TABLE tasks DROP COLUMN archived_at`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.wdb.Exec(`PRAGMA user_version = 6`); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}

	// Re-opening via store.Open MUST cleanly migrate v6 -> v7 without "no such column: archived_at".
	upgraded, err := Open(dbPath)
	if err != nil {
		t.Fatalf("v6 -> v7 upgrade failed: %v", err)
	}
	defer upgraded.Close()
	var ver int
	if err := upgraded.rdb.QueryRow(`PRAGMA user_version`).Scan(&ver); err != nil || ver != 7 {
		t.Fatalf("expected PRAGMA user_version=7 after upgrade, got %d err=%v", ver, err)
	}
	if _, err := upgraded.ListTasksSummaryFilteredWithArchived(config.RoleMuse, "all", "", "", "", 10, false); err != nil {
		t.Fatalf("querying upgraded v7 tasks table failed: %v", err)
	}
}
