package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"agy-muse-mcp/internal/config"
)

// SetAgyConversation records the spawned Antigravity conversation ID for a task.
func (s *Store) SetAgyConversation(taskID, convID string) error {
	_, err := s.wdb.Exec(`UPDATE tasks SET agy_conversation_id=?, updated_at=? WHERE id=?`, convID, nowRFC3339(), taskID)
	return err
}

// SetAgyConversationIfRunning records convID only if the task is still running in the expected generation,
// and resets dispatch retry counters so future resumes start fresh.
func (s *Store) SetAgyConversationIfRunning(taskID string, runGen int, convID string) (bool, error) {
	var res sql.Result
	var err error
	if runGen > 0 {
		res, err = s.wdb.Exec(`UPDATE tasks SET agy_conversation_id=?, dispatch_attempts=0, next_dispatch_at=0, updated_at=? WHERE id=? AND status=? AND run_gen=?`,
			convID, nowRFC3339(), taskID, StatusRunning, runGen)
	} else {
		res, err = s.wdb.Exec(`UPDATE tasks SET agy_conversation_id=?, dispatch_attempts=0, next_dispatch_at=0, updated_at=? WHERE id=? AND status=?`,
			convID, nowRFC3339(), taskID, StatusRunning)
	}
	if err != nil {
		return false, err
	}
	aff, _ := res.RowsAffected()
	return aff > 0, nil
}

// HeartbeatTask extends the lease on a running task without ever shortening an existing lease.
func (s *Store) HeartbeatTask(taskID, actorRole, note string, leaseSec int) (*Task, error) {
	return s.HeartbeatTaskOwned(taskID, actorRole, "", note, leaseSec)
}

// HeartbeatTaskOwned extends the lease on a running task, enforcing claimed_by ownership when workerID is provided.
func (s *Store) HeartbeatTaskOwned(taskID, actorRole, workerID, note string, leaseSec int) (*Task, error) {
	if leaseSec <= 0 {
		leaseSec = 180
	}
	exp := time.Now().Add(time.Duration(leaseSec) * time.Second).Unix()
	var res sql.Result
	var err error
	switch {
	case actorRole == config.RoleAdmin:
		res, err = s.wdb.Exec(`UPDATE tasks SET lease_expires_at=MAX(lease_expires_at, ?), updated_at=? WHERE id=? AND status=?`,
			exp, nowRFC3339(), taskID, StatusRunning)
	case workerID != "" && actorRole == config.RoleMuse:
		res, err = s.wdb.Exec(`UPDATE tasks SET lease_expires_at=MAX(lease_expires_at, ?), updated_at=? WHERE id=? AND to_role=? AND status=? AND (claimed_by='' OR claimed_by=?)`,
			exp, nowRFC3339(), taskID, actorRole, StatusRunning, workerID)
	default:
		res, err = s.wdb.Exec(`UPDATE tasks SET lease_expires_at=MAX(lease_expires_at, ?), updated_at=? WHERE id=? AND to_role=? AND status=?`,
			exp, nowRFC3339(), taskID, actorRole, StatusRunning)
	}
	if err != nil {
		return nil, err
	}
	if aff, _ := res.RowsAffected(); aff == 0 {
		return nil, ErrInvalidTransition
	}
	if strings.TrimSpace(note) != "" {
		// Insert progress note directly without failing the heartbeat if the user message cap is reached.
		_, _ = s.wdb.Exec(`INSERT INTO task_messages (task_id, from_role, body, artifact_ids_json, created_at) VALUES (?, ?, ?, '[]', ?)`,
			taskID, actorRole, strings.TrimSpace(note), nowRFC3339())
	}
	return s.GetTask(taskID)
}

// RequestInput atomically transitions a running/queued task into needs_input and resets stale human_approved state.
func (s *Store) RequestInput(taskID, actorRole, question string, requiresHuman bool) (*Task, error) {
	reqInt := 0
	if requiresHuman {
		reqInt = 1
	}
	tx, err := s.wdb.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	now := nowRFC3339()
	var res sql.Result
	if actorRole == config.RoleAdmin {
		res, err = tx.Exec(`UPDATE tasks SET status=?, question=?, requires_human_approval=?, human_approved=NULL, lease_expires_at=0, result_fetched_at='', updated_at=? WHERE id=? AND status IN (?, ?)`,
			StatusNeedsInput, question, reqInt, now, taskID, StatusRunning, StatusQueued)
	} else {
		res, err = tx.Exec(`UPDATE tasks SET status=?, question=?, requires_human_approval=?, human_approved=NULL, lease_expires_at=0, result_fetched_at='', updated_at=? WHERE id=? AND to_role=? AND status IN (?, ?)`,
			StatusNeedsInput, question, reqInt, now, taskID, actorRole, StatusRunning, StatusQueued)
	}
	if err != nil {
		return nil, err
	}
	if aff, _ := res.RowsAffected(); aff == 0 {
		return nil, ErrInvalidTransition
	}
	if _, err := tx.Exec(`INSERT INTO task_messages (task_id, from_role, body, artifact_ids_json, created_at) VALUES (?, ?, ?, '[]', ?)`,
		taskID, actorRole, question, now); err != nil {
		return nil, err
	}
	var runGen int
	var notifyMode, fromRole, toRole string
	notifAdded := false
	if err := tx.QueryRow(`SELECT run_gen, notify_mode, from_role, to_role FROM tasks WHERE id=?`, taskID).Scan(&runGen, &notifyMode, &fromRole, &toRole); err != nil {
		return nil, err
	}
	notifAdded, err = enqueueNotificationTx(tx, taskID, runGen, notifyMode, fromRole, toRole, StatusNeedsInput, now)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	s.Notify("task:" + taskID)
	if notifAdded {
		s.Notify(NotifyKeyAntigravity)
	}
	return s.GetTask(taskID)
}

// ApproveHumanTask atomically allows admin to approve or deny a human-gated needs_input task.
func (s *Store) ApproveHumanTask(taskID string, approved bool, note string) (*Task, error) {
	t, _, err := s.ApproveHumanTaskWithPrevConv(taskID, approved, note)
	return t, err
}

// ApproveHumanTaskWithPrevConv approves or denies a human-gated needs_input task and returns any prior agy_conversation_id.
func (s *Store) ApproveHumanTaskWithPrevConv(taskID string, approved bool, note string) (*Task, string, error) {
	tx, err := s.wdb.Begin()
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = tx.Rollback() }()

	t, err := scanTask(tx.QueryRow(taskSelectSQL+` WHERE id=?`, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", ErrNotFound
	}
	if err != nil {
		return nil, "", err
	}
	if t.Status != StatusNeedsInput {
		return nil, "", ErrInvalidTransition
	}
	prevConvID := t.AgyConversationID
	appVal := 0
	nextStatus := StatusCanceled
	errMsg := "denied by human operator"
	if approved {
		appVal = 1
		nextStatus = StatusQueued
		errMsg = ""
	}
	now := nowRFC3339()
	res, err := tx.Exec(`UPDATE tasks SET status=?, human_approved=?, error_msg=?, lease_expires_at=0, agy_conversation_id='', result_fetched_at='', updated_at=? WHERE id=? AND status=?`,
		nextStatus, appVal, errMsg, now, taskID, StatusNeedsInput)
	if err != nil {
		return nil, "", err
	}
	if aff, _ := res.RowsAffected(); aff == 0 {
		return nil, "", ErrInvalidTransition
	}
	if strings.TrimSpace(note) != "" {
		if _, err := tx.Exec(`INSERT INTO task_messages (task_id, from_role, body, artifact_ids_json, created_at) VALUES (?, ?, ?, '[]', ?)`,
			taskID, config.RoleAdmin, strings.TrimSpace(note), now); err != nil {
			return nil, "", err
		}
	}
	notifAdded := false
	if !approved {
		notifAdded, err = enqueueNotificationTx(tx, t.ID, t.RunGen, t.NotifyMode, t.FromRole, t.ToRole, StatusCanceled, now)
		if err != nil {
			return nil, "", err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, "", err
	}
	if approved {
		s.Notify(t.ToRole)
	}
	s.Notify("task:" + taskID)
	if notifAdded {
		s.Notify(NotifyKeyAntigravity)
	}
	updated, err := s.GetTask(taskID)
	return updated, prevConvID, err
}

// DeliverResultIfRunning atomically finalizes a task ONLY if it is still in StatusRunning and matches runGen,
// so background watchdogs can never overwrite needs_input, queued, or a newer re-claimed execution.
func (s *Store) DeliverResultIfRunning(taskID string, runGen int, status, summary string) (bool, error) {
	if status != StatusDone && status != StatusFailed {
		return false, fmt.Errorf("%w: status must be done or failed", ErrInvalidTransition)
	}
	errMsg := ""
	if status == StatusFailed {
		errMsg = summary
	}
	var res sql.Result
	var err error
	if runGen > 0 {
		res, err = s.wdb.Exec(`UPDATE tasks SET status=?, summary=?, error_msg=?, lease_expires_at=0, updated_at=? WHERE id=? AND status=? AND run_gen=?`,
			status, summary, errMsg, nowRFC3339(), taskID, StatusRunning, runGen)
	} else {
		res, err = s.wdb.Exec(`UPDATE tasks SET status=?, summary=?, error_msg=?, lease_expires_at=0, updated_at=? WHERE id=? AND status=?`,
			status, summary, errMsg, nowRFC3339(), taskID, StatusRunning)
	}
	if err != nil {
		return false, err
	}
	aff, _ := res.RowsAffected()
	if aff > 0 {
		s.Notify("task:" + taskID)
	}
	return aff > 0, nil
}

// DeliverResultIfTimedOut atomically fails a running task only if its generation matches and
// (unless hardTimedOut) its lease was not extended concurrently by heartbeat_task.
func (s *Store) DeliverResultIfTimedOut(taskID string, runGen int, nowUnix int64, hardTimedOut bool, summary string) (bool, error) {
	if hardTimedOut {
		return s.DeliverResultIfRunning(taskID, runGen, StatusFailed, summary)
	}
	res, err := s.wdb.Exec(`UPDATE tasks SET status=?, summary=?, error_msg=?, lease_expires_at=0, updated_at=? WHERE id=? AND status=? AND run_gen=? AND (lease_expires_at = 0 OR lease_expires_at <= ?)`,
		StatusFailed, summary, summary, nowRFC3339(), taskID, StatusRunning, runGen, nowUnix)
	if err != nil {
		return false, err
	}
	aff, _ := res.RowsAffected()
	if aff > 0 {
		s.Notify("task:" + taskID)
	}
	return aff > 0, nil
}

// DeliverResult finalizes a non-terminal task as done or failed without bypassing human approval locks.
func (s *Store) DeliverResult(taskID, actorRole, status, summary string, artifactIDs []string, gitBranch string, meta json.RawMessage) (*Task, error) {
	t, _, err := s.DeliverResultWithChanged(taskID, actorRole, status, summary, artifactIDs, gitBranch, meta)
	return t, err
}

// DeliverResultWithChanged atomically finalizes a task and reports whether it transitioned from a non-terminal state.
func (s *Store) DeliverResultWithChanged(taskID, actorRole, status, summary string, artifactIDs []string, gitBranch string, meta json.RawMessage) (*Task, bool, error) {
	return s.DeliverResultFenced(taskID, actorRole, 0, status, summary, artifactIDs, true, gitBranch, meta)
}

// DeliverResultFenced atomically finalizes a task with optional expectedRunGen fencing and store-level
// running-state + media-artifact guards (checked strictly after role ownership to avoid existence oracles).
func (s *Store) DeliverResultFenced(taskID, actorRole string, expectedRunGen int, status, summary string, artifactIDs []string, noArtifact bool, gitBranch string, meta json.RawMessage) (*Task, bool, error) {
	if status != StatusDone && status != StatusFailed {
		return nil, false, fmt.Errorf("%w: status must be done or failed", ErrInvalidTransition)
	}
	tx, err := s.wdb.Begin()
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	t, err := scanTask(tx.QueryRow(taskSelectSQL+` WHERE id=?`, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, ErrNotFound
	}
	if err != nil {
		return nil, false, err
	}
	if actorRole != config.RoleAdmin && t.ToRole != actorRole {
		return nil, false, ErrInvalidTransition
	}
	if expectedRunGen > 0 && t.RunGen != expectedRunGen {
		return nil, false, ErrInvalidTransition
	}
	if t.Status == StatusNeedsInput && t.RequiresHumanApproval && actorRole != config.RoleAdmin {
		return nil, false, ErrHumanApprovalLocked
	}
	if isTerminalStatus(t.Status) {
		return t, false, nil
	}
	if actorRole != config.RoleAdmin && t.Status != StatusRunning && !(t.Status == StatusNeedsInput && !t.RequiresHumanApproval) {
		return nil, false, ErrInvalidTransition
	}
	if status == StatusDone && len(artifactIDs) == 0 && !noArtifact && IsMediaKind(t.Kind) {
		return nil, false, fmt.Errorf("media task (%s) cannot be marked done without artifact_ids; upload output via upload_artifact first or pass no_artifact=true explicitly", t.Kind)
	}
	arts := nonNilSlice(artifactIDs)
	artJSON, _ := json.Marshal(arts)
	metaStr := "{}"
	if len(meta) > 0 && json.Valid(meta) {
		metaStr = string(meta)
	}
	errMsg := ""
	if status == StatusFailed {
		errMsg = summary
	}
	branch := t.GitBranch
	if strings.TrimSpace(gitBranch) != "" {
		branch = strings.TrimSpace(gitBranch)
	}
	now := nowRFC3339()
	if _, err := tx.Exec(`UPDATE tasks SET status=?, summary=?, result_artifact_ids_json=?, result_metadata_json=?, git_branch=?, error_msg=?, lease_expires_at=0, result_fetched_at='', updated_at=? WHERE id=? AND status NOT IN (?, ?, ?)`,
		status, summary, string(artJSON), metaStr, branch, errMsg, now, taskID, StatusDone, StatusFailed, StatusCanceled); err != nil {
		return nil, false, err
	}
	if err := insertTaskArtifacts(tx, taskID, arts); err != nil {
		return nil, false, err
	}
	notifAdded, err := enqueueNotificationTx(tx, t.ID, t.RunGen, t.NotifyMode, t.FromRole, t.ToRole, status, now)
	if err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	s.Notify("task:" + taskID)
	if notifAdded {
		s.Notify(NotifyKeyAntigravity)
	}
	updated, err := s.GetTask(taskID)
	return updated, true, err
}

// CancelTask cancels a non-terminal task.
func (s *Store) CancelTask(taskID, reason string) (*Task, error) {
	t, _, err := s.CancelTaskWithChanged(taskID, reason)
	return t, err
}

// CancelTaskWithChanged atomically cancels a task and reports whether it transitioned from a non-terminal state.
func (s *Store) CancelTaskWithChanged(taskID, reason string) (*Task, bool, error) {
	return s.CancelTaskByActor(taskID, "", reason)
}

// CancelTaskByActor atomically cancels a task and enqueues a notification only when canceled by someone other than from_role.
func (s *Store) CancelTaskByActor(taskID, actorRole, reason string) (*Task, bool, error) {
	tx, err := s.wdb.Begin()
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	t, err := scanTask(tx.QueryRow(taskSelectSQL+` WHERE id=?`, taskID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, ErrNotFound
	}
	if err != nil {
		return nil, false, err
	}
	if isTerminalStatus(t.Status) {
		return t, false, nil
	}
	now := nowRFC3339()
	res, err := tx.Exec(`UPDATE tasks SET status=?, error_msg=?, lease_expires_at=0, result_fetched_at='', updated_at=? WHERE id=? AND status NOT IN (?, ?, ?)`,
		StatusCanceled, reason, now, taskID, StatusDone, StatusFailed, StatusCanceled)
	if err != nil {
		return nil, false, err
	}
	aff, _ := res.RowsAffected()
	notifAdded := false
	if aff > 0 && actorRole != t.FromRole {
		notifAdded, err = enqueueNotificationTx(tx, t.ID, t.RunGen, t.NotifyMode, t.FromRole, t.ToRole, StatusCanceled, now)
		if err != nil {
			return nil, false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	if aff > 0 {
		s.Notify("task:" + taskID)
	}
	if notifAdded {
		s.Notify(NotifyKeyAntigravity)
	}
	updated, err := s.GetTask(taskID)
	return updated, aff > 0, err
}

// RecordDispatchFailure persists retry backoff in SQLite so retries survive restarts without blocking healthy tasks.
// Guarded by runGen so a slow dispatch failure from an earlier generation never kills or requeues a newer run.
func (s *Store) RecordDispatchFailure(taskID string, runGen, maxAttempts int, baseDelay time.Duration, permanent bool, publicErr string) (bool, error) {
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	if baseDelay <= 0 {
		baseDelay = 5 * time.Second
	}
	tx, err := s.wdb.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	var attempts, curGen int
	var status string
	if err := tx.QueryRow(`SELECT dispatch_attempts, run_gen, status FROM tasks WHERE id=?`, taskID).Scan(&attempts, &curGen, &status); err != nil {
		return false, err
	}
	if status != StatusRunning || (runGen > 0 && curGen != runGen) {
		return false, nil
	}
	attempts++
	now := nowRFC3339()
	if !permanent && attempts < maxAttempts {
		nextAt := time.Now().Add(time.Duration(attempts) * baseDelay).UnixMilli()
		if _, err := tx.Exec(`UPDATE tasks SET status=?, claimed_by='', lease_expires_at=0, dispatch_attempts=?, next_dispatch_at=?, updated_at=? WHERE id=? AND status=? AND run_gen=?`,
			StatusQueued, attempts, nextAt, now, taskID, StatusRunning, curGen); err != nil {
			return false, err
		}
		if err := tx.Commit(); err != nil {
			return false, err
		}
		return true, nil
	}
	if _, err := tx.Exec(`UPDATE tasks SET status=?, summary=?, error_msg=?, dispatch_attempts=?, next_dispatch_at=0, lease_expires_at=0, updated_at=? WHERE id=? AND status=? AND run_gen=?`,
		StatusFailed, publicErr, publicErr, attempts, now, taskID, StatusRunning, curGen); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	s.Notify("task:" + taskID)
	return false, nil
}
