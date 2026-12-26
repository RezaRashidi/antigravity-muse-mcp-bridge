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

func errorsNew(msg string) error { return errors.New(msg) }

// CreateTask atomically inserts a new queued task with idempotency and hop_count loop protection.
func (s *Store) CreateTask(in CreateTaskInput) (*Task, bool, error) {
	tx, err := s.wdb.Begin()
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	if in.IdempotencyKey != "" {
		var existingID string
		err := tx.QueryRow(`SELECT id FROM tasks WHERE from_role=? AND idempotency_key=?`, in.FromRole, in.IdempotencyKey).Scan(&existingID)
		if err == nil && existingID != "" {
			t, gErr := scanTask(tx.QueryRow(taskSelectSQL+` WHERE id=?`, existingID))
			return t, true, gErr
		}
	}

	hopCount := 0
	rootID := ""
	if in.ParentTaskID != "" {
		parent, err := scanTask(tx.QueryRow(taskSelectSQL+` WHERE id=?`, in.ParentTaskID))
		if errors.Is(err, sql.ErrNoRows) {
			return nil, false, fmt.Errorf("parent_task_id %q: %w", in.ParentTaskID, ErrNotFound)
		}
		if err != nil {
			return nil, false, fmt.Errorf("parent_task_id %q: %w", in.ParentTaskID, err)
		}
		hopCount = parent.HopCount + 1
		maxHops := in.MaxHops
		if maxHops <= 0 {
			maxHops = 3
		}
		if hopCount > maxHops {
			return nil, false, fmt.Errorf("%w: hop %d exceeds max %d", ErrLoopLimitExceeded, hopCount, maxHops)
		}
		rootID = parent.RootTaskID
		if rootID == "" {
			rootID = parent.ID
		}
	}

	id := "tsk_" + config.RandomHex(10)
	if rootID == "" {
		rootID = id
	}
	now := nowRFC3339()
	paramsStr := "{}"
	var paramsRaw json.RawMessage
	if len(in.Params) > 0 && json.Valid(in.Params) {
		paramsStr = string(in.Params)
		if paramsStr != "{}" {
			paramsRaw = json.RawMessage(paramsStr)
		}
	}
	arts := nonNilSlice(in.ArtifactIDs)
	artJSON, _ := json.Marshal(arts)

	_, err = tx.Exec(`
INSERT INTO tasks (
	id, parent_task_id, root_task_id, hop_count, idempotency_key,
	from_role, to_role, kind, status, prompt, params_json,
	project_key, git_branch, model, artifact_ids_json, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, in.ParentTaskID, rootID, hopCount, in.IdempotencyKey,
		in.FromRole, in.ToRole, in.Kind, StatusQueued, in.Prompt, paramsStr,
		in.ProjectKey, in.GitBranch, in.Model, string(artJSON), now, now,
	)
	if err != nil {
		return nil, false, fmt.Errorf("insert task: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}

	t := &Task{
		ID:             id,
		ParentTaskID:   in.ParentTaskID,
		RootTaskID:     rootID,
		HopCount:       hopCount,
		IdempotencyKey: in.IdempotencyKey,
		FromRole:       in.FromRole,
		ToRole:         in.ToRole,
		Kind:           in.Kind,
		Status:         StatusQueued,
		Prompt:         in.Prompt,
		Params:         paramsRaw,
		ProjectKey:     in.ProjectKey,
		GitBranch:      in.GitBranch,
		Model:          in.Model,
		ArtifactIDs:    arts,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	s.Notify(in.ToRole)
	return t, false, nil
}

// GetTask loads one task by ID.
func (s *Store) GetTask(id string) (*Task, error) {
	row := s.rdb.QueryRow(taskSelectSQL+` WHERE id=?`, id)
	t, err := scanTask(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return t, err
}

// GetTasksByIDs loads up to len(ids) tasks in a single query.
func (s *Store) GetTasksByIDs(ids []string) (map[string]*Task, error) {
	out := make(map[string]*Task, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	placeholders := strings.Repeat("?,", len(ids))
	placeholders = placeholders[:len(placeholders)-1]
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := s.rdb.Query(taskSelectSQL+` WHERE id IN (`+placeholders+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		t, sErr := scanTask(rows)
		if sErr != nil {
			return nil, sErr
		}
		out[t.ID] = t
	}
	return out, rows.Err()
}

// ListTasks returns tasks matching optional filters ordered newest-first.
func (s *Store) ListTasks(toRole, fromRole, status, kind string, limit int) ([]*Task, error) {
	return s.listTasksInternal("", toRole, fromRole, status, kind, limit)
}

// ListTasksScoped enforces role isolation so non-admin callers only see tasks they sent or received.
func (s *Store) ListTasksScoped(actorRole, direction, status, kind string, limit int) ([]*Task, error) {
	toRole, fromRole, eitherRole := "", "", ""
	if actorRole != config.RoleAdmin {
		switch strings.ToLower(strings.TrimSpace(direction)) {
		case "inbox":
			toRole = actorRole
		case "outbox":
			fromRole = actorRole
		default:
			eitherRole = actorRole
		}
	}
	return s.listTasksInternal(eitherRole, toRole, fromRole, status, kind, limit)
}

func (s *Store) listTasksInternal(eitherRole, toRole, fromRole, status, kind string, limit int) ([]*Task, error) {
	if limit <= 0 || limit > 50 {
		limit = 25
	}
	var conds []string
	var args []any
	if eitherRole != "" {
		conds = append(conds, "(to_role=? OR from_role=?)")
		args = append(args, eitherRole, eitherRole)
	}
	if toRole != "" {
		conds = append(conds, "to_role=?")
		args = append(args, toRole)
	}
	if fromRole != "" {
		conds = append(conds, "from_role=?")
		args = append(args, fromRole)
	}
	if status != "" {
		conds = append(conds, "status=?")
		args = append(args, status)
	}
	if kind != "" {
		conds = append(conds, "kind=?")
		args = append(args, kind)
	}
	q := taskSelectSQL
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.rdb.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Task
	for rows.Next() {
		t, sErr := scanTask(rows)
		if sErr != nil {
			return nil, sErr
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RequeueExpiredLeases returns running tasks whose lease expired back to queued.
func (s *Store) RequeueExpiredLeases(toRole string) (int64, error) {
	res, err := s.wdb.Exec(`UPDATE tasks SET status=?, claimed_by='', lease_expires_at=0, updated_at=? WHERE to_role=? AND status=? AND lease_expires_at > 0 AND lease_expires_at <= ?`,
		StatusQueued, nowRFC3339(), toRole, StatusRunning, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// ClaimNextQueuedTask atomically leases the oldest queued task for toRole.
func (s *Store) ClaimNextQueuedTask(toRole, workerID string, leaseSec int) (*Task, error) {
	if leaseSec <= 0 {
		leaseSec = 180
	}
	tx, err := s.wdb.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	now := nowRFC3339()
	nowUnix := time.Now().Unix()
	_, _ = tx.Exec(`UPDATE tasks SET status=?, claimed_by='', lease_expires_at=0, updated_at=? WHERE to_role=? AND status=? AND lease_expires_at > 0 AND lease_expires_at <= ?`,
		StatusQueued, now, toRole, StatusRunning, nowUnix)

	var id string
	err = tx.QueryRow(`SELECT id FROM tasks WHERE to_role=? AND status=? ORDER BY created_at ASC LIMIT 1`, toRole, StatusQueued).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		_ = tx.Commit()
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	exp := time.Now().Add(time.Duration(leaseSec) * time.Second).Unix()
	res, err := tx.Exec(`UPDATE tasks SET status=?, claimed_by=?, lease_expires_at=?, started_at=?, updated_at=? WHERE id=? AND status=?`,
		StatusRunning, workerID, exp, now, now, id, StatusQueued)
	if err != nil {
		return nil, err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return nil, nil
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetTask(id)
}

// CountRunning returns how many tasks are currently running for toRole.
func (s *Store) CountRunning(toRole string) (int, error) {
	var n int
	err := s.rdb.QueryRow(`SELECT COUNT(*) FROM tasks WHERE to_role=? AND status=?`, toRole, StatusRunning).Scan(&n)
	return n, err
}

// SetAgyConversation records the spawned Antigravity conversation ID for a task.
func (s *Store) SetAgyConversation(taskID, convID string) error {
	_, err := s.wdb.Exec(`UPDATE tasks SET agy_conversation_id=?, updated_at=? WHERE id=?`, convID, nowRFC3339(), taskID)
	return err
}

// HeartbeatTask extends the lease on a running task.
func (s *Store) HeartbeatTask(taskID, actorRole, note string, leaseSec int) (*Task, error) {
	if leaseSec <= 0 {
		leaseSec = 180
	}
	exp := time.Now().Add(time.Duration(leaseSec) * time.Second).Unix()
	res, err := s.wdb.Exec(`UPDATE tasks SET lease_expires_at=?, updated_at=? WHERE id=? AND to_role=? AND status=?`,
		exp, nowRFC3339(), taskID, actorRole, StatusRunning)
	if err != nil {
		return nil, err
	}
	if aff, _ := res.RowsAffected(); aff == 0 {
		return nil, ErrInvalidTransition
	}
	if strings.TrimSpace(note) != "" {
		_, _ = s.AddMessage(taskID, actorRole, note, nil)
	}
	return s.GetTask(taskID)
}

// RequestInput transitions a running/queued task into needs_input.
func (s *Store) RequestInput(taskID, actorRole, question string, requiresHuman bool) (*Task, error) {
	reqInt := 0
	if requiresHuman {
		reqInt = 1
	}
	res, err := s.wdb.Exec(`UPDATE tasks SET status=?, question=?, requires_human_approval=?, lease_expires_at=0, updated_at=? WHERE id=? AND to_role=? AND status IN (?, ?)`,
		StatusNeedsInput, question, reqInt, nowRFC3339(), taskID, actorRole, StatusRunning, StatusQueued)
	if err != nil {
		return nil, err
	}
	if aff, _ := res.RowsAffected(); aff == 0 {
		return nil, ErrInvalidTransition
	}
	_, _ = s.AddMessage(taskID, actorRole, question, nil)
	s.Notify("task:" + taskID)
	return s.GetTask(taskID)
}

// ApproveHumanTask allows admin to approve or deny a human-gated needs_input task.
func (s *Store) ApproveHumanTask(taskID string, approved bool, note string) (*Task, error) {
	t, err := s.GetTask(taskID)
	if err != nil {
		return nil, err
	}
	if t.Status != StatusNeedsInput {
		return nil, ErrInvalidTransition
	}
	appVal := 0
	nextStatus := StatusCanceled
	errMsg := "denied by human operator"
	if approved {
		appVal = 1
		nextStatus = StatusQueued
		errMsg = ""
	}
	res, err := s.wdb.Exec(`UPDATE tasks SET status=?, human_approved=?, error_msg=?, lease_expires_at=0, updated_at=? WHERE id=? AND status=?`,
		nextStatus, appVal, errMsg, nowRFC3339(), taskID, StatusNeedsInput)
	if err != nil {
		return nil, err
	}
	if aff, _ := res.RowsAffected(); aff == 0 {
		return nil, ErrInvalidTransition
	}
	if strings.TrimSpace(note) != "" {
		_, _ = s.AddMessage(taskID, config.RoleAdmin, note, nil)
	}
	if approved {
		s.Notify(t.ToRole)
	}
	s.Notify("task:" + taskID)
	return s.GetTask(taskID)
}

// DeliverResult finalizes a non-terminal task as done or failed without bypassing human approval locks.
func (s *Store) DeliverResult(taskID, actorRole, status, summary string, artifactIDs []string, gitBranch string, meta json.RawMessage) (*Task, error) {
	if status != StatusDone && status != StatusFailed {
		return nil, fmt.Errorf("%w: status must be done or failed", ErrInvalidTransition)
	}
	t, err := s.GetTask(taskID)
	if err != nil {
		return nil, err
	}
	if actorRole != config.RoleAdmin && t.ToRole != actorRole {
		return nil, ErrInvalidTransition
	}
	if t.Status == StatusNeedsInput && t.RequiresHumanApproval && actorRole != config.RoleAdmin {
		return nil, ErrHumanApprovalLocked
	}
	if t.Status == StatusDone || t.Status == StatusFailed || t.Status == StatusCanceled {
		return t, nil
	}
	artJSON, _ := json.Marshal(nonNilSlice(artifactIDs))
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
	var res sql.Result
	if actorRole == config.RoleAdmin {
		res, err = s.wdb.Exec(`UPDATE tasks SET status=?, summary=?, result_artifact_ids_json=?, result_metadata_json=?, git_branch=?, error_msg=?, lease_expires_at=0, updated_at=? WHERE id=? AND status NOT IN (?, ?, ?)`,
			status, summary, string(artJSON), metaStr, branch, errMsg, nowRFC3339(), taskID, StatusDone, StatusFailed, StatusCanceled)
	} else {
		res, err = s.wdb.Exec(`UPDATE tasks SET status=?, summary=?, result_artifact_ids_json=?, result_metadata_json=?, git_branch=?, error_msg=?, lease_expires_at=0, updated_at=? WHERE id=? AND status NOT IN (?, ?, ?) AND NOT (status=? AND requires_human_approval=1)`,
			status, summary, string(artJSON), metaStr, branch, errMsg, nowRFC3339(), taskID, StatusDone, StatusFailed, StatusCanceled, StatusNeedsInput)
	}
	if err != nil {
		return nil, err
	}
	if aff, _ := res.RowsAffected(); aff == 0 {
		latest, gErr := s.GetTask(taskID)
		if gErr != nil {
			return nil, gErr
		}
		if latest.Status == StatusNeedsInput && latest.RequiresHumanApproval && actorRole != config.RoleAdmin {
			return nil, ErrHumanApprovalLocked
		}
		return latest, nil
	}
	s.Notify("task:" + taskID)
	return s.GetTask(taskID)
}

// CancelTask cancels a non-terminal task.
func (s *Store) CancelTask(taskID, reason string) (*Task, error) {
	t, err := s.GetTask(taskID)
	if err != nil {
		return nil, err
	}
	if t.Status == StatusDone || t.Status == StatusFailed || t.Status == StatusCanceled {
		return t, nil
	}
	_, err = s.wdb.Exec(`UPDATE tasks SET status=?, error_msg=?, lease_expires_at=0, updated_at=? WHERE id=? AND status NOT IN (?, ?, ?)`,
		StatusCanceled, reason, nowRFC3339(), taskID, StatusDone, StatusFailed, StatusCanceled)
	if err != nil {
		return nil, err
	}
	s.Notify("task:" + taskID)
	return s.GetTask(taskID)
}
