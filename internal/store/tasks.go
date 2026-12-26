package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"agy-muse-mcp/internal/config"
)

func errorsNew(msg string) error { return errors.New(msg) }

func computeIdempHash(in CreateTaskInput, paramsStr string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(in.ToRole + "\x00" + in.Kind + "\x00" + in.ProjectKey + "\x00" + in.Prompt + "\x00" + paramsStr))
	return hex.EncodeToString(h.Sum(nil))
}

// CreateTask atomically inserts a new queued task with payload-checked idempotency and hop_count loop protection.
func (s *Store) CreateTask(in CreateTaskInput) (*Task, bool, error) {
	paramsStr := "{}"
	var paramsRaw json.RawMessage
	if len(in.Params) > 0 && json.Valid(in.Params) {
		paramsStr = string(in.Params)
		if paramsStr != "{}" {
			paramsRaw = json.RawMessage(paramsStr)
		}
	}
	idempHash := computeIdempHash(in, paramsStr)

	tx, err := s.wdb.Begin()
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	if in.IdempotencyKey != "" {
		var existingID, existingHash string
		err := tx.QueryRow(`SELECT id, idemp_hash FROM tasks WHERE from_role=? AND idempotency_key=?`, in.FromRole, in.IdempotencyKey).Scan(&existingID, &existingHash)
		if err == nil && existingID != "" {
			if existingHash != "" && existingHash != idempHash {
				return nil, false, ErrIdempotencyConflict
			}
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
		if in.FromRole != config.RoleAdmin && parent.FromRole != in.FromRole && parent.ToRole != in.FromRole {
			return nil, false, fmt.Errorf("parent_task_id %q: %w", in.ParentTaskID, ErrNotFound)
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
	arts := nonNilSlice(in.ArtifactIDs)
	artJSON, _ := json.Marshal(arts)

	_, err = tx.Exec(`
INSERT INTO tasks (
	id, parent_task_id, root_task_id, hop_count, idempotency_key, idemp_hash,
	from_role, to_role, kind, status, prompt, params_json,
	project_key, git_branch, model, artifact_ids_json, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, in.ParentTaskID, rootID, hopCount, in.IdempotencyKey, idempHash,
		in.FromRole, in.ToRole, in.Kind, StatusQueued, in.Prompt, paramsStr,
		in.ProjectKey, in.GitBranch, in.Model, string(artJSON), now, now,
	)
	if err != nil {
		return nil, false, fmt.Errorf("insert task: %w", err)
	}
	if err := insertTaskArtifacts(tx, id, arts); err != nil {
		return nil, false, fmt.Errorf("index task artifacts: %w", err)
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

// TaskStatusRow is a lightweight status projection for wait_task_result polling.
type TaskStatusRow struct {
	ID       string
	FromRole string
	ToRole   string
	Status   string
}

// GetTaskStatusesByIDs reads only role and status columns without loading multi-KB prompt/summary blobs.
func (s *Store) GetTaskStatusesByIDs(ids []string) (map[string]TaskStatusRow, error) {
	out := make(map[string]TaskStatusRow, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	placeholders := strings.TrimRight(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	// #nosec G202 -- placeholder string contains only "?,..." tokens; values are bound parameters.
	rows, err := s.rdb.Query(`SELECT id, from_role, to_role, status FROM tasks WHERE id IN (`+placeholders+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r TaskStatusRow
		if sErr := rows.Scan(&r.ID, &r.FromRole, &r.ToRole, &r.Status); sErr != nil {
			return nil, sErr
		}
		out[r.ID] = r
	}
	return out, rows.Err()
}

// GetTasksByIDs loads up to len(ids) tasks in a single query.
func (s *Store) GetTasksByIDs(ids []string) (map[string]*Task, error) {
	out := make(map[string]*Task, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	placeholders := strings.TrimRight(strings.Repeat("?,", len(ids)), ",")
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	// #nosec G202 -- placeholder string contains only "?,..." tokens; values are bound parameters.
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
	return s.listTasksInternal("", toRole, fromRole, status, kind, limit, false)
}

// ListRunningTasks returns running tasks ordered oldest-first so stuck tasks never hide behind newer ones.
func (s *Store) ListRunningTasks(toRole string, limit int) ([]*Task, error) {
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	return s.listTasksInternal("", toRole, "", StatusRunning, "", limit, true)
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
	return s.listTasksInternal(eitherRole, toRole, fromRole, status, kind, limit, false)
}

func (s *Store) listTasksInternal(eitherRole, toRole, fromRole, status, kind string, limit int, oldestFirst bool) ([]*Task, error) {
	if limit <= 0 {
		limit = 25
	} else if !oldestFirst && limit > 50 {
		limit = 50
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
	if oldestFirst {
		q += " ORDER BY created_at ASC LIMIT ?"
	} else {
		q += " ORDER BY created_at DESC LIMIT ?"
	}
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
	_, n, err := s.RequeueExpiredLeasesWithConvs(toRole)
	return n, err
}

// RequeueExpiredLeasesWithConvs requeues expired running tasks and returns any stale AgyConversationIDs to cancel.
func (s *Store) RequeueExpiredLeasesWithConvs(toRole string) ([]string, int64, error) {
	_, convIDs, n, err := s.RequeueExpiredLeasesDetails(toRole)
	return convIDs, n, err
}

// RequeueExpiredLeasesDetails requeues expired running tasks and returns both task IDs and stale AgyConversationIDs.
func (s *Store) RequeueExpiredLeasesDetails(toRole string) ([]string, []string, int64, error) {
	nowUnix := time.Now().Unix()
	var exists int
	if err := s.rdb.QueryRow(`SELECT 1 FROM tasks WHERE to_role=? AND status=? AND lease_expires_at > 0 AND lease_expires_at <= ? LIMIT 1`,
		toRole, StatusRunning, nowUnix).Scan(&exists); errors.Is(err, sql.ErrNoRows) {
		return nil, nil, 0, nil
	}
	tx, err := s.wdb.Begin()
	if err != nil {
		return nil, nil, 0, err
	}
	defer func() { _ = tx.Rollback() }()

	var taskIDs []string
	var convIDs []string
	rows, err := tx.Query(`SELECT id, agy_conversation_id FROM tasks WHERE to_role=? AND status=? AND lease_expires_at > 0 AND lease_expires_at <= ?`,
		toRole, StatusRunning, nowUnix)
	if err != nil {
		return nil, nil, 0, err
	}
	for rows.Next() {
		var tid, cid string
		if rows.Scan(&tid, &cid) == nil {
			taskIDs = append(taskIDs, tid)
			if cid != "" {
				convIDs = append(convIDs, cid)
			}
		}
	}
	_ = rows.Close()

	res, err := tx.Exec(`UPDATE tasks SET status=?, claimed_by='', lease_expires_at=0, agy_conversation_id='', updated_at=? WHERE to_role=? AND status=? AND lease_expires_at > 0 AND lease_expires_at <= ?`,
		StatusQueued, nowRFC3339(), toRole, StatusRunning, nowUnix)
	if err != nil {
		return nil, nil, 0, err
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return nil, nil, 0, err
	}
	return taskIDs, convIDs, n, nil
}

// RequeueTask returns a running task to queued (e.g., on transient dispatch error).
func (s *Store) RequeueTask(taskID string) error {
	_, err := s.wdb.Exec(`UPDATE tasks SET status=?, claimed_by='', lease_expires_at=0, updated_at=? WHERE id=? AND status=?`,
		StatusQueued, nowRFC3339(), taskID, StatusRunning)
	return err
}

// ClaimNextQueuedTask atomically leases the oldest ready queued task for toRole.
func (s *Store) ClaimNextQueuedTask(toRole, workerID string, leaseSec int) (*Task, error) {
	return s.ClaimNextQueuedTaskExcluding(toRole, workerID, leaseSec, nil)
}

// ClaimNextQueuedTaskExcluding atomically leases the oldest queued task whose next_dispatch_at has elapsed
// and is not in excludeIDs (capped at 256) so backed-off tasks never head-of-line block healthy tasks.
func (s *Store) ClaimNextQueuedTaskExcluding(toRole, workerID string, leaseSec int, excludeIDs []string) (*Task, error) {
	if leaseSec <= 0 {
		leaseSec = 180
	}
	nowTime := time.Now()
	nowUnix := nowTime.Unix()
	nowMilli := nowTime.UnixMilli()
	var probe int
	if err := s.rdb.QueryRow(`SELECT 1 FROM tasks WHERE to_role=? AND ((status=? AND next_dispatch_at <= ?) OR (status=? AND lease_expires_at > 0 AND lease_expires_at <= ?)) LIMIT 1`,
		toRole, StatusQueued, nowMilli, StatusRunning, nowUnix).Scan(&probe); errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}

	tx, err := s.wdb.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	now := nowRFC3339()
	if _, err := tx.Exec(`UPDATE tasks SET status=?, claimed_by='', lease_expires_at=0, agy_conversation_id='', updated_at=? WHERE to_role=? AND status=? AND lease_expires_at > 0 AND lease_expires_at <= ?`,
		StatusQueued, now, toRole, StatusRunning, nowUnix); err != nil {
		return nil, err
	}

	query := `SELECT id FROM tasks WHERE to_role=? AND status=? AND next_dispatch_at <= ?`
	args := []any{toRole, StatusQueued, nowMilli}
	if len(excludeIDs) > 0 {
		capped := excludeIDs
		if len(capped) > 256 {
			capped = capped[:256]
		}
		ph := strings.TrimRight(strings.Repeat("?,", len(capped)), ",")
		query += ` AND id NOT IN (` + ph + `)` // #nosec G202 -- placeholder string contains only "?,..." tokens; values are bound parameters.
		for _, eid := range capped {
			args = append(args, eid)
		}
	}
	query += ` ORDER BY created_at ASC LIMIT 1`

	var id string
	err = tx.QueryRow(query, args...).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		_ = tx.Commit()
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	exp := nowTime.Add(time.Duration(leaseSec) * time.Second).Unix()
	res, err := tx.Exec(`UPDATE tasks SET status=?, claimed_by=?, lease_expires_at=?, started_at=?, updated_at=? WHERE id=? AND status=?`,
		StatusRunning, workerID, exp, now, now, id, StatusQueued)
	if err != nil {
		return nil, err
	}
	if aff, _ := res.RowsAffected(); aff == 0 {
		return nil, nil
	}
	t, err := scanTask(tx.QueryRow(taskSelectSQL+` WHERE id=?`, id))
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return t, nil
}

// CountRunning returns how many tasks are currently running for toRole.
func (s *Store) CountRunning(toRole string) (int, error) {
	var n int
	err := s.rdb.QueryRow(`SELECT COUNT(*) FROM tasks WHERE to_role=? AND status=?`, toRole, StatusRunning).Scan(&n)
	return n, err
}
