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

func canonicalJSONString(raw string) string {
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return raw
	}
	b, err := json.Marshal(v)
	if err != nil {
		return raw
	}
	return string(b)
}

func computeIdempHash(in CreateTaskInput, paramsStr string) string {
	h := sha256.New()
	canonParams := canonicalJSONString(paramsStr)
	arts := nonNilSlice(in.ArtifactIDs)
	artJSON, _ := json.Marshal(arts)
	// Preserve exact hash format for default priority + empty deadline so pre-v1.0.19 idempotency keys never break on upgrade,
	// while still distinguishing explicit priority="low" (0) from default "normal" (1).
	base := in.ToRole + "\x00" + in.Kind + "\x00" + in.ProjectKey + "\x00" +
		in.GitBranch + "\x00" + in.Model + "\x00" + in.ParentTaskID + "\x00" +
		in.Prompt + "\x00" + canonParams + "\x00" + string(artJSON)
	effPrio := in.Priority
	if !in.PrioritySet && effPrio == 0 {
		effPrio = PriorityNormal
	}
	if effPrio != PriorityNormal || in.DeadlineAt != "" {
		base += fmt.Sprintf("\x00%d\x00%s", effPrio, in.DeadlineAt)
	}
	_, _ = h.Write([]byte(base))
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

	maxQueued := in.MaxQueued
	if maxQueued <= 0 {
		maxQueued = 200
	}
	var queuedCount int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM tasks WHERE to_role=? AND status=?`, in.ToRole, StatusQueued).Scan(&queuedCount); err != nil {
		return nil, false, err
	}
	if queuedCount >= maxQueued {
		return nil, false, fmt.Errorf("%w (max %d queued tasks for %s)", ErrQueueFull, maxQueued, in.ToRole)
	}

	prio := in.Priority
	if (!in.PrioritySet && prio == 0) || prio < PriorityLow || prio > PriorityUrgent {
		prio = PriorityNormal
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
	from_role, to_role, kind, status, priority, deadline_at, prompt, params_json,
	project_key, git_branch, model, artifact_ids_json, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, in.ParentTaskID, rootID, hopCount, in.IdempotencyKey, idempHash,
		in.FromRole, in.ToRole, in.Kind, StatusQueued, prio, in.DeadlineAt, in.Prompt, paramsStr,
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
		Priority:       prio,
		DeadlineAt:     in.DeadlineAt,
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

// ClaimNextQueuedTaskOnly claims the oldest ready queued task WITHOUT reclaiming expired leases
// (used by agy.Bridge after RequeueExpiredLeasesDetails so stale conversations are always canceled and cache-invalidated).
func (s *Store) ClaimNextQueuedTaskOnly(toRole, workerID string, leaseSec int) (*Task, error) {
	return s.claimQueuedInternal(toRole, workerID, leaseSec, nil, false)
}

// ClaimNextQueuedTaskExcluding atomically leases the oldest queued task whose next_dispatch_at has elapsed
// and is not in excludeIDs (capped at 256) so backed-off tasks never head-of-line block healthy tasks.
func (s *Store) ClaimNextQueuedTaskExcluding(toRole, workerID string, leaseSec int, excludeIDs []string) (*Task, error) {
	return s.claimQueuedInternal(toRole, workerID, leaseSec, excludeIDs, true)
}

func (s *Store) claimQueuedInternal(toRole, workerID string, leaseSec int, excludeIDs []string, reclaimExpired bool) (*Task, error) {
	if leaseSec <= 0 {
		leaseSec = 180
	}
	nowTime := time.Now()
	nowUnix := nowTime.Unix()
	nowMilli := nowTime.UnixMilli()
	var probe int
	if reclaimExpired {
		if err := s.rdb.QueryRow(`SELECT 1 FROM tasks WHERE to_role=? AND ((status=? AND next_dispatch_at <= ?) OR (status=? AND lease_expires_at > 0 AND lease_expires_at <= ?)) LIMIT 1`,
			toRole, StatusQueued, nowMilli, StatusRunning, nowUnix).Scan(&probe); errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
	} else {
		if err := s.rdb.QueryRow(`SELECT 1 FROM tasks WHERE to_role=? AND status=? AND next_dispatch_at <= ? LIMIT 1`,
			toRole, StatusQueued, nowMilli).Scan(&probe); errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
	}

	tx, err := s.wdb.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	now := nowRFC3339()
	// Enforce deadline_at: expire any overdue queued tasks before claiming and notify waiters after commit.
	var expiredIDs []string
	if eRows, eErr := tx.Query(`SELECT id FROM tasks WHERE to_role=? AND status=? AND deadline_at != '' AND deadline_at < ?`, toRole, StatusQueued, now); eErr == nil {
		for eRows.Next() {
			var eid string
			if eRows.Scan(&eid) == nil {
				expiredIDs = append(expiredIDs, eid)
			}
		}
		_ = eRows.Close()
	}
	if len(expiredIDs) > 0 {
		_, _ = tx.Exec(`UPDATE tasks SET status=?, summary='task missed deadline before execution', error_msg='deadline_exceeded', updated_at=? WHERE to_role=? AND status=? AND deadline_at != '' AND deadline_at < ?`,
			StatusFailed, now, toRole, StatusQueued, now)
	}
	if reclaimExpired {
		if _, err := tx.Exec(`UPDATE tasks SET status=?, claimed_by='', lease_expires_at=0, agy_conversation_id='', updated_at=? WHERE to_role=? AND status=? AND lease_expires_at > 0 AND lease_expires_at <= ?`,
			StatusQueued, now, toRole, StatusRunning, nowUnix); err != nil {
			return nil, err
		}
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
	// Priority aging (+1 effective priority per 5 minutes waiting in queue) prevents urgent floods from starving normal tasks.
	query += ` ORDER BY (priority + CAST(MAX(0, (julianday('now') - julianday(created_at)) * 288.0) AS INTEGER)) DESC, CASE WHEN deadline_at='' THEN 1 ELSE 0 END, deadline_at ASC, created_at ASC LIMIT 1`

	var id string
	err = tx.QueryRow(query, args...).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		_ = tx.Commit()
		for _, eid := range expiredIDs {
			s.Notify("task:" + eid)
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	exp := nowTime.Add(time.Duration(leaseSec) * time.Second).Unix()
	res, err := tx.Exec(`UPDATE tasks SET status=?, claimed_by=?, lease_expires_at=?, agy_conversation_id='', run_gen=run_gen+1, started_at=?, updated_at=? WHERE id=? AND status=?`,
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
	for _, eid := range expiredIDs {
		s.Notify("task:" + eid)
	}
	return t, nil
}

// CountRunning returns how many tasks are currently running for toRole.
func (s *Store) CountRunning(toRole string) (int, error) {
	var n int
	err := s.rdb.QueryRow(`SELECT COUNT(*) FROM tasks WHERE to_role=? AND status=?`, toRole, StatusRunning).Scan(&n)
	return n, err
}
