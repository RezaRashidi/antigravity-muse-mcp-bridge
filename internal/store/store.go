package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"agy-muse-mcp/internal/config"
	_ "modernc.org/sqlite"
)

var (
	ErrNotFound            = errors.New("not found")
	ErrLoopLimitExceeded   = errors.New("loop_limit_exceeded")
	ErrHumanApprovalLocked = errors.New("requires_human_approval: only admin can approve or deny")
	ErrInvalidTransition   = errors.New("invalid task status transition")
)

// Store wraps SQLite state and in-memory wake channels for instant long-polling.
type Store struct {
	db     *sql.DB
	wakeMu sync.Mutex
	wakeCh map[string]chan struct{}
}

// Open initializes the SQLite database in WAL mode with schema migrations.
func Open(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir db dir: %w", err)
	}
	dsn := dbPath + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if err := initSchema(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	_ = os.Chmod(dbPath, 0o600)
	return &Store{
		db:     db,
		wakeCh: map[string]chan struct{}{},
	}, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	return s.db.Close()
}

func initSchema(db *sql.DB) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS tasks (
	id TEXT PRIMARY KEY,
	parent_task_id TEXT NOT NULL DEFAULT '',
	root_task_id TEXT NOT NULL DEFAULT '',
	hop_count INTEGER NOT NULL DEFAULT 0,
	idempotency_key TEXT NOT NULL DEFAULT '',
	from_role TEXT NOT NULL,
	to_role TEXT NOT NULL,
	kind TEXT NOT NULL,
	status TEXT NOT NULL,
	prompt TEXT NOT NULL,
	params_json TEXT NOT NULL DEFAULT '{}',
	project_key TEXT NOT NULL DEFAULT '',
	git_branch TEXT NOT NULL DEFAULT '',
	model TEXT NOT NULL DEFAULT '',
	artifact_ids_json TEXT NOT NULL DEFAULT '[]',
	agy_conversation_id TEXT NOT NULL DEFAULT '',
	requires_human_approval INTEGER NOT NULL DEFAULT 0,
	human_approved INTEGER,
	question TEXT NOT NULL DEFAULT '',
	claimed_by TEXT NOT NULL DEFAULT '',
	lease_expires_at INTEGER NOT NULL DEFAULT 0,
	summary TEXT NOT NULL DEFAULT '',
	result_artifact_ids_json TEXT NOT NULL DEFAULT '[]',
	result_metadata_json TEXT NOT NULL DEFAULT '{}',
	error_msg TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_to_status ON tasks(to_role, status, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_tasks_idemp ON tasks(from_role, idempotency_key) WHERE idempotency_key != '';

CREATE TABLE IF NOT EXISTS task_messages (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	task_id TEXT NOT NULL,
	from_role TEXT NOT NULL,
	body TEXT NOT NULL,
	artifact_ids_json TEXT NOT NULL DEFAULT '[]',
	created_at TEXT NOT NULL,
	FOREIGN KEY(task_id) REFERENCES tasks(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_msg_task ON task_messages(task_id, id);

CREATE TABLE IF NOT EXISTS artifacts (
	id TEXT PRIMARY KEY,
	owner_role TEXT NOT NULL,
	task_id TEXT NOT NULL DEFAULT '',
	filename TEXT NOT NULL,
	mime_type TEXT NOT NULL,
	size_bytes INTEGER NOT NULL,
	sha256 TEXT NOT NULL,
	disk_path TEXT NOT NULL,
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_artifacts_created ON artifacts(created_at);

CREATE TABLE IF NOT EXISTS uploads (
	id TEXT PRIMARY KEY,
	owner_role TEXT NOT NULL,
	task_id TEXT NOT NULL DEFAULT '',
	filename TEXT NOT NULL,
	mime_type TEXT NOT NULL,
	total_size INTEGER NOT NULL,
	received_bytes INTEGER NOT NULL DEFAULT 0,
	expected_sha256 TEXT NOT NULL DEFAULT '',
	temp_path TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	actor_role TEXT NOT NULL,
	actor_id TEXT NOT NULL,
	remote_ip TEXT NOT NULL,
	action TEXT NOT NULL,
	task_id TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL,
	detail TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
`
	if _, err := db.Exec(ddl); err != nil {
		return fmt.Errorf("init schema: %w", err)
	}
	return nil
}

// WaitChannel returns a channel closed whenever new work arrives for toRole.
func (s *Store) WaitChannel(toRole string) <-chan struct{} {
	s.wakeMu.Lock()
	defer s.wakeMu.Unlock()
	ch, ok := s.wakeCh[toRole]
	if !ok {
		ch = make(chan struct{})
		s.wakeCh[toRole] = ch
	}
	return ch
}

// Notify wakes all waiters listening for toRole.
func (s *Store) Notify(toRole string) {
	s.wakeMu.Lock()
	if ch, ok := s.wakeCh[toRole]; ok {
		close(ch)
		delete(s.wakeCh, toRole)
	}
	s.wakeMu.Unlock()
}

// CreateTask inserts a new queued task with idempotency and hop_count loop protection.
func (s *Store) CreateTask(in CreateTaskInput) (*Task, bool, error) {
	if in.IdempotencyKey != "" {
		var existingID string
		err := s.db.QueryRow(`SELECT id FROM tasks WHERE from_role=? AND idempotency_key=?`, in.FromRole, in.IdempotencyKey).Scan(&existingID)
		if err == nil && existingID != "" {
			t, gErr := s.GetTask(existingID)
			return t, true, gErr
		}
	}

	hopCount := 0
	rootID := ""
	if in.ParentTaskID != "" {
		parent, err := s.GetTask(in.ParentTaskID)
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
	if len(in.Params) > 0 && json.Valid(in.Params) {
		paramsStr = string(in.Params)
	}
	artJSON, _ := json.Marshal(nonNilSlice(in.ArtifactIDs))

	_, err := s.db.Exec(`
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
	t, err := s.GetTask(id)
	if err != nil {
		return nil, false, err
	}
	s.Notify(in.ToRole)
	return t, false, nil
}

// GetTask loads one task by ID.
func (s *Store) GetTask(id string) (*Task, error) {
	row := s.db.QueryRow(taskSelectSQL+` WHERE id=?`, id)
	t, err := scanTask(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return t, err
}

// ListTasks returns tasks matching optional filters ordered newest-first.
func (s *Store) ListTasks(toRole, fromRole, status, kind string, limit int) ([]*Task, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	var conds []string
	var args []any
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
	rows, err := s.db.Query(q, args...)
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

// ClaimNextQueuedTask atomically leases the oldest queued task for toRole.
func (s *Store) ClaimNextQueuedTask(toRole, workerID string, leaseSec int) (*Task, error) {
	if leaseSec <= 0 {
		leaseSec = 180
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	nowUnix := time.Now().Unix()
	_, _ = tx.Exec(`UPDATE tasks SET status=?, claimed_by='', lease_expires_at=0, updated_at=? WHERE to_role=? AND status=? AND lease_expires_at > 0 AND lease_expires_at < ?`,
		StatusQueued, nowRFC3339(), toRole, StatusRunning, nowUnix)

	var id string
	err = tx.QueryRow(`SELECT id FROM tasks WHERE to_role=? AND status=? ORDER BY created_at ASC LIMIT 1`, toRole, StatusQueued).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	exp := time.Now().Add(time.Duration(leaseSec) * time.Second).Unix()
	res, err := tx.Exec(`UPDATE tasks SET status=?, claimed_by=?, lease_expires_at=?, updated_at=? WHERE id=? AND status=?`,
		StatusRunning, workerID, exp, nowRFC3339(), id, StatusQueued)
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
	err := s.db.QueryRow(`SELECT COUNT(*) FROM tasks WHERE to_role=? AND status=?`, toRole, StatusRunning).Scan(&n)
	return n, err
}

// SetAgyConversation records the spawned Antigravity conversation ID for a task.
func (s *Store) SetAgyConversation(taskID, convID string) error {
	_, err := s.db.Exec(`UPDATE tasks SET agy_conversation_id=?, updated_at=? WHERE id=?`, convID, nowRFC3339(), taskID)
	return err
}

// HeartbeatTask extends the lease on a running task.
func (s *Store) HeartbeatTask(taskID, actorRole, note string, leaseSec int) (*Task, error) {
	if leaseSec <= 0 {
		leaseSec = 180
	}
	exp := time.Now().Add(time.Duration(leaseSec) * time.Second).Unix()
	res, err := s.db.Exec(`UPDATE tasks SET lease_expires_at=?, updated_at=? WHERE id=? AND to_role=? AND status=?`,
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

// RequestInput transitions a running task into needs_input.
func (s *Store) RequestInput(taskID, actorRole, question string, requiresHuman bool) (*Task, error) {
	reqInt := 0
	if requiresHuman {
		reqInt = 1
	}
	res, err := s.db.Exec(`UPDATE tasks SET status=?, question=?, requires_human_approval=?, lease_expires_at=0, updated_at=? WHERE id=? AND to_role=? AND status IN (?, ?)`,
		StatusNeedsInput, question, reqInt, nowRFC3339(), taskID, actorRole, StatusRunning, StatusQueued)
	if err != nil {
		return nil, err
	}
	if aff, _ := res.RowsAffected(); aff == 0 {
		return nil, ErrInvalidTransition
	}
	_, _ = s.AddMessage(taskID, actorRole, question, nil)
	s.Notify("task:" + taskID)
	s.Notify("task_update")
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
	_, err = s.db.Exec(`UPDATE tasks SET status=?, human_approved=?, error_msg=?, updated_at=? WHERE id=?`,
		nextStatus, appVal, errMsg, nowRFC3339(), taskID)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(note) != "" {
		_, _ = s.AddMessage(taskID, config.RoleAdmin, note, nil)
	}
	if approved {
		s.Notify(t.ToRole)
	}
	s.Notify("task:" + taskID)
	s.Notify("task_update")
	return s.GetTask(taskID)
}

// DeliverResult finalizes a task as done or failed.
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
	if t.Status == StatusDone || t.Status == StatusCanceled {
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
	_, err = s.db.Exec(`UPDATE tasks SET status=?, summary=?, result_artifact_ids_json=?, result_metadata_json=?, git_branch=?, error_msg=?, lease_expires_at=0, updated_at=? WHERE id=?`,
		status, summary, string(artJSON), metaStr, branch, errMsg, nowRFC3339(), taskID)
	if err != nil {
		return nil, err
	}
	s.Notify("task:" + taskID)
	s.Notify("task_update")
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
	_, err = s.db.Exec(`UPDATE tasks SET status=?, error_msg=?, lease_expires_at=0, updated_at=? WHERE id=?`,
		StatusCanceled, reason, nowRFC3339(), taskID)
	if err != nil {
		return nil, err
	}
	s.Notify("task:" + taskID)
	s.Notify("task_update")
	return s.GetTask(taskID)
}
