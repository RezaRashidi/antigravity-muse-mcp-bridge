package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	_ "modernc.org/sqlite"
)

var (
	ErrNotFound            = errorsNew("not found")
	ErrLoopLimitExceeded   = errorsNew("loop_limit_exceeded")
	ErrHumanApprovalLocked = errorsNew("requires_human_approval: only admin can approve or deny")
	ErrInvalidTransition   = errorsNew("invalid task status transition")
)

// Store wraps SQLite state (separate write and WAL read pools) and targeted wake channels.
type Store struct {
	wdb     *sql.DB
	rdb     *sql.DB
	wakeMu  sync.Mutex
	waiters map[string]map[chan struct{}]struct{}
}

// Open initializes the SQLite database in WAL mode with schema migrations and read/write pools.
func Open(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir db dir: %w", err)
	}
	wDSN := dbPath + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)"
	wdb, err := sql.Open("sqlite", wDSN)
	if err != nil {
		return nil, fmt.Errorf("open sqlite write pool: %w", err)
	}
	wdb.SetMaxOpenConns(1)
	if err := initSchema(wdb); err != nil {
		_ = wdb.Close()
		return nil, err
	}
	rDSN := dbPath + "?_pragma=busy_timeout(5000)&_pragma=query_only(ON)"
	rdb, err := sql.Open("sqlite", rDSN)
	if err != nil {
		_ = wdb.Close()
		return nil, fmt.Errorf("open sqlite read pool: %w", err)
	}
	rdb.SetMaxOpenConns(4)
	_ = os.Chmod(dbPath, 0o600)
	_ = os.Chmod(dbPath+"-wal", 0o600)
	_ = os.Chmod(dbPath+"-shm", 0o600)
	return &Store{
		wdb:     wdb,
		rdb:     rdb,
		waiters: map[string]map[chan struct{}]struct{}{},
	}, nil
}

// Close closes the underlying SQLite pools.
func (s *Store) Close() error {
	rErr := s.rdb.Close()
	wErr := s.wdb.Close()
	if wErr != nil {
		return wErr
	}
	return rErr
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
	started_at TEXT NOT NULL DEFAULT '',
	summary TEXT NOT NULL DEFAULT '',
	result_artifact_ids_json TEXT NOT NULL DEFAULT '[]',
	result_metadata_json TEXT NOT NULL DEFAULT '{}',
	error_msg TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_to_status ON tasks(to_role, status, created_at);
CREATE INDEX IF NOT EXISTS idx_tasks_from_created ON tasks(from_role, created_at);
CREATE INDEX IF NOT EXISTS idx_tasks_status_created ON tasks(status, created_at);
CREATE INDEX IF NOT EXISTS idx_tasks_lease ON tasks(to_role, status, lease_expires_at);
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
CREATE INDEX IF NOT EXISTS idx_uploads_updated ON uploads(updated_at);

CREATE TABLE IF NOT EXISTS revoked_sessions (
	sid TEXT PRIMARY KEY,
	expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_revoked_exp ON revoked_sessions(expires_at);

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
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
`
	if _, err := db.Exec(ddl); err != nil {
		return fmt.Errorf("init schema: %w", err)
	}
	// Backwards-compatible migration for existing databases missing started_at.
	_, _ = db.Exec(`ALTER TABLE tasks ADD COLUMN started_at TEXT NOT NULL DEFAULT ''`)
	return nil
}

// Subscribe registers a single buffered notification channel across one or more keys.
// Callers must invoke the returned unsubscribe function when done.
func (s *Store) Subscribe(keys ...string) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	s.wakeMu.Lock()
	for _, k := range keys {
		if k == "" {
			continue
		}
		m, ok := s.waiters[k]
		if !ok {
			m = map[chan struct{}]struct{}{}
			s.waiters[k] = m
		}
		m[ch] = struct{}{}
	}
	s.wakeMu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			s.wakeMu.Lock()
			for _, k := range keys {
				if m, ok := s.waiters[k]; ok {
					delete(m, ch)
					if len(m) == 0 {
						delete(s.waiters, k)
					}
				}
			}
			s.wakeMu.Unlock()
		})
	}
	return ch, unsub
}

// Notify wakes all waiters subscribed to key without spawning goroutines or closing shared channels.
func (s *Store) Notify(key string) {
	s.wakeMu.Lock()
	if m, ok := s.waiters[key]; ok {
		for ch := range m {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}
	s.wakeMu.Unlock()
}
