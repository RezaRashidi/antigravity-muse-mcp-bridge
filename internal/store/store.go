package store

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "github.com/ncruces/go-sqlite3/driver"
)

var (
	ErrNotFound            = errorsNew("not found")
	ErrLoopLimitExceeded   = errorsNew("loop_limit_exceeded")
	ErrHumanApprovalLocked = errorsNew("requires_human_approval: only admin can approve or deny")
	ErrInvalidTransition   = errorsNew("invalid task status transition")
	ErrQuotaExceeded       = errorsNew("artifact disk quota exceeded")
	ErrTooManyUploads      = errorsNew("too many concurrent active upload sessions")
	ErrIdempotencyConflict = errorsNew("idempotency_key reused with different task payload")
)

type auditEvent struct {
	actorRole string
	actorID   string
	remoteIP  string
	action    string
	taskID    string
	status    string
	detail    string
	createdAt string
}

// Store wraps SQLite state (separate immediate-write and WAL read pools), cached revocations,
// batched async audit writer, and wake channels.
type Store struct {
	wdb         *sql.DB
	rdb         *sql.DB
	wakeMu      sync.Mutex
	waiters     map[string]map[chan struct{}]struct{}
	revokedMu   sync.RWMutex
	revoked     map[string]int64
	auditMu     sync.RWMutex
	auditClosed bool
	auditCh     chan auditEvent
	auditDrops  atomic.Int64
	lastDropLog atomic.Int64
	auditWG     sync.WaitGroup
}

// Open initializes the SQLite database in WAL mode with schema migrations, 0600 permissions, and read/write pools.
func Open(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir db dir: %w", err)
	}
	// Pre-create DB file with 0600 to prevent a creation-time world-readable window.
	if f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0o600); err == nil { // #nosec G304 -- configured DB path
		_ = f.Close()
	}

	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		absPath = dbPath
	}
	slashPath := filepath.ToSlash(absPath)
	var baseURI string
	if strings.HasPrefix(slashPath, "/") {
		baseURI = (&url.URL{Scheme: "file", Path: slashPath}).String()
	} else {
		// ncruces/go-sqlite3's POSIX-compiled WASM engine passes the URI path verbatim to os.OpenFile;
		// Windows drive paths must use file:C:/... (opaque) rather than file:///C:/... (/C:/...).
		parts := strings.Split(slashPath, "/")
		for i := 1; i < len(parts); i++ {
			parts[i] = url.PathEscape(parts[i])
		}
		baseURI = "file:" + strings.Join(parts, "/")
	}

	wDSN := baseURI + "?_txlock=immediate&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=journal_size_limit(67108864)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-8000)"
	wdb, err := sql.Open("sqlite3", wDSN)
	if err != nil {
		return nil, fmt.Errorf("open sqlite write pool: %w", err)
	}
	wdb.SetMaxOpenConns(1)
	if err := initSchema(wdb); err != nil {
		_ = wdb.Close()
		return nil, err
	}
	// Limit read pool to 2 connections to bound ncruces/go-sqlite3 WASM linear memory heaps.
	rDSN := baseURI + "?_pragma=busy_timeout(5000)&_pragma=query_only(ON)&_pragma=temp_store(MEMORY)&_pragma=cache_size(-4000)"
	rdb, err := sql.Open("sqlite3", rDSN)
	if err != nil {
		_ = wdb.Close()
		return nil, fmt.Errorf("open sqlite read pool: %w", err)
	}
	rdb.SetMaxOpenConns(2)
	_ = os.Chmod(dbPath, 0o600)
	_ = os.Chmod(dbPath+"-wal", 0o600)
	_ = os.Chmod(dbPath+"-shm", 0o600)

	st := &Store{
		wdb:     wdb,
		rdb:     rdb,
		waiters: map[string]map[chan struct{}]struct{}{},
		revoked: map[string]int64{},
		auditCh: make(chan auditEvent, 512),
	}
	if err := st.loadRevokedSessions(); err != nil {
		_ = st.Close()
		return nil, err
	}
	st.auditWG.Add(1)
	go st.runAuditWriter()
	return st, nil
}

func (s *Store) flushAuditBatch(batch []auditEvent) {
	if len(batch) == 0 {
		return
	}
	tx, err := s.wdb.Begin()
	if err != nil {
		return
	}
	stmt, err := tx.Prepare(`INSERT INTO audit_log (actor_role, actor_id, remote_ip, action, task_id, status, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		return
	}
	for _, ev := range batch {
		_, _ = stmt.Exec(ev.actorRole, ev.actorID, ev.remoteIP, ev.action, ev.taskID, ev.status, ev.detail, ev.createdAt)
	}
	_ = stmt.Close()
	_ = tx.Commit()
}

func (s *Store) runAuditWriter() {
	defer s.auditWG.Done()
	const maxBatch = 50
	batch := make([]auditEvent, 0, maxBatch)
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case ev, ok := <-s.auditCh:
			if !ok {
				s.flushAuditBatch(batch)
				return
			}
			batch = append(batch, ev)
			if len(batch) >= maxBatch {
				s.flushAuditBatch(batch)
				batch = batch[:0]
			}
		case <-tick.C:
			if len(batch) > 0 {
				s.flushAuditBatch(batch)
				batch = batch[:0]
			}
		}
	}
}

// AuditDrops returns the number of audit events dropped due to a saturated async queue.
func (s *Store) AuditDrops() int64 {
	return s.auditDrops.Load()
}

func (s *Store) recordAuditDrop() {
	drops := s.auditDrops.Add(1)
	now := time.Now().Unix()
	last := s.lastDropLog.Load()
	if now-last >= 60 && s.lastDropLog.CompareAndSwap(last, now) {
		log.Printf("[store] warning: audit queue saturated, total dropped events=%d", drops)
	}
}

// FlushAudit drains queued asynchronous audit entries synchronously (used by tests and shutdown).
func (s *Store) FlushAudit() {
	s.auditMu.Lock()
	if s.auditClosed {
		s.auditMu.Unlock()
		return
	}
	s.auditClosed = true
	close(s.auditCh)
	s.auditMu.Unlock()
	s.auditWG.Wait()
}

// Checkpoint runs a passive WAL checkpoint and query planner optimization.
func (s *Store) Checkpoint() {
	_, _ = s.wdb.Exec(`PRAGMA wal_checkpoint(PASSIVE)`)
	_, _ = s.wdb.Exec(`PRAGMA optimize`)
}

// Ping verifies read pool responsiveness for health checks.
func (s *Store) Ping(ctx context.Context) error {
	var one int
	return s.rdb.QueryRowContext(ctx, `SELECT 1`).Scan(&one)
}

// Close flushes queued audit entries and closes the underlying SQLite pools.
func (s *Store) Close() error {
	s.FlushAudit()
	rErr := s.rdb.Close()
	wErr := s.wdb.Close()
	if wErr != nil {
		return wErr
	}
	return rErr
}

func (s *Store) loadRevokedSessions() error {
	now := time.Now().Unix()
	rows, err := s.rdb.Query(`SELECT sid, expires_at FROM revoked_sessions WHERE expires_at >= ?`, now)
	if err != nil {
		return fmt.Errorf("load revoked sessions: %w", err)
	}
	defer rows.Close()
	s.revokedMu.Lock()
	defer s.revokedMu.Unlock()
	for rows.Next() {
		var sid string
		var exp int64
		if err := rows.Scan(&sid, &exp); err != nil {
			return err
		}
		s.revoked[sid] = exp
	}
	return rows.Err()
}

func tableHasColumn(db *sql.DB, table, column string) (bool, error) {
	rows, err := db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notNull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == column {
			return true, nil
		}
	}
	return false, rows.Err()
}

func ensureColumn(db *sql.DB, table, column, defSQL string) error {
	has, err := tableHasColumn(db, table, column)
	if err != nil {
		return err
	}
	if has {
		return nil
	}
	_, err = db.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + defSQL)
	return err
}

func initSchema(db *sql.DB) error {
	const ddl = `
CREATE TABLE IF NOT EXISTS tasks (
	id TEXT PRIMARY KEY,
	parent_task_id TEXT NOT NULL DEFAULT '',
	root_task_id TEXT NOT NULL DEFAULT '',
	hop_count INTEGER NOT NULL DEFAULT 0,
	idempotency_key TEXT NOT NULL DEFAULT '',
	idemp_hash TEXT NOT NULL DEFAULT '',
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
	dispatch_attempts INTEGER NOT NULL DEFAULT 0,
	next_dispatch_at INTEGER NOT NULL DEFAULT 0,
	started_at TEXT NOT NULL DEFAULT '',
	summary TEXT NOT NULL DEFAULT '',
	result_artifact_ids_json TEXT NOT NULL DEFAULT '[]',
	result_metadata_json TEXT NOT NULL DEFAULT '{}',
	error_msg TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_to_status ON tasks(to_role, status, created_at);
CREATE INDEX IF NOT EXISTS idx_tasks_to_created ON tasks(to_role, created_at);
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

CREATE TABLE IF NOT EXISTS task_artifacts (
	artifact_id TEXT NOT NULL,
	task_id TEXT NOT NULL,
	PRIMARY KEY (artifact_id, task_id),
	FOREIGN KEY(task_id) REFERENCES tasks(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_task_artifacts_task ON task_artifacts(task_id);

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
CREATE INDEX IF NOT EXISTS idx_artifacts_disk_path ON artifacts(disk_path);

CREATE TABLE IF NOT EXISTS uploads (
	id TEXT PRIMARY KEY,
	owner_role TEXT NOT NULL,
	task_id TEXT NOT NULL DEFAULT '',
	filename TEXT NOT NULL,
	mime_type TEXT NOT NULL,
	total_size INTEGER NOT NULL,
	received_bytes INTEGER NOT NULL DEFAULT 0,
	expected_sha256 TEXT NOT NULL DEFAULT '',
	sha_state BLOB,
	temp_path TEXT NOT NULL,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_uploads_updated ON uploads(updated_at);
CREATE INDEX IF NOT EXISTS idx_uploads_owner ON uploads(owner_role);
CREATE INDEX IF NOT EXISTS idx_uploads_temp_path ON uploads(temp_path);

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
	var schemaVer int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&schemaVer); err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	if schemaVer < 2 {
		if err := ensureColumn(db, "tasks", "started_at", "started_at TEXT NOT NULL DEFAULT ''"); err != nil {
			return fmt.Errorf("migrate tasks.started_at: %w", err)
		}
		if err := ensureColumn(db, "uploads", "sha_state", "sha_state BLOB"); err != nil {
			return fmt.Errorf("migrate uploads.sha_state: %w", err)
		}
		if _, err := db.Exec(`INSERT OR IGNORE INTO task_artifacts (artifact_id, task_id)
			SELECT j.value, t.id FROM tasks t, json_each(t.artifact_ids_json) j
			WHERE t.artifact_ids_json != '[]' AND typeof(j.value) = 'text' AND j.value != ''`); err != nil {
			return fmt.Errorf("backfill task input artifacts: %w", err)
		}
		if _, err := db.Exec(`INSERT OR IGNORE INTO task_artifacts (artifact_id, task_id)
			SELECT j.value, t.id FROM tasks t, json_each(t.result_artifact_ids_json) j
			WHERE t.result_artifact_ids_json != '[]' AND typeof(j.value) = 'text' AND j.value != ''`); err != nil {
			return fmt.Errorf("backfill task result artifacts: %w", err)
		}
		if _, err := db.Exec(`INSERT OR IGNORE INTO task_artifacts (artifact_id, task_id)
			SELECT j.value, m.task_id FROM task_messages m, json_each(m.artifact_ids_json) j
			WHERE m.artifact_ids_json != '[]' AND typeof(j.value) = 'text' AND j.value != ''`); err != nil {
			return fmt.Errorf("backfill message artifacts: %w", err)
		}
	}
	if schemaVer < 3 {
		for _, col := range []struct{ name, def string }{
			{"idemp_hash", "idemp_hash TEXT NOT NULL DEFAULT ''"},
			{"dispatch_attempts", "dispatch_attempts INTEGER NOT NULL DEFAULT 0"},
			{"next_dispatch_at", "next_dispatch_at INTEGER NOT NULL DEFAULT 0"},
		} {
			if err := ensureColumn(db, "tasks", col.name, col.def); err != nil {
				return fmt.Errorf("migrate tasks.%s: %w", col.name, err)
			}
		}
		if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_tasks_next_dispatch ON tasks(to_role, status, next_dispatch_at)`); err != nil {
			return fmt.Errorf("create idx_tasks_next_dispatch: %w", err)
		}
		if _, err := db.Exec(`PRAGMA user_version = 3`); err != nil {
			return fmt.Errorf("set schema version: %w", err)
		}
	}
	return nil
}

// Subscribe registers a single buffered notification channel across one or more keys.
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
