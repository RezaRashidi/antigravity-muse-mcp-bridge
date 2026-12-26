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
	ErrNotFound             = errorsNew("not found")
	ErrLoopLimitExceeded    = errorsNew("loop_limit_exceeded")
	ErrHumanApprovalLocked  = errorsNew("requires_human_approval: only admin can approve or deny")
	ErrInvalidTransition    = errorsNew("invalid task status transition")
	ErrQuotaExceeded        = errorsNew("artifact disk quota exceeded")
	ErrTooManyUploads       = errorsNew("too many concurrent active upload sessions")
	ErrIdempotencyConflict  = errorsNew("idempotency_key reused with different task payload")
	ErrQueueFull            = errorsNew("task queue depth limit exceeded")
	ErrMessageLimitExceeded = errorsNew("task message count or byte limit exceeded")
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
		s.recordAuditDrops(int64(len(batch)), err)
		return
	}
	stmt, err := tx.Prepare(`INSERT INTO audit_log (actor_role, actor_id, remote_ip, action, task_id, status, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		s.recordAuditDrops(int64(len(batch)), err)
		return
	}
	var execErr error
	for _, ev := range batch {
		if _, err := stmt.Exec(ev.actorRole, ev.actorID, ev.remoteIP, ev.action, ev.taskID, ev.status, ev.detail, ev.createdAt); err != nil && execErr == nil {
			execErr = err
		}
	}
	_ = stmt.Close()
	if err := tx.Commit(); err != nil {
		s.recordAuditDrops(int64(len(batch)), err)
	} else if execErr != nil {
		s.recordAuditDrops(1, execErr)
	}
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
	s.recordAuditDrops(1, nil)
}

func (s *Store) recordAuditDrops(n int64, cause error) {
	if n <= 0 {
		return
	}
	drops := s.auditDrops.Add(n)
	now := time.Now().Unix()
	last := s.lastDropLog.Load()
	if now-last >= 60 && s.lastDropLog.CompareAndSwap(last, now) {
		if cause != nil {
			log.Printf("[store] warning: audit flush error (%v), total dropped events=%d", cause, drops)
		} else {
			log.Printf("[store] warning: audit queue saturated, total dropped events=%d", drops)
		}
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

// HasWaiter reports whether at least one live subscriber (e.g. wait_task_result) is currently waiting on key.
func (s *Store) HasWaiter(key string) bool {
	s.wakeMu.Lock()
	n := len(s.waiters[key])
	s.wakeMu.Unlock()
	return n > 0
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
