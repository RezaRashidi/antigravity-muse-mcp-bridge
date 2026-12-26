package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"agy-muse-mcp/internal/config"
)

// CreateUploadAtomic enforces active-upload and disk-quota limits atomically before inserting a session.
func (s *Store) CreateUploadAtomic(u UploadSession, maxActive int, maxDiskBytes int64, extraInFlightBytes int64) error {
	now := nowRFC3339()
	if u.CreatedAt == "" {
		u.CreatedAt = now
	}
	u.UpdatedAt = now
	tx, err := s.wdb.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if maxActive > 0 {
		var active int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM uploads WHERE owner_role=?`, u.OwnerRole).Scan(&active); err != nil {
			return err
		}
		if active >= maxActive {
			return ErrTooManyUploads
		}
	}
	if maxDiskBytes > 0 {
		var used int64
		if err := tx.QueryRow(`SELECT COALESCE((SELECT SUM(size_bytes) FROM artifacts), 0) + COALESCE((SELECT SUM(total_size) FROM uploads), 0)`).Scan(&used); err != nil {
			return err
		}
		if extraInFlightBytes > 0 {
			used += extraInFlightBytes
		}
		if used+u.TotalSize > maxDiskBytes {
			return fmt.Errorf("%w (%d/%d bytes)", ErrQuotaExceeded, used, maxDiskBytes)
		}
	}
	if _, err := tx.Exec(`INSERT INTO uploads (id, owner_role, task_id, filename, mime_type, total_size, received_bytes, expected_sha256, sha_state, temp_path, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.OwnerRole, u.TaskID, u.Filename, u.MimeType, u.TotalSize, u.ReceivedBytes, u.ExpectedSHA256, u.SHAState, u.TempPath, u.CreatedAt, u.UpdatedAt); err != nil {
		return err
	}
	return tx.Commit()
}

// GetUpload fetches an upload session by ID.
func (s *Store) GetUpload(id string) (*UploadSession, error) {
	var u UploadSession
	err := s.rdb.QueryRow(`SELECT id, owner_role, task_id, filename, mime_type, total_size, received_bytes, expected_sha256, sha_state, temp_path, created_at, updated_at FROM uploads WHERE id=?`, id).
		Scan(&u.ID, &u.OwnerRole, &u.TaskID, &u.Filename, &u.MimeType, &u.TotalSize, &u.ReceivedBytes, &u.ExpectedSHA256, &u.SHAState, &u.TempPath, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &u, err
}

// UpdateUploadProgress updates received_bytes and incremental SHA-256 state on an upload session.
func (s *Store) UpdateUploadProgress(id string, offset int64, shaState []byte) error {
	_, err := s.wdb.Exec(`UPDATE uploads SET received_bytes=?, sha_state=?, updated_at=? WHERE id=?`, offset, shaState, nowRFC3339(), id)
	return err
}

// DeleteUpload removes an upload session row.
func (s *Store) DeleteUpload(id string) error {
	_, err := s.wdb.Exec(`DELETE FROM uploads WHERE id=?`, id)
	return err
}

// ListStaleUploads returns upload sessions not updated since cutoff.
func (s *Store) ListStaleUploads(cutoff time.Time) ([]UploadSession, error) {
	rows, err := s.rdb.Query(`SELECT id, owner_role, task_id, filename, mime_type, total_size, received_bytes, expected_sha256, sha_state, temp_path, created_at, updated_at FROM uploads WHERE updated_at < ?`, cutoff.UTC().Format(time.RFC3339))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UploadSession
	for rows.Next() {
		var u UploadSession
		if err := rows.Scan(&u.ID, &u.OwnerRole, &u.TaskID, &u.Filename, &u.MimeType, &u.TotalSize, &u.ReceivedBytes, &u.ExpectedSHA256, &u.SHAState, &u.TempPath, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// RevokeSession persists a revoked Mcp-Session-Id to SQLite and updates the in-memory revocation set.
func (s *Store) RevokeSession(sid string, expiresAt int64) error {
	if _, err := s.wdb.Exec(`INSERT OR REPLACE INTO revoked_sessions (sid, expires_at) VALUES (?, ?)`, sid, expiresAt); err != nil {
		return err
	}
	s.revokedMu.Lock()
	s.revoked[sid] = expiresAt
	s.revokedMu.Unlock()
	return nil
}

// IsSessionRevoked checks the in-memory revocation cache in O(1) without per-request DB I/O.
func (s *Store) IsSessionRevoked(sid string) bool {
	s.revokedMu.RLock()
	exp, ok := s.revoked[sid]
	s.revokedMu.RUnlock()
	return ok && exp >= time.Now().Unix()
}

// PruneOldRecords removes expired revoked sessions, old audit entries, and old terminal tasks.
func (s *Store) PruneOldRecords(auditRetentionDays, taskRetentionDays int) {
	if auditRetentionDays <= 0 {
		auditRetentionDays = 90
	}
	if taskRetentionDays <= 0 {
		taskRetentionDays = 90
	}
	nowUnix := time.Now().Unix()
	_, _ = s.wdb.Exec(`DELETE FROM revoked_sessions WHERE expires_at < ?`, nowUnix)
	s.revokedMu.Lock()
	for sid, exp := range s.revoked {
		if exp < nowUnix {
			delete(s.revoked, sid)
		}
	}
	s.revokedMu.Unlock()

	auditCutoff := time.Now().UTC().AddDate(0, 0, -auditRetentionDays).Format(time.RFC3339)
	s.deleteInBatches(`DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log WHERE created_at < ? LIMIT 1000)`, auditCutoff)
	// Hard-cap audit_log at 50,000 newest rows in batches to avoid long write-lock stalls.
	for i := 0; i < 20; i++ {
		res, err := s.wdb.Exec(`DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log WHERE id <= (SELECT id FROM audit_log ORDER BY id DESC LIMIT 1 OFFSET 50000) LIMIT 1000)`)
		if err != nil {
			break
		}
		if n, _ := res.RowsAffected(); n < 1000 {
			break
		}
	}

	taskCutoff := time.Now().UTC().AddDate(0, 0, -taskRetentionDays).Format(time.RFC3339)
	s.deleteInBatches(`DELETE FROM tasks WHERE id IN (SELECT id FROM tasks WHERE status IN (?, ?, ?) AND updated_at < ? LIMIT 500)`,
		StatusDone, StatusFailed, StatusCanceled, taskCutoff)
	s.deleteInBatches(`DELETE FROM task_notifications WHERE id IN (SELECT id FROM task_notifications WHERE status IN (?, ?, ?) AND updated_at < ? LIMIT 500)`,
		NotifyStatusSent, NotifyStatusSkipped, NotifyStatusFailed, taskCutoff)
}

func (s *Store) deleteInBatches(query string, args ...any) {
	for i := 0; i < 20; i++ {
		res, err := s.wdb.Exec(query, args...)
		if err != nil {
			return
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return
		}
	}
}

const (
	maxMessagesPerTask     = 100
	maxMessageRunesPerTask = 512 * 1024
)

// AddMessage atomically appends a message (with per-task count/char caps) and only resumes non-human-gated needs_input tasks.
func (s *Store) AddMessage(taskID, fromRole, body string, artifactIDs []string) (*TaskMessage, error) {
	msg, _, err := s.AddMessageWithPrevConv(taskID, fromRole, body, artifactIDs)
	return msg, err
}

// AddMessageWithPrevConv appends a message and returns any superseded agy_conversation_id when resuming from needs_input.
func (s *Store) AddMessageWithPrevConv(taskID, fromRole, body string, artifactIDs []string) (*TaskMessage, string, error) {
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
	if isTerminalStatus(t.Status) {
		return nil, "", ErrInvalidTransition
	}
	if t.Status == StatusNeedsInput && t.RequiresHumanApproval && fromRole != config.RoleAdmin && fromRole != t.ToRole {
		return nil, "", ErrHumanApprovalLocked
	}
	var msgCount, msgRunes int64
	if err := tx.QueryRow(`SELECT COUNT(*), COALESCE(SUM(LENGTH(body)), 0) FROM task_messages WHERE task_id=?`, taskID).Scan(&msgCount, &msgRunes); err != nil {
		return nil, "", err
	}
	if msgCount >= maxMessagesPerTask || msgRunes+int64(utf8.RuneCountInString(body)) > maxMessageRunesPerTask {
		return nil, "", ErrMessageLimitExceeded
	}
	arts := nonNilSlice(artifactIDs)
	artJSON, _ := json.Marshal(arts)
	now := nowRFC3339()
	res, err := tx.Exec(`INSERT INTO task_messages (task_id, from_role, body, artifact_ids_json, created_at) VALUES (?, ?, ?, ?, ?)`,
		taskID, fromRole, body, string(artJSON), now)
	if err != nil {
		return nil, "", err
	}
	msgID, _ := res.LastInsertId()
	if err := insertTaskArtifacts(tx, taskID, arts); err != nil {
		return nil, "", err
	}
	resumed := false
	prevConvID := ""
	if t.Status == StatusNeedsInput && !t.RequiresHumanApproval && fromRole != t.ToRole {
		prevConvID = t.AgyConversationID
		uRes, uErr := tx.Exec(`UPDATE tasks SET status=?, agy_conversation_id='', result_fetched_at='', updated_at=? WHERE id=? AND status=? AND requires_human_approval=0`,
			StatusQueued, now, taskID, StatusNeedsInput)
		if uErr != nil {
			return nil, "", uErr
		}
		if aff, _ := uRes.RowsAffected(); aff > 0 {
			resumed = true
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, "", err
	}
	if resumed {
		s.Notify(t.ToRole)
		s.Notify("task:" + taskID)
	}
	return &TaskMessage{ID: msgID, TaskID: taskID, FromRole: fromRole, Body: body, ArtifactIDs: arts, CreatedAt: now}, prevConvID, nil
}

// ListMessages returns up to 200 messages for a task in chronological order.
func (s *Store) ListMessages(taskID string) ([]TaskMessage, error) {
	msgs, _, err := s.ListMessagesPaged(taskID, 200, 0)
	return msgs, err
}

// ListMessagesPaged returns paginated messages with id > afterID and reports whether more messages exist.
func (s *Store) ListMessagesPaged(taskID string, limit int, afterID int64) ([]TaskMessage, bool, error) {
	if limit <= 0 {
		limit = 50
	} else if limit > 200 {
		limit = 200
	}
	rows, err := s.rdb.Query(`SELECT id, task_id, from_role, body, artifact_ids_json, created_at FROM task_messages WHERE task_id=? AND id > ? ORDER BY id ASC LIMIT ?`, taskID, afterID, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []TaskMessage
	for rows.Next() {
		var m TaskMessage
		var artJSON string
		if err := rows.Scan(&m.ID, &m.TaskID, &m.FromRole, &m.Body, &artJSON, &m.CreatedAt); err != nil {
			return nil, false, err
		}
		_ = json.Unmarshal([]byte(artJSON), &m.ArtifactIDs)
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

// ListRecentMessages returns the newest limit messages for a task in chronological order.
func (s *Store) ListRecentMessages(taskID string, limit int) ([]TaskMessage, error) {
	if limit <= 0 {
		limit = 10
	} else if limit > 200 {
		limit = 200
	}
	rows, err := s.rdb.Query(`SELECT id, task_id, from_role, body, artifact_ids_json, created_at FROM (
		SELECT id, task_id, from_role, body, artifact_ids_json, created_at FROM task_messages WHERE task_id=? ORDER BY id DESC LIMIT ?
	) ORDER BY id ASC`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskMessage
	for rows.Next() {
		var m TaskMessage
		var artJSON string
		if err := rows.Scan(&m.ID, &m.TaskID, &m.FromRole, &m.Body, &artJSON, &m.CreatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(artJSON), &m.ArtifactIDs)
		out = append(out, m)
	}
	return out, rows.Err()
}

// LogAudit enqueues an audit event asynchronously so hot read/download paths never block on SQLite writes.
func (s *Store) LogAudit(actorRole, actorID, remoteIP, action, taskID, status, detail string) {
	ev := auditEvent{
		actorRole: actorRole,
		actorID:   actorID,
		remoteIP:  remoteIP,
		action:    action,
		taskID:    taskID,
		status:    status,
		detail:    detail,
		createdAt: nowRFC3339(),
	}
	s.auditMu.RLock()
	if !s.auditClosed {
		select {
		case s.auditCh <- ev:
		default:
			s.recordAuditDrop()
		}
	}
	s.auditMu.RUnlock()
}

// ListAudit returns the most recent audit entries.
func (s *Store) ListAudit(limit int) ([]AuditEntry, error) {
	if limit <= 0 {
		limit = 30
	} else if limit > 200 {
		limit = 200
	}
	rows, err := s.rdb.Query(`SELECT id, actor_role, actor_id, remote_ip, action, task_id, status, detail, created_at FROM audit_log ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.ActorRole, &e.ActorID, &e.RemoteIP, &e.Action, &e.TaskID, &e.Status, &e.Detail, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
