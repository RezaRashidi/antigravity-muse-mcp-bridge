package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"agy-muse-mcp/internal/config"
)

const taskSelectSQL = `
SELECT
	id, parent_task_id, root_task_id, hop_count, idempotency_key,
	from_role, to_role, kind, status, prompt, params_json,
	project_key, git_branch, model, artifact_ids_json, agy_conversation_id,
	requires_human_approval, human_approved, question, claimed_by, lease_expires_at, started_at,
	summary, result_artifact_ids_json, result_metadata_json, error_msg, created_at, updated_at
FROM tasks`

type rowScanner interface {
	Scan(dest ...any) error
}

func scanTask(sc rowScanner) (*Task, error) {
	var t Task
	var paramsStr, artStr, resArtStr, resMetaStr string
	var reqHuman int
	var humanApp sql.NullInt64
	if err := sc.Scan(
		&t.ID, &t.ParentTaskID, &t.RootTaskID, &t.HopCount, &t.IdempotencyKey,
		&t.FromRole, &t.ToRole, &t.Kind, &t.Status, &t.Prompt, &paramsStr,
		&t.ProjectKey, &t.GitBranch, &t.Model, &artStr, &t.AgyConversationID,
		&reqHuman, &humanApp, &t.Question, &t.ClaimedBy, &t.LeaseExpiresAt, &t.StartedAt,
		&t.Summary, &resArtStr, &resMetaStr, &t.ErrorMsg, &t.CreatedAt, &t.UpdatedAt,
	); err != nil {
		return nil, err
	}
	t.RequiresHumanApproval = reqHuman != 0
	if humanApp.Valid {
		v := humanApp.Int64 != 0
		t.HumanApproved = &v
	}
	if paramsStr != "" && paramsStr != "{}" {
		t.Params = json.RawMessage(paramsStr)
	}
	if resMetaStr != "" && resMetaStr != "{}" {
		t.ResultMetadata = json.RawMessage(resMetaStr)
	}
	_ = json.Unmarshal([]byte(artStr), &t.ArtifactIDs)
	_ = json.Unmarshal([]byte(resArtStr), &t.ResultArtifactIDs)
	return &t, nil
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// SaveArtifact persists a completed artifact record.
func (s *Store) SaveArtifact(a Artifact) error {
	if a.CreatedAt == "" {
		a.CreatedAt = nowRFC3339()
	}
	_, err := s.wdb.Exec(`INSERT INTO artifacts (id, owner_role, task_id, filename, mime_type, size_bytes, sha256, disk_path, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.OwnerRole, a.TaskID, a.Filename, a.MimeType, a.SizeBytes, a.SHA256, a.DiskPath, a.CreatedAt)
	return err
}

// GetArtifact fetches an artifact by ID.
func (s *Store) GetArtifact(id string) (*Artifact, error) {
	var a Artifact
	err := s.rdb.QueryRow(`SELECT id, owner_role, task_id, filename, mime_type, size_bytes, sha256, disk_path, created_at FROM artifacts WHERE id=?`, id).
		Scan(&a.ID, &a.OwnerRole, &a.TaskID, &a.Filename, &a.MimeType, &a.SizeBytes, &a.SHA256, &a.DiskPath, &a.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &a, err
}

// GetArtifactsByIDs loads multiple artifacts in a single query.
func (s *Store) GetArtifactsByIDs(ids []string) (map[string]*Artifact, error) {
	out := make(map[string]*Artifact, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	placeholders := strings.Repeat("?,", len(ids))
	placeholders = placeholders[:len(placeholders)-1]
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}
	rows, err := s.rdb.Query(`SELECT id, owner_role, task_id, filename, mime_type, size_bytes, sha256, disk_path, created_at FROM artifacts WHERE id IN (`+placeholders+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var a Artifact
		if err := rows.Scan(&a.ID, &a.OwnerRole, &a.TaskID, &a.Filename, &a.MimeType, &a.SizeBytes, &a.SHA256, &a.DiskPath, &a.CreatedAt); err != nil {
			return nil, err
		}
		aCopy := a
		out[a.ID] = &aCopy
	}
	return out, rows.Err()
}

// CanRoleAccessArtifact enforces artifact ownership or shared task participation.
func (s *Store) CanRoleAccessArtifact(a *Artifact, role string) bool {
	if a == nil {
		return false
	}
	if role == config.RoleAdmin || a.OwnerRole == role {
		return true
	}
	if a.TaskID != "" {
		var ok int
		err := s.rdb.QueryRow(`SELECT 1 FROM tasks WHERE id=? AND (from_role=? OR to_role=?) LIMIT 1`, a.TaskID, role, role).Scan(&ok)
		if err == nil && ok == 1 {
			return true
		}
	}
	needle := `%"` + a.ID + `"%`
	var ok int
	err := s.rdb.QueryRow(`SELECT 1 FROM tasks WHERE (from_role=? OR to_role=?) AND (artifact_ids_json LIKE ? OR result_artifact_ids_json LIKE ?) LIMIT 1`,
		role, role, needle, needle).Scan(&ok)
	if err == nil && ok == 1 {
		return true
	}
	err = s.rdb.QueryRow(`SELECT 1 FROM task_messages m JOIN tasks t ON m.task_id=t.id WHERE (t.from_role=? OR t.to_role=?) AND m.artifact_ids_json LIKE ? LIMIT 1`,
		role, role, needle).Scan(&ok)
	return err == nil && ok == 1
}

// DeleteArtifact removes an artifact record by ID.
func (s *Store) DeleteArtifact(id string) error {
	_, err := s.wdb.Exec(`DELETE FROM artifacts WHERE id=?`, id)
	return err
}

// ListArtifactsOldestFirst returns all artifacts ordered oldest first for retention/quota reaping.
func (s *Store) ListArtifactsOldestFirst() ([]Artifact, error) {
	rows, err := s.rdb.Query(`SELECT id, owner_role, task_id, filename, mime_type, size_bytes, sha256, disk_path, created_at FROM artifacts ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Artifact
	for rows.Next() {
		var a Artifact
		if err := rows.Scan(&a.ID, &a.OwnerRole, &a.TaskID, &a.Filename, &a.MimeType, &a.SizeBytes, &a.SHA256, &a.DiskPath, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// TotalStorageBytes returns the sum of stored artifacts plus reserved bytes for active uploads.
func (s *Store) TotalStorageBytes() (int64, error) {
	var total int64
	err := s.rdb.QueryRow(`SELECT COALESCE((SELECT SUM(size_bytes) FROM artifacts), 0) + COALESCE((SELECT SUM(total_size) FROM uploads), 0)`).Scan(&total)
	return total, err
}

// TrackedPaths returns active disk_path and temp_path sets for orphan file reaping.
func (s *Store) TrackedPaths() (map[string]bool, error) {
	paths := map[string]bool{}
	rows, err := s.rdb.Query(`SELECT disk_path FROM artifacts UNION SELECT temp_path FROM uploads`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, err
		}
		paths[p] = true
	}
	return paths, rows.Err()
}

// CreateUpload inserts a resumable upload session.
func (s *Store) CreateUpload(u UploadSession) error {
	now := nowRFC3339()
	if u.CreatedAt == "" {
		u.CreatedAt = now
	}
	u.UpdatedAt = now
	_, err := s.wdb.Exec(`INSERT INTO uploads (id, owner_role, task_id, filename, mime_type, total_size, received_bytes, expected_sha256, temp_path, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.OwnerRole, u.TaskID, u.Filename, u.MimeType, u.TotalSize, u.ReceivedBytes, u.ExpectedSHA256, u.TempPath, u.CreatedAt, u.UpdatedAt)
	return err
}

// CountActiveUploads returns active upload sessions for ownerRole.
func (s *Store) CountActiveUploads(ownerRole string) (int, error) {
	var n int
	err := s.rdb.QueryRow(`SELECT COUNT(*) FROM uploads WHERE owner_role=?`, ownerRole).Scan(&n)
	return n, err
}

// GetUpload fetches an upload session by ID.
func (s *Store) GetUpload(id string) (*UploadSession, error) {
	var u UploadSession
	err := s.rdb.QueryRow(`SELECT id, owner_role, task_id, filename, mime_type, total_size, received_bytes, expected_sha256, temp_path, created_at, updated_at FROM uploads WHERE id=?`, id).
		Scan(&u.ID, &u.OwnerRole, &u.TaskID, &u.Filename, &u.MimeType, &u.TotalSize, &u.ReceivedBytes, &u.ExpectedSHA256, &u.TempPath, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &u, err
}

// UpdateUploadOffset updates received_bytes on an upload session.
func (s *Store) UpdateUploadOffset(id string, offset int64) error {
	_, err := s.wdb.Exec(`UPDATE uploads SET received_bytes=?, updated_at=? WHERE id=?`, offset, nowRFC3339(), id)
	return err
}

// DeleteUpload removes an upload session row.
func (s *Store) DeleteUpload(id string) error {
	_, err := s.wdb.Exec(`DELETE FROM uploads WHERE id=?`, id)
	return err
}

// ListStaleUploads returns upload sessions not updated since cutoff.
func (s *Store) ListStaleUploads(cutoff time.Time) ([]UploadSession, error) {
	rows, err := s.rdb.Query(`SELECT id, owner_role, task_id, filename, mime_type, total_size, received_bytes, expected_sha256, temp_path, created_at, updated_at FROM uploads WHERE updated_at < ?`, cutoff.UTC().Format(time.RFC3339))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UploadSession
	for rows.Next() {
		var u UploadSession
		if err := rows.Scan(&u.ID, &u.OwnerRole, &u.TaskID, &u.Filename, &u.MimeType, &u.TotalSize, &u.ReceivedBytes, &u.ExpectedSHA256, &u.TempPath, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// RevokeSession persists a revoked Mcp-Session-Id until its expiration timestamp.
func (s *Store) RevokeSession(sid string, expiresAt int64) error {
	_, err := s.wdb.Exec(`INSERT OR REPLACE INTO revoked_sessions (sid, expires_at) VALUES (?, ?)`, sid, expiresAt)
	return err
}

// IsSessionRevoked checks whether sid has been revoked.
func (s *Store) IsSessionRevoked(sid string) bool {
	var exp int64
	err := s.rdb.QueryRow(`SELECT expires_at FROM revoked_sessions WHERE sid=?`, sid).Scan(&exp)
	return err == nil
}

// PruneOldRecords removes expired revoked sessions and old audit log entries.
func (s *Store) PruneOldRecords(auditRetentionDays int) {
	if auditRetentionDays <= 0 {
		auditRetentionDays = 90
	}
	_, _ = s.wdb.Exec(`DELETE FROM revoked_sessions WHERE expires_at < ?`, time.Now().Unix())
	cutoff := time.Now().UTC().AddDate(0, 0, -auditRetentionDays).Format(time.RFC3339)
	_, _ = s.wdb.Exec(`DELETE FROM audit_log WHERE created_at < ?`, cutoff)
}

// AddMessage appends a message to a task; if caller answers a non-human-gated needs_input task, it resumes to queued.
func (s *Store) AddMessage(taskID, fromRole, body string, artifactIDs []string) (*TaskMessage, error) {
	t, err := s.GetTask(taskID)
	if err != nil {
		return nil, err
	}
	if t.Status == StatusNeedsInput && t.RequiresHumanApproval && fromRole != config.RoleAdmin && fromRole != t.ToRole {
		return nil, ErrHumanApprovalLocked
	}
	artJSON, _ := json.Marshal(nonNilSlice(artifactIDs))
	now := nowRFC3339()
	res, err := s.wdb.Exec(`INSERT INTO task_messages (task_id, from_role, body, artifact_ids_json, created_at) VALUES (?, ?, ?, ?, ?)`,
		taskID, fromRole, body, string(artJSON), now)
	if err != nil {
		return nil, err
	}
	msgID, _ := res.LastInsertId()
	if t.Status == StatusNeedsInput && !t.RequiresHumanApproval && fromRole != t.ToRole {
		_, _ = s.wdb.Exec(`UPDATE tasks SET status=?, updated_at=? WHERE id=? AND status=?`, StatusQueued, now, taskID, StatusNeedsInput)
		s.Notify(t.ToRole)
		s.Notify("task:" + taskID)
	}
	return &TaskMessage{ID: msgID, TaskID: taskID, FromRole: fromRole, Body: body, ArtifactIDs: nonNilSlice(artifactIDs), CreatedAt: now}, nil
}

// ListMessages returns all messages for a task in chronological order.
func (s *Store) ListMessages(taskID string) ([]TaskMessage, error) {
	rows, err := s.rdb.Query(`SELECT id, task_id, from_role, body, artifact_ids_json, created_at FROM task_messages WHERE task_id=? ORDER BY id ASC`, taskID)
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

// LogAudit appends an audit event.
func (s *Store) LogAudit(actorRole, actorID, remoteIP, action, taskID, status, detail string) {
	_, _ = s.wdb.Exec(`INSERT INTO audit_log (actor_role, actor_id, remote_ip, action, task_id, status, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		actorRole, actorID, remoteIP, action, taskID, status, detail, nowRFC3339())
}

// ListAudit returns the most recent audit entries.
func (s *Store) ListAudit(limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 200 {
		limit = 30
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
