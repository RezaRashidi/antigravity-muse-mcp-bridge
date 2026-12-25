package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"agy-muse-mcp/internal/config"
)

const taskSelectSQL = `
SELECT
	id, parent_task_id, root_task_id, hop_count, idempotency_key,
	from_role, to_role, kind, status, prompt, params_json,
	project_key, git_branch, model, artifact_ids_json, agy_conversation_id,
	requires_human_approval, human_approved, question, claimed_by, lease_expires_at,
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
		&reqHuman, &humanApp, &t.Question, &t.ClaimedBy, &t.LeaseExpiresAt,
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
	_, err := s.db.Exec(`INSERT INTO artifacts (id, owner_role, task_id, filename, mime_type, size_bytes, sha256, disk_path, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.OwnerRole, a.TaskID, a.Filename, a.MimeType, a.SizeBytes, a.SHA256, a.DiskPath, a.CreatedAt)
	return err
}

// GetArtifact fetches an artifact by ID.
func (s *Store) GetArtifact(id string) (*Artifact, error) {
	var a Artifact
	err := s.db.QueryRow(`SELECT id, owner_role, task_id, filename, mime_type, size_bytes, sha256, disk_path, created_at FROM artifacts WHERE id=?`, id).
		Scan(&a.ID, &a.OwnerRole, &a.TaskID, &a.Filename, &a.MimeType, &a.SizeBytes, &a.SHA256, &a.DiskPath, &a.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &a, err
}

// DeleteArtifact removes an artifact record by ID.
func (s *Store) DeleteArtifact(id string) error {
	_, err := s.db.Exec(`DELETE FROM artifacts WHERE id=?`, id)
	return err
}

// ListArtifactsOldestFirst returns all artifacts ordered oldest first for retention/quota reaping.
func (s *Store) ListArtifactsOldestFirst() ([]Artifact, error) {
	rows, err := s.db.Query(`SELECT id, owner_role, task_id, filename, mime_type, size_bytes, sha256, disk_path, created_at FROM artifacts ORDER BY created_at ASC`)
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

// CreateUpload inserts a resumable upload session.
func (s *Store) CreateUpload(u UploadSession) error {
	now := nowRFC3339()
	if u.CreatedAt == "" {
		u.CreatedAt = now
	}
	u.UpdatedAt = now
	_, err := s.db.Exec(`INSERT INTO uploads (id, owner_role, task_id, filename, mime_type, total_size, received_bytes, expected_sha256, temp_path, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.OwnerRole, u.TaskID, u.Filename, u.MimeType, u.TotalSize, u.ReceivedBytes, u.ExpectedSHA256, u.TempPath, u.CreatedAt, u.UpdatedAt)
	return err
}

// GetUpload fetches an upload session by ID.
func (s *Store) GetUpload(id string) (*UploadSession, error) {
	var u UploadSession
	err := s.db.QueryRow(`SELECT id, owner_role, task_id, filename, mime_type, total_size, received_bytes, expected_sha256, temp_path, created_at, updated_at FROM uploads WHERE id=?`, id).
		Scan(&u.ID, &u.OwnerRole, &u.TaskID, &u.Filename, &u.MimeType, &u.TotalSize, &u.ReceivedBytes, &u.ExpectedSHA256, &u.TempPath, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &u, err
}

// UpdateUploadOffset updates received_bytes on an upload session.
func (s *Store) UpdateUploadOffset(id string, offset int64) error {
	_, err := s.db.Exec(`UPDATE uploads SET received_bytes=?, updated_at=? WHERE id=?`, offset, nowRFC3339(), id)
	return err
}

// DeleteUpload removes an upload session row.
func (s *Store) DeleteUpload(id string) error {
	_, err := s.db.Exec(`DELETE FROM uploads WHERE id=?`, id)
	return err
}

// ListStaleUploads returns upload sessions not updated since cutoff.
func (s *Store) ListStaleUploads(cutoff time.Time) ([]UploadSession, error) {
	rows, err := s.db.Query(`SELECT id, owner_role, task_id, filename, mime_type, total_size, received_bytes, expected_sha256, temp_path, created_at, updated_at FROM uploads WHERE updated_at < ?`, cutoff.UTC().Format(time.RFC3339))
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
	res, err := s.db.Exec(`INSERT INTO task_messages (task_id, from_role, body, artifact_ids_json, created_at) VALUES (?, ?, ?, ?, ?)`,
		taskID, fromRole, body, string(artJSON), now)
	if err != nil {
		return nil, err
	}
	msgID, _ := res.LastInsertId()
	if t.Status == StatusNeedsInput && !t.RequiresHumanApproval && fromRole != t.ToRole {
		_, _ = s.db.Exec(`UPDATE tasks SET status=?, updated_at=? WHERE id=?`, StatusQueued, now, taskID)
		s.Notify(t.ToRole)
	}
	return &TaskMessage{ID: msgID, TaskID: taskID, FromRole: fromRole, Body: body, ArtifactIDs: nonNilSlice(artifactIDs), CreatedAt: now}, nil
}

// ListMessages returns all messages for a task in chronological order.
func (s *Store) ListMessages(taskID string) ([]TaskMessage, error) {
	rows, err := s.db.Query(`SELECT id, task_id, from_role, body, artifact_ids_json, created_at FROM task_messages WHERE task_id=? ORDER BY id ASC`, taskID)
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
	_, _ = s.db.Exec(`INSERT INTO audit_log (actor_role, actor_id, remote_ip, action, task_id, status, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		actorRole, actorID, remoteIP, action, taskID, status, detail, nowRFC3339())
}

// ListAudit returns the most recent audit entries.
func (s *Store) ListAudit(limit int) ([]AuditEntry, error) {
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	rows, err := s.db.Query(`SELECT id, actor_role, actor_id, remote_ip, action, task_id, status, detail, created_at FROM audit_log ORDER BY id DESC LIMIT ?`, limit)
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
