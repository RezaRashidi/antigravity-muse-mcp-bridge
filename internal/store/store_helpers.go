package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"agy-muse-mcp/internal/config"
)

const taskSelectSQL = `
SELECT
	id, parent_task_id, root_task_id, hop_count, idempotency_key,
	from_role, to_role, kind, status, priority, deadline_at, prompt, params_json,
	project_key, git_branch, model, artifact_ids_json, agy_conversation_id,
	notify_mode, origin_conversation_id, result_fetched_at, archived_at,
	requires_human_approval, human_approved, question, claimed_by, lease_expires_at,
	dispatch_attempts, next_dispatch_at, run_gen, started_at,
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
		&t.FromRole, &t.ToRole, &t.Kind, &t.Status, &t.Priority, &t.DeadlineAt, &t.Prompt, &paramsStr,
		&t.ProjectKey, &t.GitBranch, &t.Model, &artStr, &t.AgyConversationID,
		&t.NotifyMode, &t.OriginConversationID, &t.ResultFetchedAt, &t.ArchivedAt,
		&reqHuman, &humanApp, &t.Question, &t.ClaimedBy, &t.LeaseExpiresAt,
		&t.DispatchAttempts, &t.NextDispatchAt, &t.RunGen, &t.StartedAt,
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

func insertTaskArtifacts(tx *sql.Tx, taskID string, ids []string) error {
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO task_artifacts (artifact_id, task_id) VALUES (?, ?)`, id, taskID); err != nil {
			return err
		}
	}
	return nil
}

// SaveArtifact persists a completed artifact record.
func (s *Store) SaveArtifact(a Artifact) error {
	return s.SaveArtifactAtomic(a, 0, "")
}

// SaveArtifactAtomic atomically verifies disk quota, inserts the artifact, and optionally removes a completed upload session.
func (s *Store) SaveArtifactAtomic(a Artifact, maxDiskBytes int64, deleteUploadID string) error {
	if a.CreatedAt == "" {
		a.CreatedAt = nowRFC3339()
	}
	tx, err := s.wdb.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if maxDiskBytes > 0 {
		var used int64
		if err := tx.QueryRow(`SELECT COALESCE((SELECT SUM(size_bytes) FROM artifacts), 0) + COALESCE((SELECT SUM(total_size) FROM uploads WHERE id != ?), 0)`, deleteUploadID).Scan(&used); err != nil {
			return err
		}
		if used+a.SizeBytes > maxDiskBytes {
			return fmt.Errorf("%w (%d/%d bytes)", ErrQuotaExceeded, used, maxDiskBytes)
		}
	}
	if _, err := tx.Exec(`INSERT INTO artifacts (id, owner_role, task_id, filename, mime_type, size_bytes, sha256, disk_path, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.ID, a.OwnerRole, a.TaskID, a.Filename, a.MimeType, a.SizeBytes, a.SHA256, a.DiskPath, a.CreatedAt); err != nil {
		return err
	}
	if deleteUploadID != "" {
		if _, err := tx.Exec(`DELETE FROM uploads WHERE id=?`, deleteUploadID); err != nil {
			return err
		}
	}
	return tx.Commit()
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
	// #nosec G202 -- placeholder string contains only "?,..." tokens; values are bound parameters.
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

// CanRoleAccessArtifact enforces artifact ownership or indexed shared task participation.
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
	var ok int
	err := s.rdb.QueryRow(`SELECT 1 FROM task_artifacts ta JOIN tasks t ON ta.task_id=t.id WHERE ta.artifact_id=? AND (t.from_role=? OR t.to_role=?) LIMIT 1`,
		a.ID, role, role).Scan(&ok)
	return err == nil && ok == 1
}

// IsArtifactRevokedByCanceledTask reports whether a signed URL should be revoked because the artifact's
// direct task is canceled, or because all tasks linked to it in task_artifacts are canceled.
func (s *Store) IsArtifactRevokedByCanceledTask(a *Artifact) bool {
	if a == nil {
		return false
	}
	if a.TaskID != "" {
		var status string
		if err := s.rdb.QueryRow(`SELECT status FROM tasks WHERE id=?`, a.TaskID).Scan(&status); err == nil {
			return status == StatusCanceled
		}
		return false
	}
	var total, canceled int
	if err := s.rdb.QueryRow(`SELECT COUNT(*), COALESCE(SUM(CASE WHEN t.status=? THEN 1 ELSE 0 END), 0) FROM task_artifacts ta JOIN tasks t ON ta.task_id=t.id WHERE ta.artifact_id=?`,
		StatusCanceled, a.ID).Scan(&total, &canceled); err == nil {
		return total > 0 && total == canceled
	}
	return false
}

// CanTaskAccessArtifact reports whether an artifact belongs to taskID or is linked to taskID via task_artifacts.
func (s *Store) CanTaskAccessArtifact(a *Artifact, taskID string) bool {
	if a == nil || taskID == "" {
		return false
	}
	if a.TaskID == taskID {
		return true
	}
	var ok int
	err := s.rdb.QueryRow(`SELECT 1 FROM task_artifacts WHERE artifact_id=? AND task_id=? LIMIT 1`, a.ID, taskID).Scan(&ok)
	return err == nil && ok == 1
}

// CheckArtifactsAccessForTask strictly confines task-scoped tokens to artifacts linked to scopedTaskID in one batched query.
func (s *Store) CheckArtifactsAccessForTask(arts map[string]*Artifact, ids []string, role, scopedTaskID string) error {
	if scopedTaskID == "" {
		return s.CheckArtifactsAccess(arts, ids, role)
	}
	var needLinkCheck []string
	for _, id := range ids {
		a := arts[id]
		if a == nil {
			return fmt.Errorf("artifact %q not found", id)
		}
		if a.TaskID != scopedTaskID {
			needLinkCheck = append(needLinkCheck, id)
		}
	}
	if len(needLinkCheck) == 0 {
		return nil
	}
	args := make([]any, 0, len(needLinkCheck)+1)
	args = append(args, scopedTaskID)
	for _, id := range needLinkCheck {
		args = append(args, id)
	}
	ph := strings.TrimRight(strings.Repeat("?,", len(needLinkCheck)), ",")
	// #nosec G202 -- placeholder string contains only "?,..." tokens; values are bound parameters.
	rows, err := s.rdb.Query(`SELECT artifact_id FROM task_artifacts WHERE task_id=? AND artifact_id IN (`+ph+`)`, args...)
	if err != nil {
		return err
	}
	linked := make(map[string]bool, len(needLinkCheck))
	for rows.Next() {
		var aid string
		if rows.Scan(&aid) == nil {
			linked[aid] = true
		}
	}
	_ = rows.Close()
	for _, id := range needLinkCheck {
		if !linked[id] {
			return fmt.Errorf("forbidden artifact %q", id)
		}
	}
	return nil
}

// CheckArtifactsAccess verifies in batched indexed queries that every artifact exists and role can access it.
func (s *Store) CheckArtifactsAccess(arts map[string]*Artifact, ids []string, role string) error {
	for _, id := range ids {
		if arts[id] == nil {
			return fmt.Errorf("artifact %q not found", id)
		}
	}
	if role == config.RoleAdmin {
		return nil
	}
	var needCheck []string
	taskChecks := map[string][]string{}
	for _, id := range ids {
		a := arts[id]
		if a.OwnerRole == role {
			continue
		}
		needCheck = append(needCheck, id)
		if a.TaskID != "" {
			taskChecks[a.TaskID] = append(taskChecks[a.TaskID], id)
		}
	}
	if len(needCheck) == 0 {
		return nil
	}
	allowed := make(map[string]bool, len(needCheck))
	if len(taskChecks) > 0 {
		tids := make([]string, 0, len(taskChecks))
		args := make([]any, 0, len(taskChecks)+2)
		for tid := range taskChecks {
			tids = append(tids, tid)
			args = append(args, tid)
		}
		args = append(args, role, role)
		ph := strings.TrimRight(strings.Repeat("?,", len(tids)), ",")
		// #nosec G202 -- placeholder string contains only "?,..." tokens; values are bound parameters.
		rows, err := s.rdb.Query(`SELECT id FROM tasks WHERE id IN (`+ph+`) AND (from_role=? OR to_role=?)`, args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var tid string
			if rows.Scan(&tid) == nil {
				for _, aid := range taskChecks[tid] {
					allowed[aid] = true
				}
			}
		}
		_ = rows.Close()
	}
	var remaining []string
	for _, id := range needCheck {
		if !allowed[id] {
			remaining = append(remaining, id)
		}
	}
	if len(remaining) > 0 {
		args := make([]any, 0, len(remaining)+2)
		for _, id := range remaining {
			args = append(args, id)
		}
		args = append(args, role, role)
		ph := strings.TrimRight(strings.Repeat("?,", len(remaining)), ",")
		// #nosec G202 -- placeholder string contains only "?,..." tokens; values are bound parameters.
		rows, err := s.rdb.Query(`SELECT DISTINCT ta.artifact_id FROM task_artifacts ta JOIN tasks t ON ta.task_id=t.id WHERE ta.artifact_id IN (`+ph+`) AND (t.from_role=? OR t.to_role=?)`, args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var aid string
			if rows.Scan(&aid) == nil {
				allowed[aid] = true
			}
		}
		_ = rows.Close()
	}
	for _, id := range needCheck {
		if !allowed[id] {
			return fmt.Errorf("forbidden artifact %q", id)
		}
	}
	return nil
}

// DeleteArtifact removes an artifact record and its task_artifacts index rows by ID.
func (s *Store) DeleteArtifact(id string) error {
	return s.DeleteArtifactsByIDs([]string{id})
}

// DeleteArtifactsByIDs removes multiple artifact records and their task_artifacts index rows in one transaction.
func (s *Store) DeleteArtifactsByIDs(ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	tx, err := s.wdb.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmtArt, err := tx.Prepare(`DELETE FROM artifacts WHERE id=?`)
	if err != nil {
		return err
	}
	defer stmtArt.Close()
	stmtIdx, err := tx.Prepare(`DELETE FROM task_artifacts WHERE artifact_id=?`)
	if err != nil {
		return err
	}
	defer stmtIdx.Close()
	for _, id := range ids {
		if _, err := stmtArt.Exec(id); err != nil {
			return err
		}
		if _, err := stmtIdx.Exec(id); err != nil {
			return err
		}
	}
	return tx.Commit()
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

// ReservedUploadBytes returns unreceived bytes reserved by active upload sessions.
func (s *Store) ReservedUploadBytes() (int64, error) {
	var total int64
	err := s.rdb.QueryRow(`SELECT COALESCE(SUM(MAX(0, total_size - received_bytes)), 0) FROM uploads`).Scan(&total)
	return total, err
}

// UpdateUploadTempPath updates an upload session's tracked file path (e.g., when rollback rename fails).
func (s *Store) UpdateUploadTempPath(id, tempPath string) error {
	_, err := s.wdb.Exec(`UPDATE uploads SET temp_path=?, updated_at=? WHERE id=?`, tempPath, nowRFC3339(), id)
	return err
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

// IsPathTracked checks in real time whether fullPath is referenced by any artifact or active upload.
func (s *Store) IsPathTracked(fullPath string) (bool, error) {
	var one int
	err := s.rdb.QueryRow(`SELECT 1 FROM artifacts WHERE disk_path=? UNION ALL SELECT 1 FROM uploads WHERE temp_path=? LIMIT 1`, fullPath, fullPath).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}
