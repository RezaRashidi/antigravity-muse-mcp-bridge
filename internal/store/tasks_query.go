package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"

	"agy-muse-mcp/internal/config"
)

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
	return s.listTasksInternal("", toRole, fromRole, status, kind, "", limit, false, false)
}

// ListRunningTasks returns running tasks ordered oldest-first so stuck tasks never hide behind newer ones.
func (s *Store) ListRunningTasks(toRole string, limit int) ([]*Task, error) {
	if limit <= 0 || limit > 500 {
		limit = 500
	}
	return s.listTasksInternal("", toRole, "", StatusRunning, "", "", limit, true, true)
}

// GetTaskRunGenAndStatus returns only run_gen and status without reading multi-KB prompt/summary columns.
func (s *Store) GetTaskRunGenAndStatus(id string) (int, string, error) {
	var gen int
	var status string
	err := s.rdb.QueryRow(`SELECT run_gen, status FROM tasks WHERE id=?`, id).Scan(&gen, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", ErrNotFound
	}
	return gen, status, err
}

func escapeLikePattern(q string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(strings.TrimSpace(q)) + "%"
}

// ListTasksSummaryScoped returns compact TaskSummary rows using SQLite substr() without loading multi-KB blobs.
func (s *Store) ListTasksSummaryScoped(actorRole, direction, status, kind string, limit int) ([]TaskSummary, error) {
	return s.ListTasksSummaryFiltered(actorRole, direction, status, kind, "", limit)
}

// ListTasksSummaryFiltered returns compact TaskSummary rows with optional text search across prompt/summary/kind, excluding archived tasks.
func (s *Store) ListTasksSummaryFiltered(actorRole, direction, status, kind, searchQ string, limit int) ([]TaskSummary, error) {
	return s.ListTasksSummaryFilteredWithArchived(actorRole, direction, status, kind, searchQ, limit, false)
}

// ListTasksSummaryFilteredWithArchived returns compact TaskSummary rows with optional text search and includeArchived toggle.
func (s *Store) ListTasksSummaryFilteredWithArchived(actorRole, direction, status, kind, searchQ string, limit int, includeArchived bool) ([]TaskSummary, error) {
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
	if limit <= 0 {
		limit = 25
	} else if limit > 50 {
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
	if !includeArchived {
		conds = append(conds, "archived_at=''")
	}
	if strings.TrimSpace(searchQ) != "" {
		pat := escapeLikePattern(searchQ)
		conds = append(conds, `(prompt LIKE ? ESCAPE '\' OR summary LIKE ? ESCAPE '\' OR kind LIKE ? ESCAPE '\')`)
		args = append(args, pat, pat, pat)
	}
	q := `SELECT id, parent_task_id, from_role, to_role, kind, status, priority, deadline_at,
		substr(prompt, 1, 201), substr(summary, 1, 201),
		project_key, git_branch, model, requires_human_approval,
		result_artifact_ids_json, error_msg, archived_at, created_at, updated_at
		FROM tasks`
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ") // #nosec G202 -- conds are fixed parameterized SQL predicates
	}
	q += " ORDER BY created_at DESC LIMIT ?"
	args = append(args, limit)
	rows, err := s.rdb.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskSummary
	for rows.Next() {
		var ts TaskSummary
		var reqHuman int
		var resArtStr string
		if sErr := rows.Scan(
			&ts.ID, &ts.ParentTaskID, &ts.FromRole, &ts.ToRole, &ts.Kind, &ts.Status, &ts.Priority, &ts.DeadlineAt,
			&ts.PromptPreview, &ts.SummaryPreview,
			&ts.ProjectKey, &ts.GitBranch, &ts.Model, &reqHuman,
			&resArtStr, &ts.ErrorMsg, &ts.ArchivedAt, &ts.CreatedAt, &ts.UpdatedAt,
		); sErr != nil {
			return nil, sErr
		}
		ts.RequiresHumanApproval = reqHuman != 0
		if len([]rune(ts.PromptPreview)) > 200 {
			ts.PromptPreview = string([]rune(ts.PromptPreview)[:200]) + "..."
		}
		if len([]rune(ts.SummaryPreview)) > 200 {
			ts.SummaryPreview = string([]rune(ts.SummaryPreview)[:200]) + "..."
		}
		_ = json.Unmarshal([]byte(resArtStr), &ts.ResultArtifactIDs)
		out = append(out, ts)
	}
	return out, rows.Err()
}

// ListTasksScoped enforces role isolation so non-admin callers only see tasks they sent or received.
func (s *Store) ListTasksScoped(actorRole, direction, status, kind string, limit int) ([]*Task, error) {
	return s.ListTasksFiltered(actorRole, direction, status, kind, "", limit)
}

// ListTasksFiltered enforces role isolation and supports optional text search across prompt/summary/kind, excluding archived tasks.
func (s *Store) ListTasksFiltered(actorRole, direction, status, kind, searchQ string, limit int) ([]*Task, error) {
	return s.ListTasksFilteredWithArchived(actorRole, direction, status, kind, searchQ, limit, false)
}

// ListTasksFilteredWithArchived enforces role isolation and supports optional text search and includeArchived toggle.
func (s *Store) ListTasksFilteredWithArchived(actorRole, direction, status, kind, searchQ string, limit int, includeArchived bool) ([]*Task, error) {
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
	return s.listTasksInternal(eitherRole, toRole, fromRole, status, kind, searchQ, limit, false, includeArchived)
}

func (s *Store) listTasksInternal(eitherRole, toRole, fromRole, status, kind, searchQ string, limit int, oldestFirst, includeArchived bool) ([]*Task, error) {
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
	if !includeArchived {
		conds = append(conds, "archived_at=''")
	}
	if strings.TrimSpace(searchQ) != "" {
		pat := escapeLikePattern(searchQ)
		conds = append(conds, `(prompt LIKE ? ESCAPE '\' OR summary LIKE ? ESCAPE '\' OR kind LIKE ? ESCAPE '\')`)
		args = append(args, pat, pat, pat)
	}
	q := taskSelectSQL
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ") // #nosec G202 -- conds are fixed parameterized SQL predicates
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

// ListOpenTopics returns only short title + status metadata of open unarchived tasks without chat text.
func (s *Store) ListOpenTopics(actorRole, direction string, limit int) ([]TopicItem, error) {
	return s.ListTopics(actorRole, direction, false, limit)
}

// ListTopics returns short title + status metadata of tasks without chat text.
// When includeArchived is false, only open unarchived tasks (queued/running/needs_input) are returned.
// When includeArchived is true, completed and archived tasks are also included.
func (s *Store) ListTopics(actorRole, direction string, includeArchived bool, limit int) ([]TopicItem, error) {
	if limit <= 0 {
		limit = 25
	} else if limit > 50 {
		limit = 50
	}
	var conds []string
	var args []any
	if !includeArchived {
		conds = append(conds, "status IN (?, ?, ?)", "archived_at=''")
		args = append(args, StatusQueued, StatusRunning, StatusNeedsInput)
	}
	if actorRole != config.RoleAdmin {
		switch strings.ToLower(strings.TrimSpace(direction)) {
		case "inbox":
			conds = append(conds, "to_role=?")
			args = append(args, actorRole)
		case "outbox":
			conds = append(conds, "from_role=?")
			args = append(args, actorRole)
		default:
			conds = append(conds, "(to_role=? OR from_role=?)")
			args = append(args, actorRole, actorRole)
		}
	}
	q := `SELECT id, from_role, to_role, kind, status, priority, deadline_at, substr(prompt, 1, 101), archived_at, updated_at FROM tasks`
	if len(conds) > 0 {
		q += ` WHERE ` + strings.Join(conds, " AND ") // #nosec G202 -- conds are fixed parameterized SQL predicates
	}
	q += ` ORDER BY priority DESC, updated_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.rdb.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TopicItem
	for rows.Next() {
		var it TopicItem
		if err := rows.Scan(&it.ID, &it.FromRole, &it.ToRole, &it.Kind, &it.Status, &it.Priority, &it.DeadlineAt, &it.Title, &it.ArchivedAt, &it.UpdatedAt); err != nil {
			return nil, err
		}
		it.Title = strings.Join(strings.Fields(strings.TrimSpace(it.Title)), " ")
		if r := []rune(it.Title); len(r) > 100 {
			it.Title = string(r[:100]) + "..."
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// MetricsSnapshot returns aggregate task, delivery-time, error, and storage counters for admin /metrics.
func (s *Store) MetricsSnapshot() (*MetricsSnapshot, error) {
	snap := &MetricsSnapshot{
		TasksByStatus: map[string]int64{},
		AuditDrops:    s.AuditDrops(),
	}
	rows, err := s.rdb.Query(`SELECT status, COUNT(*) FROM tasks GROUP BY status`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var st string
		var cnt int64
		if err := rows.Scan(&st, &cnt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		snap.TasksByStatus[st] = cnt
		snap.TotalTasks += cnt
	}
	_ = rows.Close()

	var avgSec sql.NullFloat64
	_ = s.rdb.QueryRow(`SELECT AVG((julianday(updated_at) - julianday(started_at)) * 86400.0) FROM tasks WHERE status=? AND started_at != ''`, StatusDone).Scan(&avgSec)
	if avgSec.Valid && avgSec.Float64 >= 0 {
		snap.AvgDeliverySec = avgSec.Float64
	}
	_ = s.rdb.QueryRow(`SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM artifacts`).Scan(&snap.ArtifactCount, &snap.ArtifactDiskBytes)
	_ = s.rdb.QueryRow(`SELECT COUNT(*) FROM uploads`).Scan(&snap.ActiveUploads)
	_ = s.rdb.QueryRow(`SELECT COUNT(*) FROM task_notifications WHERE status IN (?, ?)`, NotifyStatusPending, NotifyStatusSending).Scan(&snap.PendingNotifications)
	_ = s.rdb.QueryRow(`SELECT COUNT(*) FROM task_notifications WHERE status=?`, NotifyStatusFailed).Scan(&snap.FailedNotifications)
	return snap, nil
}
