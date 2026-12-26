package store

import (
	"database/sql"
	"errors"
	"log"
	"time"

	"agy-muse-mcp/internal/config"
)

const (
	NotifyKeyAntigravity    = "notify:antigravity"
	maxPendingNotifications = 100
	autoNotifyGraceDelay    = 5 * time.Second
	MaxNotifyAttempts       = 5
)

// enqueueNotificationTx atomically inserts a completion/input notification into the durable outbox inside tx.
// Returns true if a new notification row was inserted (caller should signal NotifyKeyAntigravity after tx.Commit).
func enqueueNotificationTx(tx *sql.Tx, taskID string, runGen int, notifyMode, fromRole, toRole, event, now string) (bool, error) {
	if toRole != config.RoleMuse || (fromRole != config.RoleAntigravity && fromRole != config.RoleAdmin) {
		return false, nil
	}
	if notifyMode != NotifyModeAlways && notifyMode != NotifyModeAuto {
		return false, nil
	}
	var pending int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM task_notifications WHERE status IN (?, ?)`, NotifyStatusPending, NotifyStatusSending).Scan(&pending); err != nil {
		return false, err
	}
	if pending >= maxPendingNotifications {
		log.Printf("[store] notification outbox full (%d pending); dropping %s event for %s", pending, event, taskID)
		return false, nil
	}
	nextAt := int64(0)
	if notifyMode == NotifyModeAuto {
		nextAt = time.Now().Add(autoNotifyGraceDelay).UnixMilli()
	}
	res, err := tx.Exec(`INSERT OR IGNORE INTO task_notifications (
		task_id, run_gen, event, target_role, status, attempts, next_attempt_at, lease_expires_at, created_at, updated_at
	) VALUES (?, ?, ?, ?, ?, 0, ?, 0, ?, ?)`,
		taskID, runGen, event, config.RoleAntigravity, NotifyStatusPending, nextAt, now, now)
	if err != nil {
		return false, err
	}
	aff, _ := res.RowsAffected()
	return aff > 0, nil
}

// MarkResultFetched records that the task sender (from_role) has read a ready result,
// allowing auto-mode completion notifications to skip redundant popups without admin inspections suppressing them.
func (s *Store) MarkResultFetched(taskID, actorRole string) {
	s.MarkResultFetchedWithArchive(taskID, actorRole, false)
}

// MarkResultFetchedWithArchive records that the task sender (from_role) has read a ready result,
// and optionally auto-archives terminal tasks (done/failed/canceled).
func (s *Store) MarkResultFetchedWithArchive(taskID, actorRole string, autoArchive bool) {
	if taskID == "" || actorRole == "" {
		return
	}
	now := nowRFC3339()
	if autoArchive {
		_, _ = s.wdb.Exec(`UPDATE tasks SET
			result_fetched_at = CASE WHEN result_fetched_at='' THEN ? ELSE result_fetched_at END,
			archived_at = CASE WHEN status IN (?, ?, ?) AND archived_at='' THEN ? ELSE archived_at END
			WHERE id=? AND from_role=? AND status IN (?, ?, ?, ?) AND (result_fetched_at='' OR (status IN (?, ?, ?) AND archived_at=''))`,
			now, StatusDone, StatusFailed, StatusCanceled, now,
			taskID, actorRole, StatusDone, StatusFailed, StatusCanceled, StatusNeedsInput,
			StatusDone, StatusFailed, StatusCanceled)
		return
	}
	_, _ = s.wdb.Exec(`UPDATE tasks SET result_fetched_at=? WHERE id=? AND from_role=? AND status IN (?, ?, ?, ?) AND result_fetched_at=''`,
		now, taskID, actorRole, StatusDone, StatusFailed, StatusCanceled, StatusNeedsInput)
}

// ArchiveExpiredTasks archives terminal tasks (done/failed/canceled) whose updated_at is at or before now - afterHours.
func (s *Store) ArchiveExpiredTasks(afterHours int) (int64, error) {
	if afterHours <= 0 {
		return 0, nil
	}
	now := time.Now().UTC()
	cutoff := now.Add(-time.Duration(afterHours) * time.Hour).Format(time.RFC3339)
	res, err := s.wdb.Exec(`UPDATE tasks SET archived_at=? WHERE status IN (?, ?, ?) AND archived_at='' AND updated_at <= ?`,
		now.Format(time.RFC3339), StatusDone, StatusFailed, StatusCanceled, cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ClaimNextNotification reclaims expired sending leases and atomically leases one due pending notification.
// Performs a read-only probe on rdb first so idle ticks take zero SQLite write locks.
func (s *Store) ClaimNextNotification(targetRole string, leaseSec int) (*TaskNotification, error) {
	if leaseSec <= 0 {
		leaseSec = 60
	}
	nowTime := time.Now()
	nowUnix := nowTime.Unix()
	nowMilli := nowTime.UnixMilli()

	var probe int
	if err := s.rdb.QueryRow(`SELECT 1 FROM task_notifications WHERE target_role=? AND ((status=? AND next_attempt_at <= ?) OR (status=? AND lease_expires_at > 0 AND lease_expires_at <= ?)) LIMIT 1`,
		targetRole, NotifyStatusPending, nowMilli, NotifyStatusSending, nowUnix).Scan(&probe); errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}

	tx, err := s.wdb.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	now := nowRFC3339()
	// Fail exhausted crashed sends; requeue remaining expired sending leases with short backoff.
	if _, err := tx.Exec(`UPDATE task_notifications SET status=?, lease_expires_at=0, last_error='notification lease expired', updated_at=? WHERE target_role=? AND status=? AND lease_expires_at > 0 AND lease_expires_at <= ? AND attempts >= ?`,
		NotifyStatusFailed, now, targetRole, NotifyStatusSending, nowUnix, MaxNotifyAttempts); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`UPDATE task_notifications SET status=?, lease_expires_at=0, next_attempt_at=?, updated_at=? WHERE target_role=? AND status=? AND lease_expires_at > 0 AND lease_expires_at <= ?`,
		NotifyStatusPending, nowMilli+10_000, now, targetRole, NotifyStatusSending, nowUnix); err != nil {
		return nil, err
	}

	var id int64
	err = tx.QueryRow(`SELECT id FROM task_notifications WHERE target_role=? AND status=? AND next_attempt_at <= ? ORDER BY next_attempt_at ASC, id ASC LIMIT 1`,
		targetRole, NotifyStatusPending, nowMilli).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		_ = tx.Commit()
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	exp := nowTime.Add(time.Duration(leaseSec) * time.Second).Unix()
	res, err := tx.Exec(`UPDATE task_notifications SET status=?, attempts=attempts+1, lease_expires_at=?, updated_at=? WHERE id=? AND status=?`,
		NotifyStatusSending, exp, now, id, NotifyStatusPending)
	if err != nil {
		return nil, err
	}
	if aff, _ := res.RowsAffected(); aff == 0 {
		return nil, nil
	}

	var n TaskNotification
	if err := tx.QueryRow(`SELECT id, task_id, run_gen, event, target_role, status, attempts, next_attempt_at, lease_expires_at, notified_conv_id, last_error, created_at, updated_at FROM task_notifications WHERE id=?`, id).Scan(
		&n.ID, &n.TaskID, &n.RunGen, &n.Event, &n.TargetRole, &n.Status, &n.Attempts, &n.NextAttemptAt, &n.LeaseExpiresAt, &n.NotifiedConvID, &n.LastError, &n.CreatedAt, &n.UpdatedAt,
	); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &n, nil
}

// MarkNotificationSent finalizes a leased notification with the created Antigravity conversation ID.
func (s *Store) MarkNotificationSent(id int64, convID string) error {
	_, err := s.wdb.Exec(`UPDATE task_notifications SET status=?, notified_conv_id=?, lease_expires_at=0, last_error='', updated_at=? WHERE id=? AND status=?`,
		NotifyStatusSent, convID, nowRFC3339(), id, NotifyStatusSending)
	return err
}

// MarkNotificationSkipped marks an auto-mode notification skipped when the caller already waited or fetched the result.
func (s *Store) MarkNotificationSkipped(id int64, reason string) error {
	_, err := s.wdb.Exec(`UPDATE task_notifications SET status=?, lease_expires_at=0, last_error=?, updated_at=? WHERE id=? AND status=?`,
		NotifyStatusSkipped, reason, nowRFC3339(), id, NotifyStatusSending)
	return err
}

// MarkNotificationRetryOrFail schedules exponential backoff retry or marks failed after maxAttempts.
func (s *Store) MarkNotificationRetryOrFail(id int64, attempts int, backoff time.Duration, errMsg string) error {
	now := nowRFC3339()
	if attempts >= MaxNotifyAttempts {
		_, err := s.wdb.Exec(`UPDATE task_notifications SET status=?, lease_expires_at=0, last_error=?, updated_at=? WHERE id=? AND status=?`,
			NotifyStatusFailed, errMsg, now, id, NotifyStatusSending)
		return err
	}
	nextAt := time.Now().Add(backoff).UnixMilli()
	_, err := s.wdb.Exec(`UPDATE task_notifications SET status=?, lease_expires_at=0, next_attempt_at=?, last_error=?, updated_at=? WHERE id=? AND status=?`,
		NotifyStatusPending, nextAt, errMsg, now, id, NotifyStatusSending)
	return err
}

// ExpireOverdueTasks transitions queued tasks for toRole whose deadline_at has passed into failed,
// enqueuing completion notifications atomically and waking any waiters.
func (s *Store) ExpireOverdueTasks(toRole string) ([]string, error) {
	now := nowRFC3339()
	var probe int
	if err := s.rdb.QueryRow(`SELECT 1 FROM tasks WHERE to_role=? AND status=? AND deadline_at != '' AND deadline_at < ? LIMIT 1`,
		toRole, StatusQueued, now).Scan(&probe); errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	tx, err := s.wdb.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	expiredIDs, notifAdded, err := expireOverdueTasksTx(tx, toRole, now)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	for _, eid := range expiredIDs {
		s.Notify("task:" + eid)
	}
	if notifAdded {
		s.Notify(NotifyKeyAntigravity)
	}
	return expiredIDs, nil
}

type overdueRow struct {
	id         string
	runGen     int
	notifyMode string
	fromRole   string
	toRole     string
}

func expireOverdueTasksTx(tx *sql.Tx, toRole, now string) ([]string, bool, error) {
	rows, err := tx.Query(`SELECT id, run_gen, notify_mode, from_role, to_role FROM tasks WHERE to_role=? AND status=? AND deadline_at != '' AND deadline_at < ?`,
		toRole, StatusQueued, now)
	if err != nil {
		return nil, false, err
	}
	var list []overdueRow
	for rows.Next() {
		var r overdueRow
		if rows.Scan(&r.id, &r.runGen, &r.notifyMode, &r.fromRole, &r.toRole) == nil {
			list = append(list, r)
		}
	}
	_ = rows.Close()
	if len(list) == 0 {
		return nil, false, nil
	}
	if _, err := tx.Exec(`UPDATE tasks SET status=?, summary='task missed deadline before execution', error_msg='deadline_exceeded', result_fetched_at='', updated_at=? WHERE to_role=? AND status=? AND deadline_at != '' AND deadline_at < ?`,
		StatusFailed, now, toRole, StatusQueued, now); err != nil {
		return nil, false, err
	}
	ids := make([]string, 0, len(list))
	notifAdded := false
	for _, r := range list {
		ids = append(ids, r.id)
		added, nErr := enqueueNotificationTx(tx, r.id, r.runGen, r.notifyMode, r.fromRole, r.toRole, StatusFailed, now)
		if nErr != nil {
			return nil, false, nErr
		}
		if added {
			notifAdded = true
		}
	}
	return ids, notifAdded, nil
}
