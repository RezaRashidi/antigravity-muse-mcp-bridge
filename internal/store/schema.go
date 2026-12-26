package store

import (
	"database/sql"
	"fmt"
)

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
	priority INTEGER NOT NULL DEFAULT 1,
	deadline_at TEXT NOT NULL DEFAULT '',
	prompt TEXT NOT NULL,
	params_json TEXT NOT NULL DEFAULT '{}',
	project_key TEXT NOT NULL DEFAULT '',
	git_branch TEXT NOT NULL DEFAULT '',
	model TEXT NOT NULL DEFAULT '',
	artifact_ids_json TEXT NOT NULL DEFAULT '[]',
	agy_conversation_id TEXT NOT NULL DEFAULT '',
	notify_mode TEXT NOT NULL DEFAULT '',
	origin_conversation_id TEXT NOT NULL DEFAULT '',
	result_fetched_at TEXT NOT NULL DEFAULT '',
	archived_at TEXT NOT NULL DEFAULT '',
	requires_human_approval INTEGER NOT NULL DEFAULT 0,
	human_approved INTEGER,
	question TEXT NOT NULL DEFAULT '',
	claimed_by TEXT NOT NULL DEFAULT '',
	lease_expires_at INTEGER NOT NULL DEFAULT 0,
	dispatch_attempts INTEGER NOT NULL DEFAULT 0,
	next_dispatch_at INTEGER NOT NULL DEFAULT 0,
	run_gen INTEGER NOT NULL DEFAULT 0,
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
CREATE INDEX IF NOT EXISTS idx_tasks_archived ON tasks(archived_at, status, updated_at);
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

CREATE TABLE IF NOT EXISTS task_notifications (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	task_id TEXT NOT NULL,
	run_gen INTEGER NOT NULL DEFAULT 0,
	event TEXT NOT NULL,
	target_role TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'pending',
	attempts INTEGER NOT NULL DEFAULT 0,
	next_attempt_at INTEGER NOT NULL DEFAULT 0,
	lease_expires_at INTEGER NOT NULL DEFAULT 0,
	notified_conv_id TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(task_id, event, run_gen),
	FOREIGN KEY(task_id) REFERENCES tasks(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_notif_pending ON task_notifications(status, next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_notif_lease ON task_notifications(status, lease_expires_at);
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
	}
	if schemaVer < 4 {
		if err := ensureColumn(db, "tasks", "run_gen", "run_gen INTEGER NOT NULL DEFAULT 0"); err != nil {
			return fmt.Errorf("migrate tasks.run_gen: %w", err)
		}
	}
	if schemaVer < 5 {
		for _, col := range []struct{ name, def string }{
			{"priority", "priority INTEGER NOT NULL DEFAULT 1"},
			{"deadline_at", "deadline_at TEXT NOT NULL DEFAULT ''"},
		} {
			if err := ensureColumn(db, "tasks", col.name, col.def); err != nil {
				return fmt.Errorf("migrate tasks.%s: %w", col.name, err)
			}
		}
		if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_tasks_priority ON tasks(to_role, status, priority DESC, deadline_at ASC, created_at ASC)`); err != nil {
			return fmt.Errorf("create idx_tasks_priority: %w", err)
		}
	}
	if schemaVer < 6 {
		for _, col := range []struct{ name, def string }{
			{"notify_mode", "notify_mode TEXT NOT NULL DEFAULT ''"},
			{"origin_conversation_id", "origin_conversation_id TEXT NOT NULL DEFAULT ''"},
			{"result_fetched_at", "result_fetched_at TEXT NOT NULL DEFAULT ''"},
		} {
			if err := ensureColumn(db, "tasks", col.name, col.def); err != nil {
				return fmt.Errorf("migrate tasks.%s: %w", col.name, err)
			}
		}
		if _, err := db.Exec(`PRAGMA user_version = 6`); err != nil {
			return fmt.Errorf("set schema version: %w", err)
		}
	}
	if schemaVer < 7 {
		if err := ensureColumn(db, "tasks", "archived_at", "archived_at TEXT NOT NULL DEFAULT ''"); err != nil {
			return fmt.Errorf("migrate tasks.archived_at: %w", err)
		}
		if _, err := db.Exec(`CREATE INDEX IF NOT EXISTS idx_tasks_archived ON tasks(archived_at, status, updated_at)`); err != nil {
			return fmt.Errorf("create idx_tasks_archived: %w", err)
		}
		if _, err := db.Exec(`PRAGMA user_version = 7`); err != nil {
			return fmt.Errorf("set schema version: %w", err)
		}
	}
	return nil
}
