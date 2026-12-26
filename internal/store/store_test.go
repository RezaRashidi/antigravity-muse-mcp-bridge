package store

import (
	"path/filepath"
	"testing"

	"agy-muse-mcp/internal/config"
)

func TestClaimExcludingAndAsyncAuditFlush(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	t1, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "first"})
	if err != nil {
		t.Fatal(err)
	}
	t2, _, err := st.CreateTask(CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "second"})
	if err != nil {
		t.Fatal(err)
	}

	// Excluding t1 (backed off) must immediately claim t2 without head-of-line blocking.
	claimed, err := st.ClaimNextQueuedTaskExcluding(config.RoleAntigravity, "bridge", 180, []string{t1.ID})
	if err != nil || claimed == nil || claimed.ID != t2.ID {
		t.Fatalf("expected t2 %s claimed while excluding t1, got %+v err=%v", t2.ID, claimed, err)
	}

	// Async audit log flushes cleanly on FlushAudit.
	st.LogAudit(config.RoleMuse, "tok_1", "127.0.0.1", "test_action", t2.ID, "ok", "detail")
	st.FlushAudit()
	entries, err := st.ListAudit(10)
	if err != nil || len(entries) != 1 || entries[0].Action != "test_action" {
		t.Fatalf("expected flushed audit row, got %+v err=%v", entries, err)
	}
}
