package agy

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

const (
	idleFallbackNormal = 30 * time.Second
	idleFallbackAsync  = 180 * time.Second
)

func (b *Bridge) hasRunningChildConversation(ctx context.Context, ep LSEndpoint, parentID string) bool {
	cCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := b.callLS(cCtx, ep, "/product.v1.ConversationService/ListConversations", map[string]any{
		"parentConversationId": parentID,
		"includeArchived":      false,
	})
	if err != nil {
		return false
	}
	var resp struct {
		Conversations []struct {
			State struct {
				RunState string `json:"runState"`
			} `json:"state"`
		} `json:"conversations"`
	}
	if json.Unmarshal(out, &resp) != nil {
		return false
	}
	for _, c := range resp.Conversations {
		if c.State.RunState != "" && c.State.RunState != "RUN_STATE_IDLE" {
			return true
		}
	}
	return false
}

func (b *Bridge) latestBrainActivity(convID string) time.Time {
	dir := filepath.Join(b.cfg.AntigravityHome, "brain", convID)
	var latest time.Time
	bump := func(p string) {
		if info, err := os.Stat(p); err == nil && info.ModTime().After(latest) {
			latest = info.ModTime()
		}
	}
	bump(dir)
	bump(filepath.Join(dir, ".system_generated", "logs", "transcript.jsonl"))
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if info, iErr := e.Info(); iErr == nil && info.ModTime().After(latest) {
				latest = info.ModTime()
			}
			// Also scan depth-2 subdirectories (e.g. scratch/) since nested writes do not bump parent mtime.
			// Skip .system_generated because transcript.jsonl inside it is already checked explicitly above.
			if e.IsDir() && e.Name() != ".system_generated" {
				sub := filepath.Join(dir, e.Name())
				if subEntries, sErr := os.ReadDir(sub); sErr == nil {
					for _, se := range subEntries {
						if info, iErr := se.Info(); iErr == nil && info.ModTime().After(latest) {
							latest = info.ModTime()
						}
					}
				}
			}
		}
	}
	return latest
}

func taskStartTime(t *store.Task) time.Time {
	for _, raw := range []string{t.StartedAt, t.UpdatedAt, t.CreatedAt} {
		if raw != "" {
			if ts, err := time.Parse(time.RFC3339, raw); err == nil {
				return ts
			}
		}
	}
	return time.Time{}
}

func (b *Bridge) taskTimedOut(t *store.Task, now time.Time) bool {
	started := taskStartTime(t)
	if started.IsZero() {
		return false
	}
	baseDur := time.Duration(b.cfg.TaskTimeoutMin) * time.Minute
	maxTotalMin := b.cfg.MaxTaskTotalMin
	if maxTotalMin < b.cfg.TaskTimeoutMin {
		maxTotalMin = b.cfg.TaskTimeoutMin
	}
	hardDeadline := started.Add(time.Duration(maxTotalMin) * time.Minute)
	deadline := started.Add(baseDur)
	if t.LeaseExpiresAt > 0 {
		leaseWatch := time.Unix(t.LeaseExpiresAt, 0).Add(-30 * time.Second)
		if leaseWatch.After(deadline) {
			deadline = leaseWatch
		}
	}
	if deadline.After(hardDeadline) {
		deadline = hardDeadline
	}
	return now.After(deadline)
}

func (b *Bridge) watchRunning(ctx context.Context) {
	limit := max(20, b.cfg.MaxConcurrentAgy*2)
	tasks, err := b.store.ListTasks(config.RoleAntigravity, "", store.StatusRunning, "", limit)
	if err != nil {
		return
	}
	activeIDs := make(map[string]bool, len(tasks))
	activeConvs := make(map[string]bool, len(tasks))
	for _, t := range tasks {
		activeIDs[t.ID] = true
		if t.AgyConversationID != "" {
			activeConvs[t.AgyConversationID] = true
		}
	}
	// Prune idleSeen, asyncCache, and stale dispatchRetries to prevent memory leaks.
	pruneBefore := time.Now().Add(-15 * time.Minute)
	b.mu.Lock()
	for id := range b.idleSeen {
		if !activeIDs[id] {
			delete(b.idleSeen, id)
		}
	}
	for cid := range b.asyncCache {
		if !activeConvs[cid] {
			delete(b.asyncCache, cid)
		}
	}
	for id, rs := range b.dispatchRetries {
		if rs.nextAt.Before(pruneBefore) {
			delete(b.dispatchRetries, id)
		}
	}
	b.mu.Unlock()

	if len(tasks) == 0 {
		return
	}

	// Enforce timeouts even if language_server is down or unreachable.
	now := time.Now()
	var live []*store.Task
	for _, t := range tasks {
		if b.taskTimedOut(t, now) {
			if t.AgyConversationID != "" {
				cCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				_ = b.CancelConversation(cCtx, t.AgyConversationID)
				cancel()
			}
			_, _ = b.store.DeliverResult(t.ID, config.RoleAdmin, store.StatusFailed, "task timed out in Antigravity", nil, "", nil)
			b.mu.Lock()
			delete(b.idleSeen, t.ID)
			b.mu.Unlock()
			continue
		}
		live = append(live, t)
	}
	if len(live) == 0 {
		return
	}

	ep, err := b.DiscoverLS(ctx)
	if err != nil {
		return
	}
	for _, t := range live {
		if t.AgyConversationID == "" {
			continue
		}
		gCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		out, gErr := b.callLS(gCtx, ep, "/product.v1.ConversationService/GetConversation", map[string]any{"conversationId": t.AgyConversationID})
		cancel()
		if gErr != nil {
			continue
		}
		var resp struct {
			State struct {
				RunState string `json:"runState"`
				Summary  string `json:"summary"`
			} `json:"state"`
		}
		if json.Unmarshal(out, &resp) != nil {
			continue
		}
		if resp.State.RunState != "RUN_STATE_IDLE" || b.hasRunningChildConversation(ctx, ep, t.AgyConversationID) {
			b.mu.Lock()
			delete(b.idleSeen, t.ID)
			b.mu.Unlock()
			continue
		}
		lastAct := b.latestBrainActivity(t.AgyConversationID)
		b.mu.Lock()
		firstIdle, seen := b.idleSeen[t.ID]
		if !seen || lastAct.After(firstIdle) {
			b.idleSeen[t.ID] = time.Now()
			b.mu.Unlock()
			continue
		}
		b.mu.Unlock()
		grace := idleFallbackNormal
		if b.transcriptHasAsyncWork(t.AgyConversationID) {
			grace = idleFallbackAsync
		}
		if time.Since(firstIdle) < grace {
			continue
		}
		fallback := b.extractTranscriptReply(t.AgyConversationID)
		if fallback == "" {
			fallback = auth.Redact(resp.State.Summary)
		}
		if fallback == "" {
			fallback = "Antigravity conversation finished without explicit deliver_result."
		}
		_, _ = b.store.DeliverResult(t.ID, config.RoleAdmin, store.StatusDone, fallback, nil, "", nil)
		if b.cfg.AutoArchiveDone {
			aCtx, aCancel := context.WithTimeout(ctx, 5*time.Second)
			_ = b.ArchiveConversation(aCtx, t.AgyConversationID)
			aCancel()
		}
		b.mu.Lock()
		delete(b.idleSeen, t.ID)
		b.mu.Unlock()
	}
}

// CancelConversation stops an active Antigravity conversation.
func (b *Bridge) CancelConversation(ctx context.Context, convID string) error {
	if convID == "" {
		return nil
	}
	ep, err := b.DiscoverLS(ctx)
	if err != nil {
		return err
	}
	_, err = b.callLS(ctx, ep, "/exa.language_server_pb.LanguageServerService/CancelCascadeInvocation", map[string]any{"cascadeId": convID})
	return err
}

// ArchiveConversation hides a completed bridge conversation from the active sidebar.
func (b *Bridge) ArchiveConversation(ctx context.Context, convID string) error {
	if convID == "" {
		return nil
	}
	ep, err := b.DiscoverLS(ctx)
	if err != nil {
		return err
	}
	_, err = b.callLS(ctx, ep, "/product.v1.ConversationService/UpdateConversation", map[string]any{
		"conversationId": convID,
		"annotations":    map[string]any{"archived": true},
	})
	return err
}
