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
	idleFallbackNormal   = 30 * time.Second
	idleFallbackAsync    = 180 * time.Second
	maxBrainScanEntries  = 100
	maxBrainScanSubdirs  = 5
	maxRunningWatchLimit = 500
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
	dir := filepath.Join(b.cfgNow().AntigravityHome, "brain", convID)
	var latest time.Time
	bump := func(p string) {
		if info, err := os.Stat(p); err == nil && info.ModTime().After(latest) {
			latest = info.ModTime()
		}
	}
	bump(dir)
	bump(filepath.Join(dir, ".system_generated", "logs", "transcript.jsonl"))
	if entries, err := os.ReadDir(dir); err == nil {
		subdirsScanned := 0
		for i, e := range entries {
			if i >= maxBrainScanEntries {
				break
			}
			if info, iErr := e.Info(); iErr == nil && info.ModTime().After(latest) {
				latest = info.ModTime()
			}
			if e.IsDir() && e.Name() != ".system_generated" && subdirsScanned < maxBrainScanSubdirs {
				subdirsScanned++
				sub := filepath.Join(dir, e.Name())
				if subEntries, sErr := os.ReadDir(sub); sErr == nil {
					for j, se := range subEntries {
						if j >= maxBrainScanEntries {
							break
						}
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

func (b *Bridge) taskTimedOut(t *store.Task, now time.Time) (timedOut bool, hardTimedOut bool) {
	cfg := b.cfgNow()
	started := taskStartTime(t)
	if started.IsZero() {
		return false, false
	}
	baseDur := time.Duration(cfg.TaskTimeoutMin) * time.Minute
	maxTotalMin := cfg.MaxTaskTotalMin
	if maxTotalMin < cfg.TaskTimeoutMin {
		maxTotalMin = cfg.TaskTimeoutMin
	}
	hardDeadline := started.Add(time.Duration(maxTotalMin) * time.Minute)
	if now.After(hardDeadline) {
		return true, true
	}
	deadline := started.Add(baseDur)
	if t.LeaseExpiresAt > 0 {
		leaseWatch := time.Unix(t.LeaseExpiresAt, 0).Add(-30 * time.Second)
		if leaseWatch.After(deadline) {
			deadline = leaseWatch
		}
	}
	return now.After(deadline), false
}

func (b *Bridge) watchRunning(ctx context.Context) {
	tasks, err := b.store.ListRunningTasks(config.RoleAntigravity, maxRunningWatchLimit)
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
	b.mu.Unlock()

	if len(tasks) == 0 {
		return
	}

	now := time.Now()
	var live []*store.Task
	for _, t := range tasks {
		if timedOut, hard := b.taskTimedOut(t, now); timedOut {
			// Atomically fail in DB first (guarded by run_gen + lease) before canceling so a concurrent heartbeat is never killed.
			delivered, _ := b.store.DeliverResultIfTimedOut(t.ID, t.RunGen, now.Unix()+30, hard, "task timed out in Antigravity")
			if delivered {
				if b.guard != nil {
					b.guard.InvalidateTaskCache(t.ID)
				}
				if t.AgyConversationID != "" {
					cCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
					if err := b.CancelConversation(cCtx, t.AgyConversationID); err != nil {
						b.EnqueueCancel(t.AgyConversationID)
					}
					cancel()
				}
			}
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
	cfg := b.cfgNow()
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
		fallbackStatus := store.StatusDone
		if store.IsMediaKind(t.Kind) {
			fallbackStatus = store.StatusFailed
			if fallback == "Antigravity conversation finished without explicit deliver_result." {
				fallback = "Antigravity media task finished without deliver_result or artifact."
			} else {
				fallback = "media task finished without deliver_result/artifact: " + fallback
			}
		}
		delivered, _ := b.store.DeliverResultIfRunning(t.ID, t.RunGen, fallbackStatus, fallback)
		if delivered {
			if b.guard != nil {
				b.guard.InvalidateTaskCache(t.ID)
			}
			if cfg.AutoArchiveDone {
				aCtx, aCancel := context.WithTimeout(ctx, 5*time.Second)
				_ = b.ArchiveConversation(aCtx, t.AgyConversationID)
				aCancel()
			}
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

// ArchiveWhenIdle polls GetConversation until convID reaches RUN_STATE_IDLE (with no running child
// conversations) and then archives it. If ctx is canceled or maxWait elapses while still running,
// it exits without archiving so an active model turn or user follow-up is never canceled.
func (b *Bridge) ArchiveWhenIdle(ctx context.Context, convID string, pollInterval, maxWait time.Duration) error {
	if convID == "" {
		return nil
	}
	if pollInterval <= 0 {
		pollInterval = 2 * time.Second
	}
	if maxWait <= 0 {
		maxWait = 45 * time.Second
	}
	deadline := time.NewTimer(maxWait)
	defer deadline.Stop()
	tick := time.NewTicker(pollInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return nil
		case <-tick.C:
		}
		ep, err := b.DiscoverLS(ctx)
		if err != nil {
			continue
		}
		gCtx, gCancel := context.WithTimeout(ctx, 5*time.Second)
		out, gErr := b.callLS(gCtx, ep, "/product.v1.ConversationService/GetConversation", map[string]any{"conversationId": convID})
		gCancel()
		if gErr != nil {
			continue
		}
		var resp struct {
			Annotations struct {
				Archived bool `json:"archived"`
			} `json:"annotations"`
			State struct {
				RunState string `json:"runState"`
			} `json:"state"`
		}
		if json.Unmarshal(out, &resp) != nil {
			continue
		}
		if resp.Annotations.Archived {
			return nil
		}
		if resp.State.RunState == "RUN_STATE_IDLE" && !b.hasRunningChildConversation(ctx, ep, convID) {
			aCtx, aCancel := context.WithTimeout(ctx, 5*time.Second)
			err := b.ArchiveConversation(aCtx, convID)
			aCancel()
			return err
		}
	}
}
