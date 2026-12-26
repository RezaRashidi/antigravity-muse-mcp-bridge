package agy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

// EnqueueCancel schedules an asynchronous retry for a conversation cancellation that failed transiently.
func (b *Bridge) EnqueueCancel(convID string) {
	convID = strings.TrimSpace(convID)
	if convID == "" {
		return
	}
	b.mu.Lock()
	if _, exists := b.pendingCancels[convID]; !exists && len(b.pendingCancels) < 256 {
		b.pendingCancels[convID] = cancelRetryEntry{convID: convID, nextAt: time.Now().Add(5 * time.Second)}
	}
	b.mu.Unlock()
}

func (b *Bridge) drainPendingCancels(ctx context.Context) {
	now := time.Now()
	var due []cancelRetryEntry
	b.mu.Lock()
	for id, ent := range b.pendingCancels {
		if !now.Before(ent.nextAt) {
			due = append(due, ent)
			delete(b.pendingCancels, id)
		}
	}
	b.mu.Unlock()

	for _, ent := range due {
		cCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := b.CancelConversation(cCtx, ent.convID)
		cancel()
		if err != nil {
			ent.attempts++
			if ent.attempts < maxCancelRetries {
				ent.nextAt = time.Now().Add(time.Duration(ent.attempts*5) * time.Second)
				b.mu.Lock()
				b.pendingCancels[ent.convID] = ent
				b.mu.Unlock()
			} else {
				log.Printf("[agy-bridge] giving up canceling conversation %s after %d attempts: %s", ent.convID, ent.attempts, auth.Redact(err.Error()))
			}
		}
	}
}

// RunScheduler dispatches queued Antigravity tasks concurrently and runs watchdog/cancel retries in a dedicated goroutine.
func (b *Bridge) RunScheduler(ctx context.Context) {
	defer b.dispatchWG.Wait()
	// Reclaim expired leases once deterministically before starting watchdog to avoid startup timeout/requeue races.
	b.drainQueuedAsync(ctx)
	b.dispatchWG.Add(1)
	go func() {
		defer b.dispatchWG.Done()
		watchTick := time.NewTicker(5 * time.Second)
		defer watchTick.Stop()
		for {
			b.drainPendingCancels(ctx)
			b.watchRunning(ctx)
			select {
			case <-ctx.Done():
				return
			case <-watchTick.C:
			}
		}
	}()

	b.dispatchWG.Add(1)
	go func() {
		defer b.dispatchWG.Done()
		b.runNotificationLoop(ctx)
	}()

	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	wakeCh, unsub := b.store.Subscribe(config.RoleAntigravity)
	defer unsub()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wakeCh:
		case <-tick.C:
		}
		b.drainQueuedAsync(ctx)
	}
}

func (b *Bridge) drainQueuedAsync(ctx context.Context) {
	if taskIDs, staleConvs, _, err := b.store.RequeueExpiredLeasesDetails(config.RoleAntigravity); err == nil {
		if b.guard != nil {
			for _, tid := range taskIDs {
				b.guard.InvalidateTaskCache(tid)
			}
		}
		for _, cid := range staleConvs {
			b.EnqueueCancel(cid)
		}
	}
	cfg := b.cfgNow()
	for {
		running, err := b.store.CountRunning(config.RoleAntigravity)
		if err != nil || running >= cfg.MaxConcurrentAgy {
			return
		}
		t, err := b.store.ClaimNextQueuedTaskOnly(config.RoleAntigravity, "agy-bridge", cfg.TaskTimeoutMin*60+60)
		if err != nil || t == nil {
			return
		}
		if b.guard != nil {
			b.guard.InvalidateTaskCache(t.ID)
		}
		b.dispatchWG.Add(1)
		go func(task *store.Task) {
			defer b.dispatchWG.Done()
			b.finishDispatch(ctx, task)
		}(t)
	}
}

// drainQueued executes claim and dispatch synchronously (used by deterministic unit tests).
func (b *Bridge) drainQueued(ctx context.Context) {
	if taskIDs, staleConvs, _, err := b.store.RequeueExpiredLeasesDetails(config.RoleAntigravity); err == nil {
		if b.guard != nil {
			for _, tid := range taskIDs {
				b.guard.InvalidateTaskCache(tid)
			}
		}
		for _, cid := range staleConvs {
			cCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			if err := b.CancelConversation(cCtx, cid); err != nil {
				b.EnqueueCancel(cid)
			}
			cancel()
		}
	}
	cfg := b.cfgNow()
	for {
		running, err := b.store.CountRunning(config.RoleAntigravity)
		if err != nil || running >= cfg.MaxConcurrentAgy {
			return
		}
		t, err := b.store.ClaimNextQueuedTaskOnly(config.RoleAntigravity, "agy-bridge", cfg.TaskTimeoutMin*60+60)
		if err != nil || t == nil {
			return
		}
		if b.guard != nil {
			b.guard.InvalidateTaskCache(t.ID)
		}
		b.finishDispatch(ctx, t)
	}
}

func (b *Bridge) finishDispatch(ctx context.Context, t *store.Task) {
	err := b.dispatchTask(ctx, t)
	if err == nil {
		return
	}
	log.Printf("[agy-bridge] dispatch %s failed: %s", t.ID, auth.Redact(err.Error()))
	perm := errors.Is(err, errPermanentDispatch)
	publicErr := "Antigravity dispatch failed: local worker unavailable"
	if perm {
		publicErr = "Antigravity dispatch rejected: project or model policy violation"
	}
	_, rErr := b.store.RecordDispatchFailure(t.ID, t.RunGen, maxDispatchRetries, b.retryBaseDelay, perm, publicErr)
	if rErr != nil {
		log.Printf("[agy-bridge] record dispatch failure %s: %v", t.ID, rErr)
	}
	if b.guard != nil {
		b.guard.InvalidateTaskCache(t.ID)
	}
}

func (b *Bridge) dispatchTask(ctx context.Context, t *store.Task) error {
	cfg := b.cfgNow()
	projKey := t.ProjectKey
	if projKey == "" {
		projKey = cfg.DefaultProjectKey
	}
	var target config.ProjectTarget
	if len(cfg.AllowedProjects) == 0 {
		if !cfg.AllowUnscopedWorkspace {
			return fmt.Errorf("%w: no allowed_projects configured", errPermanentDispatch)
		}
	} else {
		var ok bool
		target, ok = cfg.AllowedProjects[projKey]
		if !ok {
			return fmt.Errorf("%w: project_key %q is not allowlisted", errPermanentDispatch, projKey)
		}
	}

	model, err := ValidateModel(t.Model, cfg.AllowedModels)
	if err != nil {
		return fmt.Errorf("%w: %v", errPermanentDispatch, err)
	}

	ep, err := b.DiscoverLS(ctx)
	if err != nil {
		return err
	}
	prevConvID := t.AgyConversationID

	promptText := b.buildSafePrompt(t)
	payload := map[string]any{
		"title":  fmt.Sprintf("[Muse:%s] %s", t.Kind, shortTitle(t.Prompt)),
		"model":  model,
		"tags":   []string{"muse-bridge", "task-" + t.ID},
		"prompt": []map[string]string{{"text": promptText}},
	}
	if target.ProjectID != "" {
		payload["projectId"] = target.ProjectID
		if target.EnvironmentID != "" {
			payload["environmentId"] = target.EnvironmentID
		}
	}
	out, err := b.callLS(ctx, ep, "/product.v1.ConversationService/CreateConversation", payload)
	var lsErr *lsStatusError
	if err != nil && errors.As(err, &lsErr) &&
		lsErr.status != http.StatusUnauthorized && lsErr.status != http.StatusForbidden &&
		model != fallbackAgyModel && isModelAllowed(fallbackAgyModel, cfg.AllowedModels) {
		log.Printf("[agy-bridge] CreateConversation model=%s failed (%s); retrying with %s", model, auth.Redact(err.Error()), fallbackAgyModel)
		payload["model"] = fallbackAgyModel
		out, err = b.callLS(ctx, ep, "/product.v1.ConversationService/CreateConversation", payload)
	}
	if err != nil {
		return err
	}
	var resp struct {
		Conversation struct {
			ID string `json:"id"`
		} `json:"conversation"`
	}
	if err := json.Unmarshal(out, &resp); err != nil || !isSafeConvID(resp.Conversation.ID) {
		return fmt.Errorf("unexpected CreateConversation response")
	}
	updated, err := b.store.SetAgyConversationIfRunning(t.ID, t.RunGen, resp.Conversation.ID)
	if err != nil || !updated {
		cCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if cErr := b.CancelConversation(cCtx, resp.Conversation.ID); cErr != nil {
			b.EnqueueCancel(resp.Conversation.ID)
		}
		cancel()
		return err
	}
	// Archive superseded conversation only after replacement conversation is created and bound.
	if prevConvID != "" && prevConvID != resp.Conversation.ID {
		_ = b.ArchiveConversation(ctx, prevConvID)
	}
	return nil
}
