package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"agy-muse-mcp/internal/agy"
	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

func (s *Server) toolCreateTask(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
	meta := metaFromCtx(ctx)
	p, ip := meta.p, meta.ip
	if p.ScopedTaskID != "" {
		return toolErr("task-scoped token cannot create new tasks")
	}
	if !s.guard.AllowRate(p.TokenID, "create_task", 10, 20) {
		return toolErr("create_task rate limit exceeded")
	}
	var in struct {
		Kind                 string          `json:"kind"`
		Prompt               string          `json:"prompt"`
		Params               json.RawMessage `json:"params"`
		Priority             string          `json:"priority"`
		DeadlineAt           string          `json:"deadline_at"`
		ProjectKey           string          `json:"project_key"`
		GitBranch            string          `json:"git_branch"`
		Model                string          `json:"model"`
		ArtifactIDs          []string        `json:"artifact_ids"`
		IdempotencyKey       string          `json:"idempotency_key"`
		ParentTaskID         string          `json:"parent_task_id"`
		NotifyOnComplete     *bool           `json:"notify_on_complete"`
		OriginConversationID string          `json:"origin_conversation_id"`
		To                   string          `json:"to"`
	}
	if err := json.Unmarshal(req.Params.Arguments, &in); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	in.Kind = strings.ToLower(strings.TrimSpace(in.Kind))
	in.Prompt = strings.TrimSpace(in.Prompt)
	in.Priority = strings.ToLower(strings.TrimSpace(in.Priority))
	in.DeadlineAt = strings.TrimSpace(in.DeadlineAt)
	in.ProjectKey = strings.TrimSpace(in.ProjectKey)
	in.Model = strings.TrimSpace(in.Model)
	in.ParentTaskID = strings.TrimSpace(in.ParentTaskID)
	in.IdempotencyKey = strings.TrimSpace(in.IdempotencyKey)
	in.OriginConversationID = strings.TrimSpace(in.OriginConversationID)
	if in.Prompt == "" || utf8.RuneCountInString(in.Prompt) > 32000 || len(in.Prompt) > 128000 {
		return toolErr("prompt is required (max 32000 chars)")
	}
	if len(in.ArtifactIDs) > 20 || len(in.Params) > 16*1024 || len(in.Model) > 64 || len(in.IdempotencyKey) > 128 || len(in.GitBranch) > 120 || len(in.ParentTaskID) > 128 || len(in.ProjectKey) > 128 || len(in.DeadlineAt) > 64 || len(in.OriginConversationID) > 128 {
		return toolErr("field limit exceeded")
	}
	if in.OriginConversationID != "" && !agy.IsSafeConvID(in.OriginConversationID) {
		return toolErr("invalid origin_conversation_id format")
	}
	prio, okPrio := store.ParsePriority(in.Priority)
	if !okPrio {
		return toolErr("invalid priority (expected low, normal, high, or urgent)")
	}
	if in.DeadlineAt != "" {
		dl, err := time.Parse(time.RFC3339, in.DeadlineAt)
		if err != nil {
			return toolErr("deadline_at must be a valid RFC3339 timestamp")
		}
		in.DeadlineAt = dl.UTC().Format(time.RFC3339)
	}

	toRole := ""
	switch p.Role {
	case config.RoleMuse:
		toRole = config.RoleAntigravity
		if !store.AllowedAgyKinds[in.Kind] {
			return toolErr(fmt.Sprintf("invalid kind %q for antigravity", in.Kind))
		}
	case config.RoleAntigravity:
		toRole = config.RoleMuse
		if !store.AllowedMuseKinds[in.Kind] {
			return toolErr(fmt.Sprintf("invalid kind %q for muse", in.Kind))
		}
	case config.RoleAdmin:
		toRole = strings.ToLower(strings.TrimSpace(in.To))
		if toRole != config.RoleMuse && toRole != config.RoleAntigravity {
			return toolErr("admin must specify to='muse' or 'antigravity'")
		}
		if (toRole == config.RoleAntigravity && !store.AllowedAgyKinds[in.Kind]) ||
			(toRole == config.RoleMuse && !store.AllowedMuseKinds[in.Kind]) {
			return toolErr(fmt.Sprintf("invalid kind %q for %s", in.Kind, toRole))
		}
	default:
		return toolErr("forbidden role")
	}

	cfg := s.cfgNow()
	notifyMode := ""
	notifyModeSet := in.NotifyOnComplete != nil
	if toRole == config.RoleMuse {
		if in.NotifyOnComplete == nil {
			notifyMode = store.NotifyModeAuto
		} else if *in.NotifyOnComplete {
			notifyMode = store.NotifyModeAlways
		} else {
			notifyMode = store.NotifyModeNever
		}
		if notifyMode == store.NotifyModeAlways && len(cfg.AllowedProjects) == 0 && !cfg.AllowUnscopedWorkspace {
			return toolErr("notify_on_complete=true requires allowed_projects or allow_unscoped_workspace on bridge")
		}
		if (notifyMode == store.NotifyModeAuto || notifyMode == store.NotifyModeAlways) && in.ProjectKey != "" {
			if len(cfg.AllowedProjects) == 0 && !cfg.AllowUnscopedWorkspace {
				return toolErr("no allowed_projects configured on bridge")
			}
			if len(cfg.AllowedProjects) > 0 {
				if _, ok := cfg.AllowedProjects[in.ProjectKey]; !ok {
					return toolErr(fmt.Sprintf("project_key %q is not allowlisted", in.ProjectKey))
				}
			}
		}
	} else {
		if in.NotifyOnComplete != nil && *in.NotifyOnComplete {
			return toolErr("notify_on_complete is only supported for tasks targeting muse")
		}
		if in.OriginConversationID != "" {
			return toolErr("origin_conversation_id is only supported for tasks targeting muse")
		}
	}
	if toRole == config.RoleAntigravity {
		if len(cfg.AllowedProjects) == 0 {
			if !cfg.AllowUnscopedWorkspace {
				return toolErr("no allowed_projects configured on bridge")
			}
		} else {
			effProj := in.ProjectKey
			if effProj == "" {
				effProj = cfg.DefaultProjectKey
			}
			if _, ok := cfg.AllowedProjects[effProj]; !ok {
				return toolErr(fmt.Sprintf("project_key %q is not allowlisted", effProj))
			}
		}
		if _, err := agy.ValidateModel(in.Model, cfg.AllowedModels); err != nil {
			return toolErr(err.Error())
		}
	}

	if err := s.art.ValidateAccess(in.ArtifactIDs, p.Role); err != nil {
		return toolErr(err.Error())
	}

	branch := strings.TrimSpace(in.GitBranch)
	if branch != "" {
		branch = agy.SanitizeGitBranch(branch)
		if branch == "" {
			return toolErr("invalid git_branch format")
		}
	}

	t, dedup, err := s.store.CreateTask(store.CreateTaskInput{
		ParentTaskID:         in.ParentTaskID,
		IdempotencyKey:       in.IdempotencyKey,
		FromRole:             p.Role,
		ToRole:               toRole,
		Kind:                 in.Kind,
		Priority:             prio,
		PrioritySet:          in.Priority != "",
		DeadlineAt:           in.DeadlineAt,
		NotifyMode:           notifyMode,
		NotifyModeSet:        notifyModeSet,
		OriginConversationID: in.OriginConversationID,
		Prompt:               in.Prompt,
		Params:               in.Params,
		ProjectKey:           in.ProjectKey,
		GitBranch:            branch,
		Model:                in.Model,
		ArtifactIDs:          in.ArtifactIDs,
		MaxHops:              cfg.MaxHops,
	})
	if err != nil {
		s.store.LogAudit(p.Role, p.TokenID, ip, "create_task", "", "error", auth.Redact(err.Error()))
		return toolErr(err.Error())
	}
	s.store.LogAudit(p.Role, p.TokenID, ip, "create_task", t.ID, "ok", fmt.Sprintf("to=%s kind=%s dedup=%v", toRole, in.Kind, dedup))
	resp := map[string]any{
		"task_id":      t.ID,
		"status":       t.Status,
		"to":           t.ToRole,
		"hop_count":    t.HopCount,
		"deduplicated": dedup,
		"created_at":   t.CreatedAt,
	}
	if t.NotifyMode != "" {
		resp["notify_mode"] = t.NotifyMode
	}
	return toolOK(resp)
}

func (s *Server) toolPostMessage(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
	meta := metaFromCtx(ctx)
	p, ip := meta.p, meta.ip
	var in struct {
		TaskID      string   `json:"task_id"`
		Text        string   `json:"text"`
		ArtifactIDs []string `json:"artifact_ids"`
	}
	if err := json.Unmarshal(req.Params.Arguments, &in); err != nil || strings.TrimSpace(in.TaskID) == "" || strings.TrimSpace(in.Text) == "" {
		return toolErr("task_id and text are required")
	}
	in.TaskID = strings.TrimSpace(in.TaskID)
	if len(in.TaskID) > 128 || len(in.Text) > 16000 || len(in.ArtifactIDs) > 20 {
		return toolErr("message or artifact_ids limit exceeded")
	}
	if !checkScopedTask(p, in.TaskID) {
		return toolErr("task not found")
	}
	existing, err := s.store.GetTask(in.TaskID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return toolErr("task not found")
		}
		return toolErr(err.Error())
	}
	if p.Role != config.RoleAdmin && existing.FromRole != p.Role && existing.ToRole != p.Role {
		return toolErr("task not found")
	}
	if err := s.art.ValidateAccessForTask(in.ArtifactIDs, p.Role, p.ScopedTaskID); err != nil {
		return toolErr(err.Error())
	}
	msg, prevConvID, err := s.store.AddMessageWithPrevConv(existing.ID, p.Role, strings.TrimSpace(in.Text), in.ArtifactIDs)
	if err != nil {
		return toolErr(err.Error())
	}
	if prevConvID != "" && s.agy != nil {
		s.agy.EnqueueCancel(prevConvID)
	}
	s.store.LogAudit(p.Role, p.TokenID, ip, "post_task_message", existing.ID, "ok", "")
	return toolOK(msg)
}

func (s *Server) toolRequestInput(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
	meta := metaFromCtx(ctx)
	p, ip := meta.p, meta.ip
	var in struct {
		TaskID                string `json:"task_id"`
		Question              string `json:"question"`
		RequiresHumanApproval bool   `json:"requires_human_approval"`
	}
	if err := json.Unmarshal(req.Params.Arguments, &in); err != nil || strings.TrimSpace(in.TaskID) == "" || strings.TrimSpace(in.Question) == "" {
		return toolErr("task_id and question are required")
	}
	in.TaskID = strings.TrimSpace(in.TaskID)
	if len(in.TaskID) > 128 || len(in.Question) > 8000 {
		return toolErr("question exceeds 8000 chars")
	}
	if !checkScopedTask(p, in.TaskID) {
		return toolErr("task not found")
	}
	t, err := s.store.RequestInput(in.TaskID, p.Role, strings.TrimSpace(in.Question), in.RequiresHumanApproval)
	if err != nil {
		return toolErr(err.Error())
	}
	s.guard.InvalidateTaskCache(t.ID)
	s.store.LogAudit(p.Role, p.TokenID, ip, "request_input", t.ID, "ok", fmt.Sprintf("human=%v", in.RequiresHumanApproval))
	return toolOK(t)
}

func (s *Server) toolHeartbeat(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
	meta := metaFromCtx(ctx)
	p := meta.p
	var in struct {
		TaskID       string `json:"task_id"`
		ProgressNote string `json:"progress_note"`
	}
	if err := json.Unmarshal(req.Params.Arguments, &in); err != nil || strings.TrimSpace(in.TaskID) == "" {
		return toolErr("task_id is required")
	}
	in.TaskID = strings.TrimSpace(in.TaskID)
	if len(in.TaskID) > 128 || len(in.ProgressNote) > 4000 {
		return toolErr("progress_note exceeds 4000 chars")
	}
	if !checkScopedTask(p, in.TaskID) {
		return toolErr("task not found")
	}
	cfg := s.cfgNow()
	leaseSec := 180
	if p.Role == config.RoleAntigravity {
		leaseSec = max(300, cfg.TaskTimeoutMin*60)
	}
	t, err := s.store.HeartbeatTaskOwned(in.TaskID, p.Role, p.TokenID, strings.TrimSpace(in.ProgressNote), leaseSec)
	if err != nil {
		return toolErr(err.Error())
	}
	return toolOK(map[string]any{"task_id": t.ID, "status": t.Status, "lease_expires_at": t.LeaseExpiresAt})
}

func (s *Server) toolDeliverResult(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
	meta := metaFromCtx(ctx)
	p, ip := meta.p, meta.ip
	var in struct {
		TaskID      string          `json:"task_id"`
		Status      string          `json:"status"`
		Summary     string          `json:"summary"`
		ArtifactIDs []string        `json:"artifact_ids"`
		NoArtifact  bool            `json:"no_artifact"`
		GitBranch   string          `json:"git_branch"`
		Metadata    json.RawMessage `json:"metadata"`
	}
	if err := json.Unmarshal(req.Params.Arguments, &in); err != nil || strings.TrimSpace(in.TaskID) == "" || strings.TrimSpace(in.Summary) == "" {
		return toolErr("task_id, status, and summary are required")
	}
	in.TaskID = strings.TrimSpace(in.TaskID)
	if len(in.TaskID) > 128 || len(in.Summary) > 32000 || len(in.ArtifactIDs) > 20 || len(in.Metadata) > 32*1024 || len(in.GitBranch) > 120 {
		return toolErr("result field limit exceeded")
	}
	if !checkScopedTask(p, in.TaskID) {
		return toolErr("task not found")
	}
	branch := strings.TrimSpace(in.GitBranch)
	if branch != "" {
		branch = agy.SanitizeGitBranch(branch)
		if branch == "" {
			return toolErr("invalid git_branch format")
		}
	}
	normStatus := strings.ToLower(strings.TrimSpace(in.Status))
	if err := s.art.ValidateAccessForTask(in.ArtifactIDs, p.Role, p.ScopedTaskID); err != nil {
		return toolErr(err.Error())
	}
	t, changed, err := s.store.DeliverResultFenced(in.TaskID, p.Role, p.ScopedRunGen, normStatus, strings.TrimSpace(in.Summary), in.ArtifactIDs, in.NoArtifact, branch, in.Metadata)
	if err != nil {
		return toolErr(err.Error())
	}
	if changed {
		s.guard.InvalidateTaskCache(t.ID)
	}
	if changed && t.ToRole == config.RoleAntigravity && t.AgyConversationID != "" && s.cfgNow().AutoArchiveDone && s.agy != nil {
		cid := t.AgyConversationID
		s.goBackground(func() {
			aCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			timer := time.NewTimer(2 * time.Second)
			defer timer.Stop()
			select {
			case <-timer.C:
				_ = s.agy.ArchiveConversation(aCtx, cid)
			case <-aCtx.Done():
			}
		})
	}
	if changed {
		s.store.LogAudit(p.Role, p.TokenID, ip, "deliver_result", t.ID, t.Status, "")
	}
	return toolOK(map[string]any{
		"task_id":          t.ID,
		"status":           t.Status,
		"changed":          changed,
		"result_artifacts": s.art.ResolveViews(t.ResultArtifactIDs, p.Role),
	})
}

func (s *Server) toolCancelTask(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
	meta := metaFromCtx(ctx)
	p, ip := meta.p, meta.ip
	var in struct {
		TaskID string `json:"task_id"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(req.Params.Arguments, &in); err != nil || strings.TrimSpace(in.TaskID) == "" {
		return toolErr("task_id is required")
	}
	in.TaskID = strings.TrimSpace(in.TaskID)
	if len(in.TaskID) > 128 || len(in.Reason) > 2000 {
		return toolErr("reason exceeds 2000 chars")
	}
	if !checkScopedTask(p, in.TaskID) {
		return toolErr("task not found")
	}
	existing, err := s.store.GetTask(in.TaskID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return toolErr("task not found")
		}
		return toolErr(err.Error())
	}
	if p.Role != config.RoleAdmin && existing.FromRole != p.Role && existing.ToRole != p.Role {
		return toolErr("task not found")
	}
	t, changed, err := s.store.CancelTaskByActor(existing.ID, p.Role, strings.TrimSpace(in.Reason))
	if err != nil {
		return toolErr(err.Error())
	}
	cancelPending := false
	if changed {
		s.guard.InvalidateTaskCache(t.ID)
	}
	if changed && t.AgyConversationID != "" && s.agy != nil {
		// Use a detached context so client disconnects cannot abort cancelling the running conversation.
		cCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if cErr := s.agy.CancelConversation(cCtx, t.AgyConversationID); cErr != nil {
			cancelPending = true
			s.agy.EnqueueCancel(t.AgyConversationID)
			s.store.LogAudit(p.Role, p.TokenID, ip, "cancel_conversation", t.ID, "retry_queued", auth.Redact(cErr.Error()))
		}
		cancel()
	}
	if changed {
		s.store.LogAudit(p.Role, p.TokenID, ip, "cancel_task", t.ID, "ok", auth.Redact(strings.TrimSpace(in.Reason)))
	}
	resp := map[string]any{"task_id": t.ID, "status": t.Status, "changed": changed}
	if cancelPending {
		resp["cancel_pending"] = true
	}
	return toolOK(resp)
}
