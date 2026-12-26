package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"agy-muse-mcp/internal/agy"
	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

func (s *Server) handleToolCall(w http.ResponseWriter, r *http.Request, p auth.Principal, req rpcRequest) {
	var call struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &call); err != nil || call.Name == "" {
		writeRPCErrorHTTP(w, http.StatusOK, req.ID, -32602, "invalid tools/call params")
		return
	}
	ip := s.guard.ClientIP(r)
	switch call.Name {
	case "create_task":
		s.toolCreateTask(w, r, p, ip, req.ID, call.Arguments)
	case "wait_for_task":
		s.toolWaitForTask(w, r, p, ip, req.ID, call.Arguments)
	case "get_task":
		s.toolGetTask(w, p, req.ID, call.Arguments)
	case "wait_task_result":
		s.toolWaitTaskResult(w, r, p, req.ID, call.Arguments)
	case "list_tasks":
		s.toolListTasks(w, p, req.ID, call.Arguments)
	case "post_task_message":
		s.toolPostMessage(w, p, ip, req.ID, call.Arguments)
	case "request_input":
		s.toolRequestInput(w, p, ip, req.ID, call.Arguments)
	case "heartbeat_task":
		s.toolHeartbeat(w, p, req.ID, call.Arguments)
	case "deliver_result":
		s.toolDeliverResult(w, r, p, ip, req.ID, call.Arguments)
	case "cancel_task":
		s.toolCancelTask(w, r, p, ip, req.ID, call.Arguments)
	case "upload_artifact":
		s.toolUploadArtifact(w, p, ip, req.ID, call.Arguments)
	case "agy_generate_image":
		s.toolGenerateImage(w, r, p, ip, req.ID, call.Arguments)
	default:
		writeToolErr(w, req.ID, "unknown tool: "+call.Name)
	}
}

func (s *Server) toolCreateTask(w http.ResponseWriter, _ *http.Request, p auth.Principal, ip string, id json.RawMessage, raw json.RawMessage) {
	if !s.guard.AllowRate(p.TokenID, "create_task", 10, 20) {
		writeToolErr(w, id, "create_task rate limit exceeded")
		return
	}
	var in struct {
		Kind           string          `json:"kind"`
		Prompt         string          `json:"prompt"`
		Params         json.RawMessage `json:"params"`
		ProjectKey     string          `json:"project_key"`
		GitBranch      string          `json:"git_branch"`
		Model          string          `json:"model"`
		ArtifactIDs    []string        `json:"artifact_ids"`
		IdempotencyKey string          `json:"idempotency_key"`
		ParentTaskID   string          `json:"parent_task_id"`
		To             string          `json:"to"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		writeToolErr(w, id, "invalid arguments: "+err.Error())
		return
	}
	in.Kind = strings.ToLower(strings.TrimSpace(in.Kind))
	in.Prompt = strings.TrimSpace(in.Prompt)
	in.ProjectKey = strings.TrimSpace(in.ProjectKey)
	in.Model = strings.TrimSpace(in.Model)
	if in.Prompt == "" || len(in.Prompt) > 32000 {
		writeToolErr(w, id, "prompt is required (max 32000 chars)")
		return
	}
	if len(in.ArtifactIDs) > 20 || len(in.Params) > 16*1024 || len(in.Model) > 64 || len(in.IdempotencyKey) > 128 || len(in.GitBranch) > 120 {
		writeToolErr(w, id, "field limit exceeded")
		return
	}

	toRole := ""
	switch p.Role {
	case config.RoleMuse:
		toRole = config.RoleAntigravity
		if !store.AllowedAgyKinds[in.Kind] {
			writeToolErr(w, id, fmt.Sprintf("invalid kind %q for antigravity", in.Kind))
			return
		}
	case config.RoleAntigravity:
		toRole = config.RoleMuse
		if !store.AllowedMuseKinds[in.Kind] {
			writeToolErr(w, id, fmt.Sprintf("invalid kind %q for muse", in.Kind))
			return
		}
	case config.RoleAdmin:
		toRole = strings.ToLower(strings.TrimSpace(in.To))
		if toRole != config.RoleMuse && toRole != config.RoleAntigravity {
			writeToolErr(w, id, "admin must specify to='muse' or 'antigravity'")
			return
		}
		if (toRole == config.RoleAntigravity && !store.AllowedAgyKinds[in.Kind]) ||
			(toRole == config.RoleMuse && !store.AllowedMuseKinds[in.Kind]) {
			writeToolErr(w, id, fmt.Sprintf("invalid kind %q for %s", in.Kind, toRole))
			return
		}
	default:
		writeToolErr(w, id, "forbidden role")
		return
	}

	if toRole == config.RoleAntigravity {
		if len(s.cfg.AllowedProjects) == 0 && !s.cfg.AllowUnscopedWorkspace {
			writeToolErr(w, id, "no allowed_projects configured on bridge")
			return
		}
		if in.ProjectKey != "" {
			if _, ok := s.cfg.AllowedProjects[in.ProjectKey]; !ok {
				writeToolErr(w, id, fmt.Sprintf("project_key %q is not allowlisted", in.ProjectKey))
				return
			}
		}
		if in.Model != "" {
			if _, err := agy.ValidateModel(in.Model, s.cfg.AllowedModels); err != nil {
				writeToolErr(w, id, err.Error())
				return
			}
		}
	}

	if err := s.art.ValidateAccess(in.ArtifactIDs, p.Role); err != nil {
		writeToolErr(w, id, err.Error())
		return
	}

	branch := strings.TrimSpace(in.GitBranch)
	if branch != "" {
		branch = agy.SanitizeGitBranch(branch)
		if branch == "" {
			writeToolErr(w, id, "invalid git_branch format")
			return
		}
	}

	t, dedup, err := s.store.CreateTask(store.CreateTaskInput{
		ParentTaskID:   strings.TrimSpace(in.ParentTaskID),
		IdempotencyKey: strings.TrimSpace(in.IdempotencyKey),
		FromRole:       p.Role,
		ToRole:         toRole,
		Kind:           in.Kind,
		Prompt:         in.Prompt,
		Params:         in.Params,
		ProjectKey:     in.ProjectKey,
		GitBranch:      branch,
		Model:          in.Model,
		ArtifactIDs:    in.ArtifactIDs,
		MaxHops:        s.cfg.MaxHops,
	})
	if err != nil {
		s.store.LogAudit(p.Role, p.TokenID, ip, "create_task", "", "error", auth.Redact(err.Error()))
		writeToolErr(w, id, err.Error())
		return
	}
	s.store.LogAudit(p.Role, p.TokenID, ip, "create_task", t.ID, "ok", fmt.Sprintf("to=%s kind=%s dedup=%v", toRole, in.Kind, dedup))
	writeToolOK(w, id, map[string]any{
		"task_id":      t.ID,
		"status":       t.Status,
		"to":           t.ToRole,
		"hop_count":    t.HopCount,
		"deduplicated": dedup,
		"created_at":   t.CreatedAt,
	})
}

func (s *Server) toolPostMessage(w http.ResponseWriter, p auth.Principal, ip string, id json.RawMessage, raw json.RawMessage) {
	var in struct {
		TaskID      string   `json:"task_id"`
		Text        string   `json:"text"`
		ArtifactIDs []string `json:"artifact_ids"`
	}
	if err := json.Unmarshal(raw, &in); err != nil || strings.TrimSpace(in.TaskID) == "" || strings.TrimSpace(in.Text) == "" {
		writeToolErr(w, id, "task_id and text are required")
		return
	}
	if len(in.Text) > 16000 || len(in.ArtifactIDs) > 20 {
		writeToolErr(w, id, "message or artifact_ids limit exceeded")
		return
	}
	existing, err := s.store.GetTask(strings.TrimSpace(in.TaskID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeToolErr(w, id, "task not found")
			return
		}
		writeToolErr(w, id, err.Error())
		return
	}
	if p.Role != config.RoleAdmin && existing.FromRole != p.Role && existing.ToRole != p.Role {
		writeToolErr(w, id, "task not found")
		return
	}
	if err := s.art.ValidateAccess(in.ArtifactIDs, p.Role); err != nil {
		writeToolErr(w, id, err.Error())
		return
	}
	msg, err := s.store.AddMessage(existing.ID, p.Role, strings.TrimSpace(in.Text), in.ArtifactIDs)
	if err != nil {
		writeToolErr(w, id, err.Error())
		return
	}
	s.store.LogAudit(p.Role, p.TokenID, ip, "post_task_message", existing.ID, "ok", "")
	writeToolOK(w, id, msg)
}

func (s *Server) toolRequestInput(w http.ResponseWriter, p auth.Principal, ip string, id json.RawMessage, raw json.RawMessage) {
	var in struct {
		TaskID                string `json:"task_id"`
		Question              string `json:"question"`
		RequiresHumanApproval bool   `json:"requires_human_approval"`
	}
	if err := json.Unmarshal(raw, &in); err != nil || strings.TrimSpace(in.TaskID) == "" || strings.TrimSpace(in.Question) == "" {
		writeToolErr(w, id, "task_id and question are required")
		return
	}
	if len(in.Question) > 8000 {
		writeToolErr(w, id, "question exceeds 8000 chars")
		return
	}
	t, err := s.store.RequestInput(strings.TrimSpace(in.TaskID), p.Role, strings.TrimSpace(in.Question), in.RequiresHumanApproval)
	if err != nil {
		writeToolErr(w, id, err.Error())
		return
	}
	s.store.LogAudit(p.Role, p.TokenID, ip, "request_input", t.ID, "ok", fmt.Sprintf("human=%v", in.RequiresHumanApproval))
	writeToolOK(w, id, t)
}

func (s *Server) toolHeartbeat(w http.ResponseWriter, p auth.Principal, id json.RawMessage, raw json.RawMessage) {
	var in struct {
		TaskID       string `json:"task_id"`
		ProgressNote string `json:"progress_note"`
	}
	if err := json.Unmarshal(raw, &in); err != nil || strings.TrimSpace(in.TaskID) == "" {
		writeToolErr(w, id, "task_id is required")
		return
	}
	if len(in.ProgressNote) > 4000 {
		writeToolErr(w, id, "progress_note exceeds 4000 chars")
		return
	}
	leaseSec := 180
	if p.Role == config.RoleAntigravity {
		leaseSec = max(300, s.cfg.TaskTimeoutMin*60)
	}
	t, err := s.store.HeartbeatTask(strings.TrimSpace(in.TaskID), p.Role, strings.TrimSpace(in.ProgressNote), leaseSec)
	if err != nil {
		writeToolErr(w, id, err.Error())
		return
	}
	writeToolOK(w, id, map[string]any{"task_id": t.ID, "status": t.Status, "lease_expires_at": t.LeaseExpiresAt})
}

func (s *Server) toolDeliverResult(w http.ResponseWriter, _ *http.Request, p auth.Principal, ip string, id json.RawMessage, raw json.RawMessage) {
	var in struct {
		TaskID      string          `json:"task_id"`
		Status      string          `json:"status"`
		Summary     string          `json:"summary"`
		ArtifactIDs []string        `json:"artifact_ids"`
		GitBranch   string          `json:"git_branch"`
		Metadata    json.RawMessage `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &in); err != nil || strings.TrimSpace(in.TaskID) == "" || strings.TrimSpace(in.Summary) == "" {
		writeToolErr(w, id, "task_id, status, and summary are required")
		return
	}
	if len(in.Summary) > 32000 || len(in.ArtifactIDs) > 20 || len(in.Metadata) > 32*1024 || len(in.GitBranch) > 120 {
		writeToolErr(w, id, "result field limit exceeded")
		return
	}
	branch := strings.TrimSpace(in.GitBranch)
	if branch != "" {
		branch = agy.SanitizeGitBranch(branch)
		if branch == "" {
			writeToolErr(w, id, "invalid git_branch format")
			return
		}
	}
	if err := s.art.ValidateAccess(in.ArtifactIDs, p.Role); err != nil {
		writeToolErr(w, id, err.Error())
		return
	}
	t, changed, err := s.store.DeliverResultWithChanged(strings.TrimSpace(in.TaskID), p.Role, strings.ToLower(strings.TrimSpace(in.Status)), strings.TrimSpace(in.Summary), in.ArtifactIDs, branch, in.Metadata)
	if err != nil {
		writeToolErr(w, id, err.Error())
		return
	}
	if changed && t.ToRole == config.RoleAntigravity && t.AgyConversationID != "" && s.cfg.AutoArchiveDone && s.agy != nil {
		cid := t.AgyConversationID
		s.goBackground(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			timer := time.NewTimer(2 * time.Second)
			defer timer.Stop()
			select {
			case <-timer.C:
				_ = s.agy.ArchiveConversation(ctx, cid)
			case <-ctx.Done():
			}
		})
	}
	if changed {
		s.store.LogAudit(p.Role, p.TokenID, ip, "deliver_result", t.ID, t.Status, "")
	}
	writeToolOK(w, id, map[string]any{
		"task_id":          t.ID,
		"status":           t.Status,
		"changed":          changed,
		"result_artifacts": s.art.ResolveViews(t.ResultArtifactIDs, p.Role),
	})
}

func (s *Server) toolCancelTask(w http.ResponseWriter, r *http.Request, p auth.Principal, ip string, id json.RawMessage, raw json.RawMessage) {
	var in struct {
		TaskID string `json:"task_id"`
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(raw, &in); err != nil || strings.TrimSpace(in.TaskID) == "" {
		writeToolErr(w, id, "task_id is required")
		return
	}
	if len(in.Reason) > 2000 {
		writeToolErr(w, id, "reason exceeds 2000 chars")
		return
	}
	existing, err := s.store.GetTask(strings.TrimSpace(in.TaskID))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeToolErr(w, id, "task not found")
			return
		}
		writeToolErr(w, id, err.Error())
		return
	}
	if p.Role != config.RoleAdmin && existing.FromRole != p.Role && existing.ToRole != p.Role {
		writeToolErr(w, id, "task not found")
		return
	}
	t, changed, err := s.store.CancelTaskWithChanged(existing.ID, strings.TrimSpace(in.Reason))
	if err != nil {
		writeToolErr(w, id, err.Error())
		return
	}
	if changed && t.AgyConversationID != "" && s.agy != nil {
		cCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		_ = s.agy.CancelConversation(cCtx, t.AgyConversationID)
		cancel()
	}
	if changed {
		s.store.LogAudit(p.Role, p.TokenID, ip, "cancel_task", t.ID, "ok", auth.Redact(strings.TrimSpace(in.Reason)))
	}
	writeToolOK(w, id, map[string]any{"task_id": t.ID, "status": t.Status, "changed": changed})
}
