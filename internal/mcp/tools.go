package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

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
	ip := auth.ClientIP(r)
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
	if in.Prompt == "" || len(in.Prompt) > 32000 {
		writeToolErr(w, id, "prompt is required (max 32000 chars)")
		return
	}
	if len(in.ArtifactIDs) > 20 || len(in.Params) > 16*1024 || len(in.Model) > 64 || len(in.IdempotencyKey) > 128 || len(in.GitBranch) > 120 {
		writeToolErr(w, id, "field limit exceeded")
		return
	}

	// Enforce strict role direction: muse -> antigravity, antigravity -> muse.
	toRole := ""
	switch p.Role {
	case config.RoleMuse:
		toRole = config.RoleAntigravity
		if !store.AllowedAgyKinds[in.Kind] {
			writeToolErr(w, id, fmt.Sprintf("invalid kind %q for antigravity", in.Kind))
			return
		}
		if in.ProjectKey != "" {
			if _, ok := s.cfg.AllowedProjects[in.ProjectKey]; !ok {
				writeToolErr(w, id, fmt.Sprintf("project_key %q is not allowlisted", in.ProjectKey))
				return
			}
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
	default:
		writeToolErr(w, id, "forbidden role")
		return
	}

	t, dedup, err := s.store.CreateTask(store.CreateTaskInput{
		ParentTaskID:   strings.TrimSpace(in.ParentTaskID),
		IdempotencyKey: strings.TrimSpace(in.IdempotencyKey),
		FromRole:       p.Role,
		ToRole:         toRole,
		Kind:           in.Kind,
		Prompt:         in.Prompt,
		Params:         in.Params,
		ProjectKey:     strings.TrimSpace(in.ProjectKey),
		GitBranch:      strings.TrimSpace(in.GitBranch),
		Model:          strings.TrimSpace(in.Model),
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

func (s *Server) toolWaitForTask(w http.ResponseWriter, r *http.Request, p auth.Principal, ip string, id json.RawMessage, raw json.RawMessage) {
	if p.Role != config.RoleMuse && p.Role != config.RoleAdmin {
		writeToolErr(w, id, "wait_for_task is restricted to muse role")
		return
	}
	release, ok := s.guard.AcquireWaitSlot(p.TokenID, 3)
	if !ok {
		writeToolErr(w, id, "too many concurrent wait_for_task connections (max 3)")
		return
	}
	defer release()

	var in struct {
		TimeoutSec int `json:"timeout_sec"`
		LeaseSec   int `json:"lease_sec"`
	}
	_ = json.Unmarshal(raw, &in)
	if in.TimeoutSec <= 0 {
		in.TimeoutSec = 25
	}
	if in.TimeoutSec > 25 {
		in.TimeoutSec = 25
	}
	if in.LeaseSec <= 0 || in.LeaseSec > 900 {
		in.LeaseSec = 180
	}

	deadline := time.NewTimer(time.Duration(in.TimeoutSec) * time.Second)
	defer deadline.Stop()

	for {
		ch := s.store.WaitChannel(config.RoleMuse)
		t, err := s.store.ClaimNextQueuedTask(config.RoleMuse, p.TokenID, in.LeaseSec)
		if err != nil {
			writeToolErr(w, id, err.Error())
			return
		}
		if t != nil {
			s.store.LogAudit(p.Role, p.TokenID, ip, "claim_task", t.ID, "ok", t.Kind)
			writeToolOK(w, id, map[string]any{
				"task":      t,
				"artifacts": s.art.ResolveViews(t.ArtifactIDs, p.Role),
			})
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-deadline.C:
			writeToolOK(w, id, map[string]any{"task": nil})
			return
		case <-ch:
		}
	}
}

func (s *Server) toolGetTask(w http.ResponseWriter, p auth.Principal, id json.RawMessage, raw json.RawMessage) {
	var in struct {
		TaskID string `json:"task_id"`
	}
	if err := json.Unmarshal(raw, &in); err != nil || strings.TrimSpace(in.TaskID) == "" {
		writeToolErr(w, id, "task_id is required")
		return
	}
	t, err := s.store.GetTask(strings.TrimSpace(in.TaskID))
	if err != nil {
		writeToolErr(w, id, err.Error())
		return
	}
	if p.Role != config.RoleAdmin && t.FromRole != p.Role && t.ToRole != p.Role {
		writeToolErr(w, id, "forbidden")
		return
	}
	msgs, _ := s.store.ListMessages(t.ID)
	writeToolOK(w, id, map[string]any{
		"task":             t,
		"messages":         msgs,
		"input_artifacts":  s.art.ResolveViews(t.ArtifactIDs, p.Role),
		"result_artifacts": s.art.ResolveViews(t.ResultArtifactIDs, p.Role),
	})
}

func isTaskResultReady(status string) bool {
	return status == store.StatusDone || status == store.StatusFailed || status == store.StatusCanceled || status == store.StatusNeedsInput
}

func (s *Server) toolWaitTaskResult(w http.ResponseWriter, r *http.Request, p auth.Principal, id json.RawMessage, raw json.RawMessage) {
	var in struct {
		TaskID     string   `json:"task_id"`
		TaskIDs    []string `json:"task_ids"`
		TimeoutSec int      `json:"timeout_sec"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		writeToolErr(w, id, "invalid arguments: "+err.Error())
		return
	}
	seen := map[string]bool{}
	var ids []string
	addID := func(v string) {
		v = strings.TrimSpace(v)
		if v != "" && !seen[v] && len(ids) < 20 {
			seen[v] = true
			ids = append(ids, v)
		}
	}
	addID(in.TaskID)
	for _, tid := range in.TaskIDs {
		addID(tid)
	}
	if len(ids) == 0 {
		writeToolErr(w, id, "task_id or task_ids is required")
		return
	}
	if in.TimeoutSec <= 0 {
		in.TimeoutSec = 25
	}
	if in.TimeoutSec > 25 {
		in.TimeoutSec = 25
	}
	release, ok := s.guard.AcquireWaitSlot(p.TokenID+":res", 5)
	if !ok {
		writeToolErr(w, id, "too many concurrent wait_task_result connections (max 5)")
		return
	}
	defer release()

	deadline := time.NewTimer(time.Duration(in.TimeoutSec) * time.Second)
	defer deadline.Stop()

	for {
		ch := s.store.WaitChannel("task_update")
		var firstTask *store.Task
		for _, tid := range ids {
			t, err := s.store.GetTask(tid)
			if err != nil {
				writeToolErr(w, id, fmt.Sprintf("task %s: %v", tid, err))
				return
			}
			if p.Role != config.RoleAdmin && t.FromRole != p.Role && t.ToRole != p.Role {
				writeToolErr(w, id, "forbidden")
				return
			}
			if firstTask == nil {
				firstTask = t
			}
			if isTaskResultReady(t.Status) {
				msgs, _ := s.store.ListMessages(t.ID)
				writeToolOK(w, id, map[string]any{
					"task":             t,
					"messages":         msgs,
					"input_artifacts":  s.art.ResolveViews(t.ArtifactIDs, p.Role),
					"result_artifacts": s.art.ResolveViews(t.ResultArtifactIDs, p.Role),
					"timed_out":        false,
				})
				return
			}
		}
		select {
		case <-r.Context().Done():
			return
		case <-deadline.C:
			if len(ids) == 1 && firstTask != nil {
				msgs, _ := s.store.ListMessages(firstTask.ID)
				writeToolOK(w, id, map[string]any{
					"task":             firstTask,
					"messages":         msgs,
					"input_artifacts":  s.art.ResolveViews(firstTask.ArtifactIDs, p.Role),
					"result_artifacts": s.art.ResolveViews(firstTask.ResultArtifactIDs, p.Role),
					"timed_out":        true,
				})
				return
			}
			writeToolOK(w, id, map[string]any{
				"task":             nil,
				"pending_task_ids": ids,
				"timed_out":        true,
			})
			return
		case <-ch:
		}
	}
}

func (s *Server) toolListTasks(w http.ResponseWriter, p auth.Principal, id json.RawMessage, raw json.RawMessage) {
	var in struct {
		Direction string `json:"direction"`
		Status    string `json:"status"`
		Kind      string `json:"kind"`
		Limit     int    `json:"limit"`
	}
	_ = json.Unmarshal(raw, &in)
	toRole, fromRole := "", ""
	if p.Role != config.RoleAdmin {
		switch strings.ToLower(strings.TrimSpace(in.Direction)) {
		case "inbox":
			toRole = p.Role
		case "outbox":
			fromRole = p.Role
		}
	}
	tasks, err := s.store.ListTasks(toRole, fromRole, strings.TrimSpace(in.Status), strings.TrimSpace(in.Kind), in.Limit)
	if err != nil {
		writeToolErr(w, id, err.Error())
		return
	}
	writeToolOK(w, id, map[string]any{"tasks": tasks, "count": len(tasks)})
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
		writeToolErr(w, id, err.Error())
		return
	}
	if p.Role != config.RoleAdmin && existing.FromRole != p.Role && existing.ToRole != p.Role {
		writeToolErr(w, id, "forbidden")
		return
	}
	msg, err := s.store.AddMessage(existing.ID, p.Role, strings.TrimSpace(in.Text), in.ArtifactIDs)
	if err != nil {
		writeToolErr(w, id, err.Error())
		return
	}
	s.store.LogAudit(p.Role, p.TokenID, ip, "post_task_message", in.TaskID, "ok", "")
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
	t, err := s.store.HeartbeatTask(strings.TrimSpace(in.TaskID), p.Role, strings.TrimSpace(in.ProgressNote), 180)
	if err != nil {
		writeToolErr(w, id, err.Error())
		return
	}
	writeToolOK(w, id, map[string]any{"task_id": t.ID, "status": t.Status, "lease_expires_at": t.LeaseExpiresAt})
}

func (s *Server) toolDeliverResult(w http.ResponseWriter, r *http.Request, p auth.Principal, ip string, id json.RawMessage, raw json.RawMessage) {
	var in struct {
		TaskID      string          `json:"task_id"`
		Status      string          `json:"status"`
		Summary     string          `json:"summary"`
		ArtifactIDs []string        `json:"artifact_ids"`
		GitBranch   string          `json:"git_branch"`
		Metadata    json.RawMessage `json:"metadata"`
	}
	if err := json.Unmarshal(raw, &in); err != nil || strings.TrimSpace(in.TaskID) == "" {
		writeToolErr(w, id, "task_id, status, and summary are required")
		return
	}
	if len(in.Summary) > 32000 || len(in.ArtifactIDs) > 20 || len(in.Metadata) > 32*1024 {
		writeToolErr(w, id, "result field limit exceeded")
		return
	}
	t, err := s.store.DeliverResult(strings.TrimSpace(in.TaskID), p.Role, strings.ToLower(strings.TrimSpace(in.Status)), strings.TrimSpace(in.Summary), in.ArtifactIDs, in.GitBranch, in.Metadata)
	if err != nil {
		writeToolErr(w, id, err.Error())
		return
	}
	if t.ToRole == config.RoleAntigravity && t.AgyConversationID != "" && s.cfg.AutoArchiveDone && s.agy != nil {
		go func(cid string) {
			time.Sleep(2 * time.Second)
			_ = s.agy.ArchiveConversation(context.Background(), cid)
		}(t.AgyConversationID)
	}
	s.store.LogAudit(p.Role, p.TokenID, ip, "deliver_result", t.ID, t.Status, "")
	writeToolOK(w, id, map[string]any{
		"task_id":          t.ID,
		"status":           t.Status,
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
		writeToolErr(w, id, "forbidden")
		return
	}
	t, err := s.store.CancelTask(existing.ID, strings.TrimSpace(in.Reason))
	if err != nil {
		writeToolErr(w, id, err.Error())
		return
	}
	if t.AgyConversationID != "" && s.agy != nil {
		_ = s.agy.CancelConversation(r.Context(), t.AgyConversationID)
	}
	s.store.LogAudit(p.Role, p.TokenID, ip, "cancel_task", t.ID, "ok", in.Reason)
	writeToolOK(w, id, map[string]any{"task_id": t.ID, "status": t.Status})
}
