package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

func (s *Server) toolWaitForTask(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
	meta := metaFromCtx(ctx)
	p, ip := meta.p, meta.ip
	if p.Role != config.RoleMuse && p.Role != config.RoleAdmin {
		return toolErr("wait_for_task is restricted to muse role")
	}
	release, ok := s.guard.AcquireWaitSlot(p.TokenID, 3)
	if !ok {
		return toolErr("too many concurrent wait_for_task connections (max 3)")
	}
	defer release()

	var in struct {
		TimeoutSec int `json:"timeout_sec"`
		LeaseSec   int `json:"lease_sec"`
	}
	_ = json.Unmarshal(req.Params.Arguments, &in)
	if in.TimeoutSec <= 0 {
		in.TimeoutSec = 25
	} else if in.TimeoutSec > 25 {
		in.TimeoutSec = 25
	}
	if in.LeaseSec <= 0 {
		in.LeaseSec = 180
	} else if in.LeaseSec > 900 {
		in.LeaseSec = 900
	}

	deadline := time.NewTimer(time.Duration(in.TimeoutSec) * time.Second)
	defer deadline.Stop()
	extPoll := time.NewTicker(3 * time.Second)
	defer extPoll.Stop()
	ch, unsub := s.store.Subscribe(config.RoleMuse)
	defer unsub()

	for {
		t, err := s.store.ClaimNextQueuedTask(config.RoleMuse, p.TokenID, in.LeaseSec)
		if err != nil {
			return toolErr(err.Error())
		}
		if t != nil {
			s.store.LogAudit(p.Role, p.TokenID, ip, "claim_task", t.ID, "ok", t.Kind)
			return toolOK(map[string]any{
				"task":      t,
				"artifacts": s.art.ResolveViews(t.ArtifactIDs, p.Role),
			})
		}
		select {
		case <-ctx.Done():
			return toolOK(map[string]any{"task": nil})
		case <-deadline.C:
			return toolOK(map[string]any{"task": nil})
		case <-ch:
		case <-extPoll.C:
		}
	}
}

func collectMessageArtifactIDs(msgs []store.TaskMessage) []string {
	var ids []string
	for _, m := range msgs {
		ids = append(ids, m.ArtifactIDs...)
	}
	return ids
}

func (s *Server) buildTaskPayload(t *store.Task, role string, extra map[string]any) map[string]any {
	return s.buildTaskPayloadPaged(t, role, 50, 0, extra)
}

func (s *Server) buildTaskPayloadPaged(t *store.Task, role string, msgLimit int, msgAfterID int64, extra map[string]any) map[string]any {
	msgs, hasMore, _ := s.store.ListMessagesPaged(t.ID, msgLimit, msgAfterID)
	payload := map[string]any{
		"task":              t,
		"messages":          msgs,
		"messages_has_more": hasMore,
		"input_artifacts":   s.art.ResolveViews(t.ArtifactIDs, role),
		"result_artifacts":  s.art.ResolveViews(t.ResultArtifactIDs, role),
	}
	if hasMore && len(msgs) > 0 {
		payload["next_message_after_id"] = msgs[len(msgs)-1].ID
	}
	if msgArts := s.art.ResolveViews(collectMessageArtifactIDs(msgs), role); len(msgArts) > 0 {
		payload["message_artifacts"] = msgArts
	}
	for k, v := range extra {
		payload[k] = v
	}
	return payload
}

func (s *Server) toolGetTask(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
	p := metaFromCtx(ctx).p
	var in struct {
		TaskID         string `json:"task_id"`
		MessageLimit   int    `json:"message_limit"`
		MessageAfterID int64  `json:"message_after_id"`
	}
	if err := json.Unmarshal(req.Params.Arguments, &in); err != nil || strings.TrimSpace(in.TaskID) == "" {
		return toolErr("task_id is required")
	}
	in.TaskID = strings.TrimSpace(in.TaskID)
	if len(in.TaskID) > 128 {
		return toolErr("task_id exceeds maximum length")
	}
	if !checkScopedTask(p, in.TaskID) {
		return toolErr("task not found")
	}
	t, err := s.store.GetTask(in.TaskID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return toolErr("task not found")
		}
		return toolErr(err.Error())
	}
	if p.Role != config.RoleAdmin && t.FromRole != p.Role && t.ToRole != p.Role {
		return toolErr("task not found")
	}
	if autoArchive := s.cfgNow().AutoArchiveDone; shouldMarkFetchedOrArchive(t, p.Role, autoArchive) {
		s.store.MarkResultFetchedWithArchive(t.ID, p.Role, autoArchive)
	}
	return toolOK(s.buildTaskPayloadPaged(t, p.Role, in.MessageLimit, in.MessageAfterID, nil))
}

func isTaskResultReady(status string) bool {
	return status == store.StatusDone || status == store.StatusFailed || status == store.StatusCanceled || status == store.StatusNeedsInput
}

func isTerminalTaskStatus(status string) bool {
	return status == store.StatusDone || status == store.StatusFailed || status == store.StatusCanceled
}

func shouldMarkFetchedOrArchive(t *store.Task, role string, autoArchive bool) bool {
	if t == nil || t.FromRole != role || !isTaskResultReady(t.Status) {
		return false
	}
	if t.ResultFetchedAt == "" {
		return true
	}
	return autoArchive && t.ArchivedAt == "" && isTerminalTaskStatus(t.Status)
}

func (s *Server) toolWaitTaskResult(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
	p := metaFromCtx(ctx).p
	var in struct {
		TaskID     string   `json:"task_id"`
		TaskIDs    []string `json:"task_ids"`
		TimeoutSec int      `json:"timeout_sec"`
	}
	if err := json.Unmarshal(req.Params.Arguments, &in); err != nil {
		return toolErr("invalid arguments: " + err.Error())
	}
	if len(in.TaskIDs) > 20 {
		return toolErr("task_ids exceeds maximum of 20")
	}
	seen := map[string]bool{}
	var ids []string
	addID := func(v string) bool {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return true
		}
		if len(v) > 128 || len(ids) >= 20 {
			return false
		}
		seen[v] = true
		ids = append(ids, v)
		return true
	}
	if !addID(in.TaskID) {
		return toolErr("invalid task_id length")
	}
	for _, tid := range in.TaskIDs {
		if !addID(tid) {
			return toolErr("total watched tasks exceeds maximum of 20")
		}
	}
	if len(ids) == 0 {
		return toolErr("task_id or task_ids is required")
	}
	for _, tid := range ids {
		if !checkScopedTask(p, tid) {
			return toolErr("task not found")
		}
	}
	if in.TimeoutSec <= 0 {
		in.TimeoutSec = 25
	} else if in.TimeoutSec > 25 {
		in.TimeoutSec = 25
	}
	release, ok := s.guard.AcquireWaitSlot(p.TokenID+":res", 5)
	if !ok {
		return toolErr("too many concurrent wait_task_result connections (max 5)")
	}
	defer release()

	subKeys := make([]string, len(ids))
	for i, tid := range ids {
		subKeys[i] = "task:" + tid
	}
	ch, unsub := s.store.Subscribe(subKeys...)
	defer unsub()

	deadline := time.NewTimer(time.Duration(in.TimeoutSec) * time.Second)
	defer deadline.Stop()
	extPoll := time.NewTicker(3 * time.Second)
	defer extPoll.Stop()

	checkReady := func() (*store.Task, string) {
		rows, err := s.store.GetTaskStatusesByIDs(ids)
		if err != nil {
			return nil, err.Error()
		}
		for _, tid := range ids {
			r, exists := rows[tid]
			if !exists {
				return nil, "task not found"
			}
			if p.Role != config.RoleAdmin && r.FromRole != p.Role && r.ToRole != p.Role {
				return nil, "task not found"
			}
			if isTaskResultReady(r.Status) {
				full, gErr := s.store.GetTask(tid)
				if gErr != nil {
					return nil, gErr.Error()
				}
				return full, ""
			}
		}
		return nil, ""
	}

	for {
		ready, errMsg := checkReady()
		if errMsg != "" {
			return toolErr(errMsg)
		}
		if ready != nil {
			if autoArchive := s.cfgNow().AutoArchiveDone; shouldMarkFetchedOrArchive(ready, p.Role, autoArchive) {
				s.store.MarkResultFetchedWithArchive(ready.ID, p.Role, autoArchive)
			}
			return toolOK(s.buildTaskPayload(ready, p.Role, map[string]any{"timed_out": false}))
		}
		select {
		case <-ctx.Done():
			return toolOK(map[string]any{"task": nil, "pending_task_ids": ids, "timed_out": true})
		case <-deadline.C:
			if ready, errMsg := checkReady(); errMsg == "" && ready != nil {
				if autoArchive := s.cfgNow().AutoArchiveDone; shouldMarkFetchedOrArchive(ready, p.Role, autoArchive) {
					s.store.MarkResultFetchedWithArchive(ready.ID, p.Role, autoArchive)
				}
				return toolOK(s.buildTaskPayload(ready, p.Role, map[string]any{"timed_out": false}))
			}
			if len(ids) == 1 {
				if fresh, gErr := s.store.GetTask(ids[0]); gErr == nil {
					if autoArchive := s.cfgNow().AutoArchiveDone; shouldMarkFetchedOrArchive(fresh, p.Role, autoArchive) {
						s.store.MarkResultFetchedWithArchive(fresh.ID, p.Role, autoArchive)
					}
					return toolOK(s.buildTaskPayload(fresh, p.Role, map[string]any{"timed_out": !isTaskResultReady(fresh.Status)}))
				}
			}
			return toolOK(map[string]any{
				"task":             nil,
				"pending_task_ids": ids,
				"timed_out":        true,
			})
		case <-ch:
		case <-extPoll.C:
		}
	}
}

func (s *Server) toolListTasks(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
	p := metaFromCtx(ctx).p
	if p.ScopedTaskID != "" {
		return toolErr("task-scoped token cannot list tasks")
	}
	var in struct {
		Direction       string `json:"direction"`
		Status          string `json:"status"`
		Kind            string `json:"kind"`
		Query           string `json:"q"`
		Limit           int    `json:"limit"`
		IncludePrompt   bool   `json:"include_prompt"`
		IncludeArchived *bool  `json:"include_archived"`
	}
	_ = json.Unmarshal(req.Params.Arguments, &in)
	in.Query = strings.TrimSpace(in.Query)
	in.Status = strings.TrimSpace(in.Status)
	in.Kind = strings.TrimSpace(in.Kind)
	if len(in.Query) > 120 {
		return toolErr("q exceeds 120 chars")
	}
	if in.Query != "" && !s.guard.AllowRate(p.TokenID, "list_tasks_search", 10, 20) {
		return toolErr("list_tasks search rate limit exceeded")
	}
	includeArchived := false
	if in.IncludeArchived != nil {
		includeArchived = *in.IncludeArchived
	} else if in.Query != "" || isTerminalTaskStatus(in.Status) {
		includeArchived = true
	}
	if in.IncludePrompt {
		tasks, err := s.store.ListTasksFilteredWithArchived(p.Role, in.Direction, in.Status, in.Kind, in.Query, in.Limit, includeArchived)
		if err != nil {
			return toolErr(err.Error())
		}
		return toolOK(map[string]any{"tasks": tasks, "count": len(tasks)})
	}
	summaries, err := s.store.ListTasksSummaryFilteredWithArchived(p.Role, in.Direction, in.Status, in.Kind, in.Query, in.Limit, includeArchived)
	if err != nil {
		return toolErr(err.Error())
	}
	return toolOK(map[string]any{"tasks": summaries, "count": len(summaries)})
}

func (s *Server) toolListTopics(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
	p := metaFromCtx(ctx).p
	if p.ScopedTaskID != "" {
		return toolErr("task-scoped token cannot list topics")
	}
	var in struct {
		Direction       string `json:"direction"`
		Limit           int    `json:"limit"`
		IncludeArchived bool   `json:"include_archived"`
	}
	_ = json.Unmarshal(req.Params.Arguments, &in)
	topics, err := s.store.ListTopics(p.Role, in.Direction, in.IncludeArchived, in.Limit)
	if err != nil {
		return toolErr(err.Error())
	}
	return toolOK(map[string]any{"topics": topics, "count": len(topics)})
}
