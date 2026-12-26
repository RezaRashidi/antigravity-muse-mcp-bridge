package mcp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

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
	if in.TimeoutSec <= 0 || in.TimeoutSec > 25 {
		in.TimeoutSec = 25
	}
	if in.LeaseSec <= 0 || in.LeaseSec > 900 {
		in.LeaseSec = 180
	}

	deadline := time.NewTimer(time.Duration(in.TimeoutSec) * time.Second)
	defer deadline.Stop()
	// Periodic fallback poll wakes Muse even if a separate CLI process (e.g. `approve`) queued a task.
	extPoll := time.NewTicker(3 * time.Second)
	defer extPoll.Stop()
	ch, unsub := s.store.Subscribe(config.RoleMuse)
	defer unsub()

	for {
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
		case <-extPoll.C:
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
	if in.TimeoutSec <= 0 || in.TimeoutSec > 25 {
		in.TimeoutSec = 25
	}
	release, ok := s.guard.AcquireWaitSlot(p.TokenID+":res", 5)
	if !ok {
		writeToolErr(w, id, "too many concurrent wait_task_result connections (max 5)")
		return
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

	for {
		tasksByID, err := s.store.GetTasksByIDs(ids)
		if err != nil {
			writeToolErr(w, id, err.Error())
			return
		}
		for _, tid := range ids {
			t, exists := tasksByID[tid]
			if !exists {
				writeToolErr(w, id, fmt.Sprintf("task %s: %v", tid, store.ErrNotFound))
				return
			}
			if p.Role != config.RoleAdmin && t.FromRole != p.Role && t.ToRole != p.Role {
				writeToolErr(w, id, "forbidden")
				return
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
			if len(ids) == 1 {
				if fresh, gErr := s.store.GetTask(ids[0]); gErr == nil {
					msgs, _ := s.store.ListMessages(fresh.ID)
					writeToolOK(w, id, map[string]any{
						"task":             fresh,
						"messages":         msgs,
						"input_artifacts":  s.art.ResolveViews(fresh.ArtifactIDs, p.Role),
						"result_artifacts": s.art.ResolveViews(fresh.ResultArtifactIDs, p.Role),
						"timed_out":        !isTaskResultReady(fresh.Status),
					})
					return
				}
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
	tasks, err := s.store.ListTasksScoped(p.Role, in.Direction, strings.TrimSpace(in.Status), strings.TrimSpace(in.Kind), in.Limit)
	if err != nil {
		writeToolErr(w, id, err.Error())
		return
	}
	writeToolOK(w, id, map[string]any{"tasks": tasks, "count": len(tasks)})
}
