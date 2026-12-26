package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
)

func (s *Server) toolUploadArtifact(w http.ResponseWriter, p auth.Principal, ip string, id json.RawMessage, raw json.RawMessage) {
	if p.Role != config.RoleAntigravity && p.Role != config.RoleAdmin {
		writeToolErr(w, id, "upload_artifact is restricted to antigravity role")
		return
	}
	if !s.guard.AllowRate(p.TokenID, "upload_artifact", 15, 60) {
		writeToolErr(w, id, "upload_artifact rate limit exceeded")
		return
	}
	var in struct {
		LocalPath string `json:"local_path"`
		TaskID    string `json:"task_id"`
		Filename  string `json:"filename"`
		MimeType  string `json:"mime_type"`
	}
	if err := json.Unmarshal(raw, &in); err != nil || strings.TrimSpace(in.LocalPath) == "" {
		writeToolErr(w, id, "local_path is required")
		return
	}
	view, err := s.art.SaveFromFile(p.Role, strings.TrimSpace(in.TaskID), strings.TrimSpace(in.LocalPath), strings.TrimSpace(in.Filename), strings.TrimSpace(in.MimeType))
	if err != nil {
		s.store.LogAudit(p.Role, p.TokenID, ip, "upload_artifact", in.TaskID, "error", auth.Redact(err.Error()))
		writeToolErr(w, id, err.Error())
		return
	}
	s.store.LogAudit(p.Role, p.TokenID, ip, "upload_artifact", in.TaskID, "ok", view.ID)
	writeToolOK(w, id, view)
}

func (s *Server) toolGenerateImage(w http.ResponseWriter, r *http.Request, p auth.Principal, ip string, id json.RawMessage, raw json.RawMessage) {
	if p.Role != config.RoleMuse && p.Role != config.RoleAdmin {
		writeToolErr(w, id, "agy_generate_image is restricted to muse role")
		return
	}
	if !s.guard.AllowRate(p.TokenID, "agy_generate_image", 5, 30) {
		writeToolErr(w, id, "agy_generate_image rate limit exceeded")
		return
	}
	var in struct {
		Prompt      string `json:"prompt"`
		AspectRatio string `json:"aspect_ratio"`
		Model       string `json:"model"`
	}
	if err := json.Unmarshal(raw, &in); err != nil || strings.TrimSpace(in.Prompt) == "" {
		writeToolErr(w, id, "prompt is required")
		return
	}
	if len(in.Prompt) > 8000 || len(in.AspectRatio) > 32 || len(in.Model) > 64 {
		writeToolErr(w, id, "field limit exceeded")
		return
	}
	if s.agy == nil {
		writeToolErr(w, id, "Antigravity bridge unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 28*time.Second)
	defer cancel()
	view, err := s.agy.GenerateImage(ctx, p.Role, strings.TrimSpace(in.Prompt), in.AspectRatio, in.Model)
	if err != nil {
		s.store.LogAudit(p.Role, p.TokenID, ip, "agy_generate_image", "", "error", auth.Redact(err.Error()))
		writeToolErr(w, id, err.Error())
		return
	}
	s.store.LogAudit(p.Role, p.TokenID, ip, "agy_generate_image", "", "ok", view.ID)
	writeToolOK(w, id, view)
}
