package mcp

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"agy-muse-mcp/internal/agy"
	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
)

var reSafeAspectRatio = regexp.MustCompile(`^[0-9A-Za-z:x._-]{1,32}$`)

func (s *Server) toolUploadArtifact(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
	meta := metaFromCtx(ctx)
	p, ip := meta.p, meta.ip
	if p.Role != config.RoleAntigravity && p.Role != config.RoleAdmin {
		return toolErr("upload_artifact is restricted to antigravity role")
	}
	if !s.guard.AllowRate(p.TokenID, "upload_artifact", 15, 60) {
		return toolErr("upload_artifact rate limit exceeded")
	}
	var in struct {
		LocalPath string `json:"local_path"`
		TaskID    string `json:"task_id"`
		Filename  string `json:"filename"`
		MimeType  string `json:"mime_type"`
	}
	if err := json.Unmarshal(req.Params.Arguments, &in); err != nil {
		return toolErr("local_path is required")
	}
	in.LocalPath = strings.TrimSpace(in.LocalPath)
	in.TaskID = strings.TrimSpace(in.TaskID)
	in.Filename = strings.TrimSpace(in.Filename)
	in.MimeType = strings.TrimSpace(in.MimeType)
	if in.LocalPath == "" {
		return toolErr("local_path is required")
	}
	if len(in.LocalPath) > 1024 || len(in.TaskID) > 128 || len(in.Filename) > 256 || len(in.MimeType) > 128 {
		return toolErr("field limit exceeded")
	}
	if !checkScopedTask(p, in.TaskID) {
		return toolErr("forbidden task_id for task-scoped token")
	}
	view, err := s.art.SaveFromFile(p.Role, in.TaskID, in.LocalPath, in.Filename, in.MimeType)
	if err != nil {
		s.store.LogAudit(p.Role, p.TokenID, ip, "upload_artifact", in.TaskID, "error", auth.Redact(err.Error()))
		return toolErr(err.Error())
	}
	s.store.LogAudit(p.Role, p.TokenID, ip, "upload_artifact", in.TaskID, "ok", view.ID)
	return toolOK(view)
}

func (s *Server) toolGenerateImage(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
	meta := metaFromCtx(ctx)
	p, ip := meta.p, meta.ip
	if p.Role != config.RoleMuse && p.Role != config.RoleAdmin {
		return toolErr("agy_generate_image is restricted to muse role")
	}
	if !s.guard.AllowRate(p.TokenID, "agy_generate_image", 5, 30) {
		return toolErr("agy_generate_image rate limit exceeded")
	}
	var in struct {
		Prompt      string `json:"prompt"`
		AspectRatio string `json:"aspect_ratio"`
		Model       string `json:"model"`
	}
	if err := json.Unmarshal(req.Params.Arguments, &in); err != nil {
		return toolErr("prompt is required")
	}
	in.Prompt = strings.TrimSpace(in.Prompt)
	in.AspectRatio = strings.TrimSpace(in.AspectRatio)
	in.Model = strings.TrimSpace(in.Model)
	if in.Prompt == "" {
		return toolErr("prompt is required")
	}
	if len(in.Prompt) > 8000 || len(in.AspectRatio) > 32 || len(in.Model) > 64 {
		return toolErr("field limit exceeded")
	}
	if in.AspectRatio != "" && !reSafeAspectRatio.MatchString(in.AspectRatio) {
		return toolErr("invalid aspect_ratio format")
	}
	if in.Model != "" {
		if _, err := agy.ValidateModel(in.Model, s.cfgNow().AllowedModels); err != nil {
			return toolErr(err.Error())
		}
	}
	if s.agy == nil {
		return toolErr("Antigravity bridge unavailable")
	}
	cCtx, cancel := context.WithTimeout(ctx, 28*time.Second)
	defer cancel()
	view, err := s.agy.GenerateImage(cCtx, p.Role, in.Prompt, in.AspectRatio, in.Model)
	if err != nil {
		s.store.LogAudit(p.Role, p.TokenID, ip, "agy_generate_image", "", "error", auth.Redact(err.Error()))
		return toolErr(err.Error())
	}
	s.store.LogAudit(p.Role, p.TokenID, ip, "agy_generate_image", "", "ok", view.ID)
	return toolOK(view)
}
