package mcp

import (
	"fmt"
	"path/filepath"

	"agy-muse-mcp/internal/config"
)

func (s *Server) buildInstructions(role string) string {
	base := s.cfgNow().PublicURL
	if role == config.RoleAntigravity {
		return fmt.Sprintf(
			"Two-way bridge to Muse (muse.ai). Delegate audio, image, and video creation to Muse via create_task: "+
				"generate_image (prompt, aspect_ratio, count<=4, reference artifact_ids), edit_image (prompt, artifact_ids), "+
				"generate_video (prompt, aspect_ratio, clips<=6 with generated audio, reference artifact_ids), "+
				"text_to_speech (voice/TTS audio file), transcribe (audio/video -> text), plus research, code_task, browser_task, document_task. "+
				"Register local files via upload_artifact(local_path, task_id) -> artifact_id (task_id required for brain files). "+
				"For long-running Muse jobs (especially generate_video or deep research), choose ONE clean completion pattern: "+
				"(A) Same-chat reply without opening a second chat: pass notify_on_complete=false and launch a lightweight background subagent (Model='flash_lite') that polls wait_task_result and reports back via send_message; "+
				"(B) Background read-only notification chat: leave notify_on_complete unset (auto) or true, pass origin_conversation_id (your conversation ID), and do NOT also set a schedule timer (bridge automatically opens a read-only notification chat linked back to origin). "+
				"Artifacts endpoint: %s/artifacts (multipart field 'file' -> 201 {\"artifact_id\",...}).",
			base,
		)
	}
	return fmt.Sprintf(
		"Two-way async task bridge between Muse and Antigravity (default Antigravity model: gemini-helium-medium, fallback: flash). "+
			"Waiting for results: call wait_task_result(task_id=<new_task_id>, timeout_sec=25) for the task you just created, or pass task_ids=[...] (up to 20) to wake immediately on whichever task finishes first; cancel superseded tasks via cancel_task. "+
			"Direct file upload (<=32 MiB): POST %s/artifacts with Authorization: Bearer <token>, multipart/form-data field 'file' (optional 'task_id', 'mime_type') -> 201 JSON {\"artifact_id\",\"filename\",\"mime_type\",\"size_bytes\",\"sha256\",\"signed_url\",\"expires_at\"}. "+
			"Resumable upload (>32 MiB up to 500 MiB): POST %s/artifacts/uploads JSON {\"filename\",\"mime_type\",\"total_size\",\"sha256\"?,\"task_id\"?} -> PUT <upload_url>?offset=<n> (8 MiB raw chunks, HEAD for Upload-Offset) -> POST <upload_url>/complete -> 201 Artifact JSON. "+
			"Pass returned artifact_id(s) in deliver_result.artifact_ids or create_task.artifact_ids.",
		base, base,
	)
}

type toolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func (s *Server) toolsForRole(role string) []toolDef {
	baseURL := s.cfgNow().PublicURL
	artHint := fmt.Sprintf("Artifact IDs from POST %s/artifacts (multipart field 'file', optional 'task_id'/'mime_type', Bearer auth -> 201 {\"artifact_id\",...}) or chunked POST %s/artifacts/uploads", baseURL, baseURL)
	createDesc := "Create an async task for the peer agent (Muse <-> Antigravity). Returns task_id immediately; call wait_task_result(task_id, timeout_sec=25) to wait for quick results or get_task later."
	kindProp := map[string]any{
		"type":        "string",
		"description": "Task template (Muse: generate_image, edit_image, generate_video, text_to_speech, transcribe, research, code_task, browser_task, document_task; Antigravity: code_task, research, review, media_task, general)",
	}
	paramsDesc := "Optional structured parameters (aspect_ratio, count, clips, voice, language, etc.)"
	modelDesc := "Optional model ID (Antigravity defaults to gemini-helium-medium, fallback flash)"
	if role == config.RoleAntigravity {
		createDesc = "Delegate an async task to Muse (muse.ai) for media & web workflows: generate_image (<=4 images), edit_image, generate_video (<=6 clips with generated audio), text_to_speech (voice/audio), transcribe (audio/video -> text), research, code_task, browser_task, document_task. Upload reference files first with upload_artifact, then call wait_task_result(task_id, timeout_sec=25) or get_task."
		kindProp = map[string]any{
			"type":        "string",
			"enum":        []string{"generate_image", "edit_image", "generate_video", "text_to_speech", "transcribe", "research", "code_task", "browser_task", "document_task"},
			"description": "Muse capability to invoke (image, video+audio, TTS voice, transcription, research, code, browser, document)",
		}
		artHint = "Artifact IDs registered via upload_artifact(local_path, task_id) for reference images/audio/video/documents"
		paramsDesc = "Structured Muse options: aspect_ratio, count (1..4 for images), clips (1..6 for video), voice & language (for text_to_speech)"
	} else if role == config.RoleMuse {
		createDesc = "Create an async task for Antigravity on the VPS (code_task, research, review, media_task, general). Defaults to gemini-helium-medium (auto-fallback to flash). Returns task_id immediately; call wait_task_result(task_id, timeout_sec=25) or get_task."
		kindProp = map[string]any{
			"type":        "string",
			"enum":        []string{"code_task", "research", "review", "media_task", "general"},
			"description": "Antigravity task kind",
		}
	}
	createProps := map[string]any{
		"kind":                   kindProp,
		"prompt":                 map[string]any{"type": "string", "description": "Clear task instructions"},
		"params":                 map[string]any{"type": "object", "description": paramsDesc},
		"priority":               map[string]any{"type": "string", "enum": []string{"low", "normal", "high", "urgent"}, "description": "Optional queue priority (default normal)"},
		"deadline_at":            map[string]any{"type": "string", "description": "Optional RFC3339 deadline for urgent ordering"},
		"project_key":            map[string]any{"type": "string", "description": "Optional allowlisted project key"},
		"git_branch":             map[string]any{"type": "string", "description": "Optional git branch name"},
		"model":                  map[string]any{"type": "string", "description": modelDesc},
		"artifact_ids":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": artHint},
		"idempotency_key":        map[string]any{"type": "string"},
		"parent_task_id":         map[string]any{"type": "string", "description": "Optional parent task_id for explicit sub-task chains only (omit for independent follow-up video jobs so Muse does not count earlier clips against per-chain limits)"},
		"notify_on_complete":     map[string]any{"type": "boolean", "description": "Antigravity->Muse only: true=always notify via read-only chat on done/failed/canceled/needs_input, false=never open a notification chat (use when polling in-chat or via a background subagent), omitted=auto (notify after 5s only if caller is not waiting and has not fetched result)"},
		"origin_conversation_id": map[string]any{"type": "string", "description": "Optional calling Antigravity conversation ID so background notification chats open in the same allowlisted project and link back"},
	}
	createReq := []string{"kind", "prompt"}
	if role == config.RoleAdmin {
		createProps["to"] = map[string]any{
			"type":        "string",
			"enum":        []string{config.RoleMuse, config.RoleAntigravity},
			"description": "Target worker role (required for admin)",
		}
		createReq = append(createReq, "to")
	}

	base := []toolDef{
		{
			Name:        "create_task",
			Description: createDesc,
			InputSchema: map[string]any{
				"type":       "object",
				"required":   createReq,
				"properties": createProps,
			},
		},
		{
			Name:        "get_task",
			Description: "Fetch task status, paginated messages, and signed artifact URLs by task_id.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"task_id"},
				"properties": map[string]any{
					"task_id":          map[string]any{"type": "string"},
					"message_limit":    map[string]any{"type": "integer", "description": "Max messages to return (1..200, default 50)"},
					"message_after_id": map[string]any{"type": "integer", "description": "Return messages with id > message_after_id"},
				},
			},
		},
		{
			Name:        "wait_task_result",
			Description: "Long-poll (1..25s) until a task (task_id) OR the first of multiple tasks (task_ids, up to 20) reaches done, failed, canceled, or needs_input, waking immediately on delivery. Pass task_ids when tracking concurrent tasks so a slow/older task never blocks newer completed ones. Returns timed_out=true if all watched tasks are still running.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"task_id":     map[string]any{"type": "string", "description": "Single task_id to wait on"},
					"task_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional list of task_ids (up to 20); returns immediately when ANY reaches done/failed/canceled/needs_input"},
					"timeout_sec": map[string]any{"type": "integer", "description": "Max wait seconds (1..25, default 25)"},
				},
			},
		},
		{
			Name:        "list_tasks",
			Description: "List or search tasks filtered by status, direction, kind, or text query q.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"direction":      map[string]any{"type": "string", "enum": []string{"inbox", "outbox", "all"}},
					"status":         map[string]any{"type": "string", "enum": []string{"queued", "running", "needs_input", "done", "failed", "canceled"}},
					"kind":           map[string]any{"type": "string"},
					"q":              map[string]any{"type": "string", "description": "Optional substring search across prompt, summary, and kind (max 120 chars)"},
					"limit":          map[string]any{"type": "integer"},
					"include_prompt": map[string]any{"type": "boolean", "description": "Set true to return full task payloads instead of compact summaries"},
				},
			},
		},
		{
			Name:        "list_topics",
			Description: "List only titles and statuses of open tasks (queued, running, needs_input) without chat text so peers can coordinate.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"direction": map[string]any{"type": "string", "enum": []string{"inbox", "outbox", "all"}},
					"limit":     map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "post_task_message",
			Description: "Append a follow-up message or progress update to a task.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"task_id", "text"},
				"properties": map[string]any{
					"task_id":      map[string]any{"type": "string"},
					"text":         map[string]any{"type": "string"},
					"artifact_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
			},
		},
		{
			Name:        "request_input",
			Description: "Pause a running task into needs_input when clarification or explicit human approval is required.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"task_id", "question"},
				"properties": map[string]any{
					"task_id":                 map[string]any{"type": "string"},
					"question":                map[string]any{"type": "string"},
					"requires_human_approval": map[string]any{"type": "boolean"},
				},
			},
		},
		{
			Name:        "heartbeat_task",
			Description: "Extend lease on a long-running task (e.g. video render) so it is not requeued.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"task_id"},
				"properties": map[string]any{
					"task_id":       map[string]any{"type": "string"},
					"progress_note": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "deliver_result",
			Description: fmt.Sprintf("Mark an assigned task done or failed with summary, artifact_ids, and optional git_branch. Antigravity: call upload_artifact(local_path, task_id) first to register local files. Muse: upload via POST %s/artifacts (multipart field 'file', Bearer auth -> 201 {\"artifact_id\",...}) or >32 MiB via POST %s/artifacts/uploads.", baseURL, baseURL),
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"task_id", "status", "summary"},
				"properties": map[string]any{
					"task_id":      map[string]any{"type": "string"},
					"status":       map[string]any{"type": "string", "enum": []string{"done", "failed"}},
					"summary":      map[string]any{"type": "string"},
					"artifact_ids": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": artHint},
					"no_artifact":  map[string]any{"type": "boolean", "description": "Required true to mark a media task done without artifact_ids"},
					"git_branch":   map[string]any{"type": "string"},
					"metadata":     map[string]any{"type": "object"},
				},
			},
		},
		{
			Name:        "cancel_task",
			Description: "Cancel an active or queued task.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"task_id"},
				"properties": map[string]any{
					"task_id": map[string]any{"type": "string"},
					"reason":  map[string]any{"type": "string"},
				},
			},
		},
	}

	if role == config.RoleAntigravity || role == config.RoleAdmin {
		examplePath := filepath.ToSlash(filepath.Join(s.cfgNow().AntigravityHome, "brain", "<conversation_id>", "image.png"))
		base = append(base, toolDef{
			Name:        "upload_artifact",
			Description: "Register a local file inside the task's scoped brain directory (requires task_id) or an explicit allowed_upload_dirs path as a bridge artifact without needing Bearer tokens in shell.",
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"local_path"},
				"properties": map[string]any{
					"local_path": map[string]any{"type": "string", "description": "Absolute path to the generated file on disk (e.g. " + examplePath + ")"},
					"task_id":    map[string]any{"type": "string", "description": "Associated task_id (required when uploading from the Antigravity brain directory)"},
					"filename":   map[string]any{"type": "string", "description": "Optional display filename override"},
					"mime_type":  map[string]any{"type": "string", "description": "Optional MIME type override (auto-detected if omitted)"},
				},
			},
		})
	}

	if role == config.RoleMuse || role == config.RoleAdmin {
		base = append(base,
			toolDef{
				Name:        "wait_for_task",
				Description: "Long-poll (1..25s) until a queued task arrives for Muse, atomically claiming it with a lease.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"timeout_sec": map[string]any{"type": "integer", "description": "Wait duration in seconds (1..25, default 25)"},
						"lease_sec":   map[string]any{"type": "integer", "description": "Lease duration in seconds (1..900, default 180)"},
					},
				},
			},
			toolDef{
				Name:        "agy_generate_image",
				Description: "Generate an image synchronously (<28s) via Antigravity Media Studio and return a signed artifact URL.",
				InputSchema: map[string]any{
					"type":     "object",
					"required": []string{"prompt"},
					"properties": map[string]any{
						"prompt":       map[string]any{"type": "string"},
						"aspect_ratio": map[string]any{"type": "string"},
						"model":        map[string]any{"type": "string"},
					},
				},
			},
		)
	}
	return base
}
