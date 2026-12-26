package mcp

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

func TestRoleIsolationInListTasksAndArtifactAccess(t *testing.T) {
	h := newTestHarness(t)

	// Admin uploads a private artifact and creates an admin -> antigravity task.
	artView, err := h.art.SaveBytes(config.RoleAdmin, "", "secret.txt", "text/plain", []byte("admin only data"))
	if err != nil {
		t.Fatalf("SaveBytes: %v", err)
	}
	_, adminCreate := h.callMCP(t, h.admToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{
			"name": "create_task",
			"arguments": map[string]any{
				"to": "antigravity", "kind": "general", "prompt": "admin private task",
				"artifact_ids": []string{artView.ID},
			},
		},
	})
	if d, isErr := decodeToolResult(t, adminCreate); isErr {
		t.Fatalf("admin create_task failed: %v", d)
	}

	// Muse calling list_tasks with direction="all" or omitted MUST NOT see admin -> antigravity tasks.
	for _, dir := range []string{"", "all", "inbox", "outbox"} {
		_, out := h.callMCP(t, h.museToken, "", "", map[string]any{
			"jsonrpc": "2.0", "id": 2, "method": "tools/call",
			"params": map[string]any{"name": "list_tasks", "arguments": map[string]any{"direction": dir}},
		})
		data, isErr := decodeToolResult(t, out)
		if isErr {
			t.Fatalf("list_tasks(%q) errored: %v", dir, data)
		}
		if cnt := int(data["count"].(float64)); cnt != 0 {
			t.Fatalf("muse leaked %d admin tasks with direction=%q: %v", cnt, dir, data)
		}
	}

	// Muse MUST NOT download admin's artifact using Bearer token.
	req, _ := http.NewRequest(http.MethodGet, h.ts.URL+"/artifacts/"+artView.ID, nil)
	req.Header.Set("Authorization", "Bearer "+h.museToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for muse downloading admin artifact, got %d", resp.StatusCode)
	}

	// Muse MUST NOT attach admin's artifact to a new task.
	_, attachOut := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name":      "create_task",
			"arguments": map[string]any{"kind": "general", "prompt": "steal", "artifact_ids": []string{artView.ID}},
		},
	})
	if _, isErr := decodeToolResult(t, attachOut); !isErr {
		t.Fatalf("muse must not be able to attach admin-owned artifact")
	}
}

func TestHumanApprovalCannotBeBypassedByDeliverResult(t *testing.T) {
	h := newTestHarness(t)

	_, ct := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 10, "method": "tools/call",
		"params": map[string]any{"name": "create_task", "arguments": map[string]any{"kind": "research", "prompt": "publish post"}},
	})
	d, _ := decodeToolResult(t, ct)
	taskID := d["task_id"].(string)

	// Muse requests human approval.
	_, ri := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 11, "method": "tools/call",
		"params": map[string]any{
			"name":      "request_input",
			"arguments": map[string]any{"task_id": taskID, "question": "Approve?", "requires_human_approval": true},
		},
	})
	if _, isErr := decodeToolResult(t, ri); isErr {
		t.Fatalf("request_input failed")
	}

	// Muse tries to bypass human approval by calling deliver_result directly -> MUST FAIL.
	_, bypass := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 12, "method": "tools/call",
		"params": map[string]any{
			"name":      "deliver_result",
			"arguments": map[string]any{"task_id": taskID, "status": "done", "summary": "bypassed"},
		},
	})
	if _, isErr := decodeToolResult(t, bypass); !isErr {
		t.Fatalf("deliver_result must NOT bypass requires_human_approval lock")
	}

	// Failed terminal task must remain immutable (cannot be overwritten to done).
	tk2, _, _ := h.store.CreateTask(store.CreateTaskInput{FromRole: config.RoleAntigravity, ToRole: config.RoleMuse, Kind: "research", Prompt: "fail me"})
	_, _ = h.store.ClaimNextQueuedTask(config.RoleMuse, "muse-worker", 180)
	_, _ = h.store.DeliverResult(tk2.ID, config.RoleMuse, store.StatusFailed, "boom", nil, "", nil)
	got, err := h.store.DeliverResult(tk2.ID, config.RoleMuse, store.StatusDone, "actually ok", nil, "", nil)
	if err != nil {
		t.Fatalf("DeliverResult terminal check error: %v", err)
	}
	if got.Status != store.StatusFailed {
		t.Fatalf("terminal failed status was overwritten to %s", got.Status)
	}
}

func TestPersistedSessionRevocationSurvivesRestart(t *testing.T) {
	h := newTestHarness(t)

	badInit, _ := h.callMCP(t, h.museToken, "", "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
	if badInit.Header.Get("Mcp-Session-Id") != "" {
		t.Fatal("rejected initialize must NOT emit Mcp-Session-Id")
	}
	resp, _ := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"protocolVersion": "2025-11-25"},
	})
	sid := resp.Header.Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("missing Mcp-Session-Id")
	}

	req, _ := http.NewRequest(http.MethodDelete, h.ts.URL+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+h.museToken)
	req.Header.Set("Mcp-Session-Id", sid)
	delResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on DELETE /mcp, got %d", delResp.StatusCode)
	}

	// Brand-new Server instance (simulating restart) must still reject the revoked session.
	restarted := NewServer(h.cfg, h.store, auth.NewGuard(h.cfg), h.art, h.bridge)
	if restarted.validateSession(sid, h.cfg.Tokens[0].ID) {
		t.Fatal("revoked session must stay revoked across server restarts")
	}
}

func TestMagicByteMIMEAndPaddedXSSAndDiskQuota(t *testing.T) {
	h := newTestHarness(t)

	upload := func(filename, mimeType string, content []byte) int {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		part, _ := mw.CreateFormFile("file", filename)
		_, _ = part.Write(content)
		_ = mw.WriteField("mime_type", mimeType)
		mw.Close()
		req, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/artifacts", &body)
		req.Header.Set("Authorization", "Bearer "+h.museToken)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}

	// 1. ELF binary disguised as image/png or text/plain -> 400
	elfBytes := append([]byte{0x7F, 'E', 'L', 'F', 2, 1, 1, 0}, make([]byte, 64)...)
	if code := upload("fake.png", "image/png", elfBytes); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for ELF as image/png, got %d", code)
	}
	if code := upload("fake.txt", "text/plain", elfBytes); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for ELF as text/plain, got %d", code)
	}

	// 2. Padded (>512 bytes) SVG and <img> XSS -> 400
	paddedSVG := append(bytes.Repeat([]byte(" "), 1024), []byte(`<svg onload="alert(1)"></svg>`)...)
	if code := upload("pad.txt", "text/plain", paddedSVG); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for 1KB-padded SVG as text/plain, got %d", code)
	}
	if code := upload("img.txt", "text/plain", []byte(`<img src=x onerror=alert(1)>`)); code != http.StatusBadRequest {
		t.Fatalf("expected 400 for <img> XSS as text/plain, got %d", code)
	}

	// 3. Disk quota enforced at upload time -> 507
	h.cfg.MaxArtifactDiskBytes = 64
	if code := upload("big.txt", "text/plain", bytes.Repeat([]byte("a"), 128)); code != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 when exceeding disk quota, got %d", code)
	}
	initBody, _ := json.Marshal(map[string]any{"filename": "big.txt", "mime_type": "text/plain", "total_size": 128})
	req, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/artifacts/uploads", bytes.NewReader(initBody))
	req.Header.Set("Authorization", "Bearer "+h.museToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 on chunked upload init exceeding quota, got %d", resp.StatusCode)
	}
}

func TestUploadArtifactTaskConversationConfinement(t *testing.T) {
	h := newTestHarness(t)
	tk, _, err := h.store.CreateTask(store.CreateTaskInput{
		FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "media_task", Prompt: "make img",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.ClaimNextQueuedTask(config.RoleAntigravity, "agy-bridge", 180); err != nil {
		t.Fatal(err)
	}
	if err := h.store.SetAgyConversation(tk.ID, "conv-owned"); err != nil {
		t.Fatal(err)
	}

	jpgBytes := append([]byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00}, []byte("mock")...)
	ownedDir := filepath.Join(h.cfg.AntigravityHome, "brain", "conv-owned")
	otherDir := filepath.Join(h.cfg.AntigravityHome, "brain", "conv-other")
	_ = os.MkdirAll(ownedDir, 0o700)
	_ = os.MkdirAll(otherDir, 0o700)
	ownedFile := filepath.Join(ownedDir, "ok.jpg")
	otherFile := filepath.Join(otherDir, "private.jpg")
	_ = os.WriteFile(ownedFile, jpgBytes, 0o600)
	_ = os.WriteFile(otherFile, jpgBytes, 0o600)

	// Uploading from the task's own conversation directory succeeds.
	_, okRes := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "upload_artifact", "arguments": map[string]any{"local_path": ownedFile, "task_id": tk.ID}},
	})
	if d, isErr := decodeToolResult(t, okRes); isErr {
		t.Fatalf("expected own conversation upload to succeed, got %v", d)
	}

	// Uploading from a DIFFERENT conversation directory for that task MUST fail.
	_, badRes := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "upload_artifact", "arguments": map[string]any{"local_path": otherFile, "task_id": tk.ID}},
	})
	if _, isErr := decodeToolResult(t, badRes); !isErr {
		t.Fatalf("cross-conversation upload_artifact must be rejected")
	}

	// Once task finishes (done), historical conversation files MUST no longer be uploadable.
	if _, err := h.store.DeliverResult(tk.ID, config.RoleAntigravity, store.StatusDone, "done", nil, "", nil); err != nil {
		t.Fatal(err)
	}
	_, doneRes := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "upload_artifact", "arguments": map[string]any{"local_path": ownedFile, "task_id": tk.ID}},
	})
	if _, isErr := decodeToolResult(t, doneRes); !isErr {
		t.Fatalf("completed task upload_artifact must be rejected to prevent historical brain exfiltration")
	}
}

func TestConcurrentIdempotencyAndAuthHardening(t *testing.T) {
	h := newTestHarness(t)

	// 1. Concurrent CreateTask with same idempotency_key must all succeed with same ID.
	const workers = 10
	ids := make(chan string, workers)
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tk, _, err := h.store.CreateTask(store.CreateTaskInput{
				FromRole: config.RoleMuse, ToRole: config.RoleAntigravity,
				Kind: "general", Prompt: "concurrent", IdempotencyKey: "race-idem-1",
			})
			if err != nil {
				errs <- err
				return
			}
			ids <- tk.ID
		}()
	}
	wg.Wait()
	close(errs)
	close(ids)
	for err := range errs {
		t.Fatalf("concurrent idempotent CreateTask failed: %v", err)
	}
	var first string
	for id := range ids {
		if first == "" {
			first = id
		} else if id != first {
			t.Fatalf("concurrent idempotency produced distinct IDs: %s vs %s", first, id)
		}
	}

	// 2. Strict Origin rejects http://localhost on public HTTPS deployments.
	pubCfg := config.DefaultConfig()
	pubCfg.PublicURL = "https://mcp.example.com"
	pubGuard := auth.NewGuard(&pubCfg)
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Host = "mcp.example.com"
	req.Header.Set("Origin", "http://localhost:3000")
	if pubGuard.CheckOrigin(req) {
		t.Fatal("public HTTPS deployment must reject http://localhost Origin")
	}
	req.Header.Set("Origin", "https://mcp.example.com")
	if !pubGuard.CheckOrigin(req) {
		t.Fatal("public HTTPS deployment must allow its own Origin")
	}

	// 3. ClientIP picks rightmost X-Forwarded-For hop, ignoring spoofed leftmost IP.
	xffReq := httptest.NewRequest(http.MethodGet, "/", nil)
	xffReq.RemoteAddr = "127.0.0.1:4321"
	xffReq.Header.Set("X-Forwarded-For", "1.2.3.4, 203.0.113.9")
	if got := auth.ClientIP(xffReq); got != "203.0.113.9" {
		t.Fatalf("expected rightmost XFF IP 203.0.113.9, got %q", got)
	}

	// 4. ReloadTokens immediately invalidates revoked tokens.
	rawTok, rec, _ := config.GenerateToken(config.RoleMuse, "temp")
	pubGuard.ReloadTokens([]config.TokenRecord{rec})
	authReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	authReq.Header.Set("Authorization", "Bearer "+rawTok)
	if _, ok := pubGuard.Authenticate(authReq); !ok {
		t.Fatal("token should authenticate before revocation")
	}
	rec.Revoked = true
	pubGuard.ReloadTokens([]config.TokenRecord{rec})
	if _, ok := pubGuard.Authenticate(authReq); ok {
		t.Fatal("revoked token must fail immediately after ReloadTokens")
	}
	if !strings.Contains(auth.Redact("ses_1700000000_abcdef012345_0123456789abcdef0123456789abcdef"), "[REDACTED]") {
		t.Fatal("session ID should be redacted")
	}
}

func TestAuditSecurityAndPerformanceHardening(t *testing.T) {
	// 1. ValidateSigningSecret rejects example placeholder (37 chars) and weak secrets.
	for _, bad := range []string{
		"",
		"REPLACE_WITH_64_HEX_CHARS_OR_RUN_INIT",
		"0123456789abcdef0123456789abcdef",
		strings.Repeat("a", 64),
	} {
		if err := config.ValidateSigningSecret(bad); err == nil {
			t.Fatalf("ValidateSigningSecret must reject %q", bad)
		}
	}
	if err := config.ValidateSigningSecret(config.RandomHex(32)); err != nil {
		t.Fatalf("ValidateSigningSecret rejected valid 64-hex key: %v", err)
	}

	// 2. auth.Guard isolates token buckets from >4096 IP flood and groups IPv6 by /64.
	pubCfg := config.DefaultConfig()
	pubCfg.PublicURL = "https://mcp.example.com"
	g := auth.NewGuard(&pubCfg)
	if !g.AllowRate("tok_1", "strict", 1, 0.001) {
		t.Fatal("first token call should pass")
	}
	if g.AllowRate("tok_1", "strict", 1, 0.001) {
		t.Fatal("second token call should be rate limited")
	}
	for i := 0; i < 4500; i++ {
		g.AllowIPRate("198.51.100."+strings.TrimSpace(string(rune('0'+i%10)))+":"+string(rune(i)), "mcp_ip", 5, 5)
	}
	if g.AllowRate("tok_1", "strict", 1, 0.001) {
		t.Fatal("IP flood evicted authenticated token bucket!")
	}
	if !g.AllowIPRate("2001:db8:abcd:1234::1", "v6test", 1, 0.001) {
		t.Fatal("first IPv6 /64 call should pass")
	}
	if g.AllowIPRate("2001:db8:abcd:1234::9999", "v6test", 1, 0.001) {
		t.Fatal("different host in same IPv6 /64 bypassed rate limit")
	}
	// Spoofed X-Real-IP must be ignored under default x-forwarded-for proxy mode.
	spoofReq := httptest.NewRequest(http.MethodGet, "/", nil)
	spoofReq.RemoteAddr = "127.0.0.1:1234"
	spoofReq.Header.Set("X-Real-IP", "8.8.8.8")
	if got := g.ClientIP(spoofReq); got != "127.0.0.1" {
		t.Fatalf("spoofed X-Real-IP was trusted under default x-forwarded-for mode: %q", got)
	}

	h := newTestHarness(t)

	// 3. upload_artifact MUST reject empty task_id, nonexistent task_id, and disallowed extensions.
	otherDir := filepath.Join(h.cfg.AntigravityHome, "brain", "conv-secret")
	_ = os.MkdirAll(otherDir, 0o700)
	secretNote := filepath.Join(otherDir, "plan.md")
	_ = os.WriteFile(secretNote, []byte("# private plan"), 0o600)
	for i, tid := range []string{"", "tsk_nonexistent_123"} {
		_, res := h.callMCP(t, h.agyToken, "", "", map[string]any{
			"jsonrpc": "2.0", "id": 100 + i, "method": "tools/call",
			"params": map[string]any{"name": "upload_artifact", "arguments": map[string]any{"local_path": secretNote, "task_id": tid}},
		})
		if _, isErr := decodeToolResult(t, res); !isErr {
			t.Fatalf("upload_artifact MUST reject brain access with task_id=%q", tid)
		}
	}
	// Disallowed extension (.sh) forced as text/plain inside allowed dir must fail.
	tkScoped, _, _ := h.store.CreateTask(store.CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "ext test"})
	_ = h.store.SetAgyConversation(tkScoped.ID, "conv-secret")
	shFile := filepath.Join(otherDir, "deploy.sh")
	_ = os.WriteFile(shFile, []byte("#!/bin/sh\necho hi\n"), 0o600)
	_, shRes := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 105, "method": "tools/call",
		"params": map[string]any{"name": "upload_artifact", "arguments": map[string]any{"local_path": shFile, "task_id": tkScoped.ID, "mime_type": "text/plain"}},
	})
	if _, isErr := decodeToolResult(t, shRes); !isErr {
		t.Fatal("upload_artifact MUST reject .sh even when mime_type=text/plain is supplied")
	}

	// 4. HeartbeatTask must NEVER shorten a longer lease, and RequestInput must reset human_approved.
	claimed, err := h.store.ClaimNextQueuedTask(config.RoleAntigravity, "agy-bridge", 660)
	if err != nil || claimed == nil {
		t.Fatalf("ClaimNextQueuedTask failed: %v", err)
	}
	origExp := claimed.LeaseExpiresAt
	hb, err := h.store.HeartbeatTask(claimed.ID, config.RoleAntigravity, "still working", 180)
	if err != nil {
		t.Fatalf("HeartbeatTask failed: %v", err)
	}
	if hb.LeaseExpiresAt < origExp {
		t.Fatalf("HeartbeatTask shortened lease from %d to %d", origExp, hb.LeaseExpiresAt)
	}
	if _, err := h.store.RequestInput(claimed.ID, config.RoleAntigravity, "gate 1?", true); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.ApproveHumanTask(claimed.ID, true, "ok 1"); err != nil {
		t.Fatal(err)
	}
	ri2, err := h.store.RequestInput(claimed.ID, config.RoleAntigravity, "gate 2?", true)
	if err != nil {
		t.Fatal(err)
	}
	if ri2.HumanApproved != nil {
		t.Fatalf("RequestInput must clear stale human_approved, got %v", *ri2.HumanApproved)
	}

	// 5. Message artifacts are resolved in get_task and indexed in task_artifacts for peer access.
	artView, err := h.art.SaveBytes(config.RoleMuse, "", "note.txt", "text/plain", []byte("attached via message"))
	if err != nil {
		t.Fatal(err)
	}
	tkMsg, _, _ := h.store.CreateTask(store.CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "msg art test"})
	_, postOut := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 110, "method": "tools/call",
		"params": map[string]any{"name": "post_task_message", "arguments": map[string]any{"task_id": tkMsg.ID, "text": "here is file", "artifact_ids": []string{artView.ID}}},
	})
	if d, isErr := decodeToolResult(t, postOut); isErr {
		t.Fatalf("post_task_message failed: %v", d)
	}
	_, getOut := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 111, "method": "tools/call",
		"params": map[string]any{"name": "get_task", "arguments": map[string]any{"task_id": tkMsg.ID}},
	})
	getData, isErr := decodeToolResult(t, getOut)
	if isErr {
		t.Fatalf("get_task failed: %v", getData)
	}
	msgArts, _ := getData["message_artifacts"].([]any)
	if len(msgArts) != 1 {
		t.Fatalf("expected 1 resolved message_artifacts entry, got %v", getData["message_artifacts"])
	}
	// Peer (antigravity) must be able to access message-attached artifact via indexed task_artifacts.
	if err := h.art.ValidateAccess([]string{artView.ID}, config.RoleAntigravity); err != nil {
		t.Fatalf("antigravity should access message-attached artifact via task_artifacts: %v", err)
	}

	// 6. /healthz rejects POST with 405 and returns 200 on GET, and download includes CSP sandbox header.
	postHealth, err := http.Post(h.ts.URL+"/healthz", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	postHealth.Body.Close()
	if postHealth.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /healthz, got %d", postHealth.StatusCode)
	}
	dlResp, err := http.Get(artView.SignedURL)
	if err != nil {
		t.Fatal(err)
	}
	dlResp.Body.Close()
	if !strings.Contains(dlResp.Header.Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("missing CSP sandbox header on artifact download: %q", dlResp.Header.Get("Content-Security-Policy"))
	}

	// 7. Reaper must NOT delete a freshly finalized artifact whose temp file had an old mtime (>1h).
	initBody, _ := json.Marshal(map[string]any{"filename": "slow.txt", "mime_type": "text/plain", "total_size": 10})
	req, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/artifacts/uploads", bytes.NewReader(initBody))
	req.Header.Set("Authorization", "Bearer "+h.museToken)
	resp, _ := http.DefaultClient.Do(req)
	var initOut map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&initOut)
	resp.Body.Close()
	uplID := initOut["upload_id"].(string)
	uplURL := initOut["upload_url"].(string)
	req, _ = http.NewRequest(http.MethodPut, uplURL+"?offset=0", bytes.NewReader([]byte("0123456789")))
	req.Header.Set("Authorization", "Bearer "+h.museToken)
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	// Simulate 2-hour idle temp file before /complete.
	old := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(filepath.Join(h.cfg.ArtifactDir, "tmp", uplID+".part"), old, old)
	req, _ = http.NewRequest(http.MethodPost, uplURL+"/complete", nil)
	req.Header.Set("Authorization", "Bearer "+h.museToken)
	resp, _ = http.DefaultClient.Do(req)
	var doneView map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&doneView)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on slow complete, got %d %v", resp.StatusCode, doneView)
	}
	h.art.ReapOnce()
	checkResp, _ := http.Get(doneView["signed_url"].(string))
	checkResp.Body.Close()
	if checkResp.StatusCode != http.StatusOK {
		t.Fatalf("reaper deleted freshly finalized artifact, got status %d", checkResp.StatusCode)
	}

	// 8. Admin tools/list exposes required 'to' parameter on create_task.
	_, admTools := h.callMCP(t, h.admToken, "", "", map[string]any{"jsonrpc": "2.0", "id": 120, "method": "tools/list"})
	foundTo := false
	for _, item := range admTools["result"].(map[string]any)["tools"].([]any) {
		tm := item.(map[string]any)
		if tm["name"] == "create_task" {
			props := tm["inputSchema"].(map[string]any)["properties"].(map[string]any)
			if _, ok := props["to"]; ok {
				foundTo = true
			}
		}
	}
	if !foundTo {
		t.Fatal("admin create_task schema missing 'to' property")
	}
}

func TestRound2SecurityAndReliabilityFixes(t *testing.T) {
	h := newTestHarness(t)

	// 1. Host filesystem existence & symlink-target oracle closed in upload_artifact.
	tkRun, _, err := h.store.CreateTask(store.CreateTaskInput{
		FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "media_task", Prompt: "oracle test",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.ClaimNextQueuedTask(config.RoleAntigravity, "agy-bridge", 180); err != nil {
		t.Fatal(err)
	}
	if err := h.store.SetAgyConversation(tkRun.ID, "conv-oracle"); err != nil {
		t.Fatal(err)
	}
	convDir := filepath.Join(h.cfg.AntigravityHome, "brain", "conv-oracle")
	_ = os.MkdirAll(convDir, 0o700)
	outsideExist := filepath.Join(t.TempDir(), "exists.txt")
	_ = os.WriteFile(outsideExist, []byte("secret"), 0o600)
	outsideMissing := filepath.Join(t.TempDir(), "does-not-exist.txt")

	_, rExist := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 200, "method": "tools/call",
		"params": map[string]any{"name": "upload_artifact", "arguments": map[string]any{"local_path": outsideExist, "task_id": tkRun.ID}},
	})
	_, rMiss := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 201, "method": "tools/call",
		"params": map[string]any{"name": "upload_artifact", "arguments": map[string]any{"local_path": outsideMissing, "task_id": tkRun.ID}},
	})
	dExist, e1 := decodeToolResult(t, rExist)
	dMiss, e2 := decodeToolResult(t, rMiss)
	if !e1 || !e2 || dExist["error"] != dMiss["error"] {
		t.Fatalf("filesystem existence oracle leaked distinct errors: exist=%v miss=%v", dExist, dMiss)
	}

	symExist := filepath.Join(convDir, "sym1.txt")
	symMiss := filepath.Join(convDir, "sym2.txt")
	_ = os.Symlink(outsideExist, symExist)
	_ = os.Symlink(outsideMissing, symMiss)
	_, rSym1 := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 202, "method": "tools/call",
		"params": map[string]any{"name": "upload_artifact", "arguments": map[string]any{"local_path": symExist, "task_id": tkRun.ID}},
	})
	_, rSym2 := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 203, "method": "tools/call",
		"params": map[string]any{"name": "upload_artifact", "arguments": map[string]any{"local_path": symMiss, "task_id": tkRun.ID}},
	})
	ds1, se1 := decodeToolResult(t, rSym1)
	ds2, se2 := decodeToolResult(t, rSym2)
	if !se1 || !se2 || ds1["error"] != ds2["error"] {
		t.Fatalf("symlink target oracle leaked distinct errors: exist=%v miss=%v", ds1, ds2)
	}

	// 2. Cross-role parent_task_id RBAC: muse cannot attach to admin -> antigravity task.
	tAdm, _, err := h.store.CreateTask(store.CreateTaskInput{
		FromRole: config.RoleAdmin, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "admin private",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, badParent := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 204, "method": "tools/call",
		"params": map[string]any{"name": "create_task", "arguments": map[string]any{"kind": "general", "prompt": "child", "parent_task_id": tAdm.ID}},
	})
	if d, isErr := decodeToolResult(t, badParent); !isErr || !strings.Contains(fmt.Sprint(d["error"]), "not found") {
		t.Fatalf("muse must get not-found for admin parent_task_id, got err=%v data=%v", isErr, d)
	}

	// 3. Admin cannot attach nonexistent artifact_ids.
	_, badAdmArt := h.callMCP(t, h.admToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 205, "method": "tools/call",
		"params": map[string]any{
			"name":      "create_task",
			"arguments": map[string]any{"to": "antigravity", "kind": "general", "prompt": "bad art", "artifact_ids": []string{"art_does_not_exist"}},
		},
	})
	if _, isErr := decodeToolResult(t, badAdmArt); !isErr {
		t.Fatal("admin must not be allowed to attach nonexistent artifact_id")
	}

	// 4. Upfront validation of default project_key and default model when omitted.
	h.cfg.DefaultProjectKey = "unlisted_default"
	_, badDefProj := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 206, "method": "tools/call",
		"params": map[string]any{"name": "create_task", "arguments": map[string]any{"kind": "general", "prompt": "default proj"}},
	})
	if _, isErr := decodeToolResult(t, badDefProj); !isErr {
		t.Fatal("create_task must fail upfront when DefaultProjectKey is not allowlisted")
	}
	h.cfg.DefaultProjectKey = "demo"

	h.cfg.AllowedModels = []string{"flash"}
	_, badDefModel := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 207, "method": "tools/call",
		"params": map[string]any{"name": "create_task", "arguments": map[string]any{"kind": "general", "prompt": "default model"}},
	})
	if _, isErr := decodeToolResult(t, badDefModel); !isErr {
		t.Fatal("create_task must fail upfront when default model is excluded from AllowedModels")
	}
	h.cfg.AllowedModels = nil

	// 5. Media tool input bounds and validation.
	_, longTID := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 208, "method": "tools/call",
		"params": map[string]any{"name": "upload_artifact", "arguments": map[string]any{"local_path": "/tmp/a.png", "task_id": strings.Repeat("x", 200)}},
	})
	if _, isErr := decodeToolResult(t, longTID); !isErr {
		t.Fatal("upload_artifact must reject oversized task_id")
	}
	_, badRatio := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 209, "method": "tools/call",
		"params": map[string]any{"name": "agy_generate_image", "arguments": map[string]any{"prompt": "cat", "aspect_ratio": "16:9; rm -rf /"}},
	})
	if _, isErr := decodeToolResult(t, badRatio); !isErr {
		t.Fatal("agy_generate_image must reject invalid aspect_ratio")
	}

	// 6. Streaming disk quota on POST /artifacts: valid multipart near quota succeeds (no false 507),
	// and chunked Transfer-Encoding (ContentLength=-1) exceeding remaining quota returns 507 cleanly.
	h.cfg.MaxArtifactDiskBytes = 100
	var okBody bytes.Buffer
	mwOk := multipart.NewWriter(&okBody)
	pOk, _ := mwOk.CreateFormFile("file", "fit.txt")
	_, _ = pOk.Write(bytes.Repeat([]byte("a"), 90))
	_ = mwOk.WriteField("mime_type", "text/plain")
	mwOk.Close()
	reqOk, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/artifacts", &okBody)
	reqOk.Header.Set("Authorization", "Bearer "+h.museToken)
	reqOk.Header.Set("Content-Type", mwOk.FormDataContentType())
	respOk, err := http.DefaultClient.Do(reqOk)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(respOk.Body)
	respOk.Body.Close()
	if respOk.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for 90-byte file under 100-byte quota despite multipart overhead, got %d", respOk.StatusCode)
	}

	// Chunked upload (ContentLength == -1 via io.Pipe) trying to write 50 bytes when only 10 bytes remain -> 507.
	pr, pw := io.Pipe()
	mwChunk := multipart.NewWriter(pw)
	go func() {
		pf, _ := mwChunk.CreateFormFile("file", "over.txt")
		_, _ = pf.Write(bytes.Repeat([]byte("b"), 50))
		_ = mwChunk.WriteField("mime_type", "text/plain")
		_ = mwChunk.Close()
		_ = pw.Close()
	}()
	reqChunk, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/artifacts", pr)
	reqChunk.Header.Set("Authorization", "Bearer "+h.museToken)
	reqChunk.Header.Set("Content-Type", mwChunk.FormDataContentType())
	respChunk, err := http.DefaultClient.Do(reqChunk)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(respChunk.Body)
	respChunk.Body.Close()
	if respChunk.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 for chunked upload exceeding remaining quota, got %d", respChunk.StatusCode)
	}

	// 7. Fast 64-chunk burst + complete succeeds without 429, and oversized chunk returns 413 immediately.
	h.cfg.MaxArtifactDiskBytes = 10 << 20
	initBody, _ := json.Marshal(map[string]any{"filename": "burst.txt", "mime_type": "text/plain", "total_size": 640})
	reqInit, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/artifacts/uploads", bytes.NewReader(initBody))
	reqInit.Header.Set("Authorization", "Bearer "+h.museToken)
	respInit, err := http.DefaultClient.Do(reqInit)
	if err != nil {
		t.Fatal(err)
	}
	var initOut map[string]any
	_ = json.NewDecoder(respInit.Body).Decode(&initOut)
	respInit.Body.Close()
	uplURL := initOut["upload_url"].(string)

	// Oversized chunk (> remain) -> 413
	reqBig, _ := http.NewRequest(http.MethodPut, uplURL+"?offset=0", bytes.NewReader(bytes.Repeat([]byte("z"), 700)))
	reqBig.Header.Set("Authorization", "Bearer "+h.museToken)
	respBig, err := http.DefaultClient.Do(reqBig)
	if err != nil {
		t.Fatal(err)
	}
	respBig.Body.Close()
	if respBig.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for chunk exceeding remaining size, got %d", respBig.StatusCode)
	}

	chunkData := []byte("0123456789")
	for i := 0; i < 64; i++ {
		reqPart, _ := http.NewRequest(http.MethodPut, fmt.Sprintf("%s?offset=%d", uplURL, i*10), bytes.NewReader(chunkData))
		reqPart.Header.Set("Authorization", "Bearer "+h.museToken)
		rp, err := http.DefaultClient.Do(reqPart)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(rp.Body)
		rp.Body.Close()
		if rp.StatusCode != http.StatusOK {
			t.Fatalf("chunk %d failed with %d (burst rate limit too tight?)", i, rp.StatusCode)
		}
	}
	reqComp, _ := http.NewRequest(http.MethodPost, uplURL+"/complete", nil)
	reqComp.Header.Set("Authorization", "Bearer "+h.museToken)
	respComp, err := http.DefaultClient.Do(reqComp)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(respComp.Body)
	respComp.Body.Close()
	if respComp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on 64-chunk complete, got %d", respComp.StatusCode)
	}

	// 8. PRAGMA user_version is set to 6 so schema migrations do not re-run on every startup.
	rawDB, err := sql.Open("sqlite3", h.cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer rawDB.Close()
	var ver int
	if err := rawDB.QueryRow(`PRAGMA user_version`).Scan(&ver); err != nil || ver != 6 {
		t.Fatalf("expected PRAGMA user_version=6, got %d err=%v", ver, err)
	}

	// 9. Phase 1-3: CrossOriginProtection (Sec-Fetch-Site), LoadCredential=, and ephemeral task-scoped tokens.
	copCfg := config.DefaultConfig()
	copCfg.PublicURL = "https://mcp.example.com"
	copGuard := auth.NewGuard(&copCfg)
	csReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	csReq.Host = "mcp.example.com"
	csReq.Header.Set("Sec-Fetch-Site", "cross-site")
	csReq.Header.Set("Origin", "https://attacker.example.org")
	if copGuard.CheckOrigin(csReq) {
		t.Fatal("CrossOriginProtection must block Sec-Fetch-Site: cross-site from untrusted origin")
	}

	credDir := t.TempDir()
	credSecret := config.RandomHex(32)
	_ = os.WriteFile(filepath.Join(credDir, "signing_secret"), []byte(credSecret+"\n"), 0o600)
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)
	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	baseCfg := config.DefaultConfig()
	baseCfg.SigningSecret = config.RandomHex(32)
	_ = config.Save(cfgPath, &baseCfg)
	loadedCfg, err := config.Load(cfgPath)
	if err != nil || loadedCfg.SigningSecret != credSecret {
		t.Fatalf("LoadCredential signing_secret override failed: err=%v matched=%v", err, loadedCfg != nil && loadedCfg.SigningSecret == credSecret)
	}

	// Ephemeral task-scoped token can read/deliver ONLY its bound task and cannot list/create/access others.
	tOther, _, _ := h.store.CreateTask(store.CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "other"})
	ephemGuard := auth.NewGuard(h.cfg)
	ephemTok := ephemGuard.MintTaskToken(tkRun.ID, 5*time.Minute)
	if ephemTok == "" || !strings.Contains(auth.Redact("Bearer "+ephemTok), "[REDACTED]") {
		t.Fatalf("ephemeral token missing or not redacted: %q", ephemTok)
	}
	_, eList := h.callMCP(t, ephemTok, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 220, "method": "tools/call",
		"params": map[string]any{"name": "list_tasks", "arguments": map[string]any{}},
	})
	if _, isErr := decodeToolResult(t, eList); !isErr {
		t.Fatal("ephemeral task token must NOT call list_tasks")
	}
	_, eOther := h.callMCP(t, ephemTok, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 221, "method": "tools/call",
		"params": map[string]any{"name": "get_task", "arguments": map[string]any{"task_id": tOther.ID}},
	})
	if _, isErr := decodeToolResult(t, eOther); !isErr {
		t.Fatal("ephemeral task token must NOT read another task")
	}
	_, eOwn := h.callMCP(t, ephemTok, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 222, "method": "tools/call",
		"params": map[string]any{"name": "get_task", "arguments": map[string]any{"task_id": tkRun.ID}},
	})
	if d, isErr := decodeToolResult(t, eOwn); isErr {
		t.Fatalf("ephemeral task token should read its own task, got %v", d)
	}

	// Round-5: Scoped task token MUST NOT attach another task's artifact via post_task_message or deliver_result,
	// yet MUST be allowed to download an input artifact attached to its own task via task_artifacts.
	artOther, err := h.art.SaveBytes(config.RoleMuse, tOther.ID, "other.txt", "text/plain", []byte("other secret"))
	if err != nil {
		t.Fatal(err)
	}
	_, eExfilMsg := h.callMCP(t, ephemTok, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 223, "method": "tools/call",
		"params": map[string]any{"name": "post_task_message", "arguments": map[string]any{"task_id": tkRun.ID, "text": "x", "artifact_ids": []string{artOther.ID}}},
	})
	if _, isErr := decodeToolResult(t, eExfilMsg); !isErr {
		t.Fatal("scoped token must NOT attach another task's artifact via post_task_message")
	}
	_, eExfilDel := h.callMCP(t, ephemTok, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 224, "method": "tools/call",
		"params": map[string]any{"name": "deliver_result", "arguments": map[string]any{"task_id": tkRun.ID, "status": "done", "summary": "x", "artifact_ids": []string{artOther.ID}}},
	})
	if _, isErr := decodeToolResult(t, eExfilDel); !isErr {
		t.Fatal("scoped token must NOT exfiltrate another task's artifact via deliver_result")
	}
	artLinked, err := h.art.SaveBytes(config.RoleMuse, "", "linked-input.txt", "text/plain", []byte("input for own task"))
	if err != nil {
		t.Fatal(err)
	}
	tLinked, _, err := h.store.CreateTask(store.CreateTaskInput{
		FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "linked art",
		ArtifactIDs: []string{artLinked.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		cl, _ := h.store.ClaimNextQueuedTask(config.RoleAntigravity, "agy-bridge", 180)
		if cl == nil || cl.ID == tLinked.ID {
			break
		}
	}
	linkedTok := ephemGuard.MintTaskToken(tLinked.ID, 5*time.Minute)
	dlLinked, _ := http.NewRequest(http.MethodGet, h.ts.URL+"/artifacts/"+artLinked.ID, nil)
	dlLinked.Header.Set("Authorization", "Bearer "+linkedTok)
	dlLinkedResp, err := http.DefaultClient.Do(dlLinked)
	if err != nil {
		t.Fatal(err)
	}
	dlLinkedResp.Body.Close()
	if dlLinkedResp.StatusCode != http.StatusOK {
		t.Fatalf("scoped token should download input artifact linked via task_artifacts, got %d", dlLinkedResp.StatusCode)
	}

	// 10. Media task cannot be marked done without artifact_ids unless no_artifact=true is explicitly passed.
	mediaTask, _, err := h.store.CreateTask(store.CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "media_task", Prompt: "draw a dog"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = h.store.ClaimNextQueuedTask(config.RoleAntigravity, "agy-bridge", 180)
	_, resNoArt := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 230, "method": "tools/call",
		"params": map[string]any{"name": "deliver_result", "arguments": map[string]any{
			"task_id": mediaTask.ID, "status": "done", "summary": "forgot artifact",
		}},
	})
	if _, isErr := decodeToolResult(t, resNoArt); !isErr {
		t.Fatal("media_task done without artifact_ids must be rejected unless no_artifact=true")
	}
	_, resExplicit := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 231, "method": "tools/call",
		"params": map[string]any{"name": "deliver_result", "arguments": map[string]any{
			"task_id": mediaTask.ID, "status": "done", "summary": "intentionally text-only", "no_artifact": true,
		}},
	})
	if _, isErr := decodeToolResult(t, resExplicit); isErr {
		t.Fatal("media_task done with no_artifact=true should succeed")
	}

	// 11. /metrics is strictly admin-only (403 for muse, 200 for admin) and list_topics works for muse.
	reqM, _ := http.NewRequest(http.MethodGet, h.ts.URL+"/metrics", nil)
	reqM.Header.Set("Authorization", "Bearer "+h.museToken)
	respM, err := http.DefaultClient.Do(reqM)
	if err != nil {
		t.Fatal(err)
	}
	respM.Body.Close()
	if respM.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on /metrics for muse role, got %d", respM.StatusCode)
	}
	reqAdm, _ := http.NewRequest(http.MethodGet, h.ts.URL+"/metrics", nil)
	reqAdm.Header.Set("Authorization", "Bearer "+h.admToken)
	respAdm, err := http.DefaultClient.Do(reqAdm)
	if err != nil {
		t.Fatal(err)
	}
	respAdm.Body.Close()
	if respAdm.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /metrics for admin role, got %d", respAdm.StatusCode)
	}
	_, resTopics := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 232, "method": "tools/call",
		"params": map[string]any{"name": "list_topics", "arguments": map[string]any{"limit": 10}},
	})
	if _, isErr := decodeToolResult(t, resTopics); isErr {
		t.Fatal("list_topics should succeed for muse role")
	}

	// 12. Valid Mcp-Session-Id from initialize MUST work on subsequent tools/call (stateless SDK must not return 404 session not found).
	initResp, _ := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 233, "method": "initialize",
		"params": map[string]any{"protocolVersion": "2025-03-26", "clientInfo": map[string]any{"name": "agy-test", "version": "1.0"}},
	})
	agySID := initResp.Header.Get("Mcp-Session-Id")
	if agySID == "" {
		t.Fatal("expected Mcp-Session-Id from initialize")
	}
	toolResp, toolBody := h.callMCP(t, h.agyToken, agySID, "", map[string]any{
		"jsonrpc": "2.0", "id": 234, "method": "tools/call",
		"params": map[string]any{"name": "list_topics", "arguments": map[string]any{"limit": 5}},
	})
	if toolResp.StatusCode != http.StatusOK {
		t.Fatalf("tools/call with valid Mcp-Session-Id failed: HTTP %d body=%v", toolResp.StatusCode, toolBody)
	}
	if _, isErr := decodeToolResult(t, toolBody); isErr {
		t.Fatalf("tools/call with valid Mcp-Session-Id returned tool error: %v", toolBody)
	}

	// 13. Upgrade compat: legacy signing_key_id / previous_signing_key_id keys still load with DisallowUnknownFields.
	compatPath := filepath.Join(t.TempDir(), "compat.json")
	_ = os.WriteFile(compatPath, []byte(`{"public_url":"http://127.0.0.1:43100","signing_key_id":"k1","previous_signing_key_id":"k0"}`), 0o600)
	if _, err := config.LoadRaw(compatPath); err != nil {
		t.Fatalf("legacy signing_key_id config must load without error: %v", err)
	}

	// 14. Notification input guards: muse cannot enable notify_on_complete, and invalid origin_conversation_id is rejected.
	_, museNotif := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 235, "method": "tools/call",
		"params": map[string]any{"name": "create_task", "arguments": map[string]any{
			"kind": "general", "prompt": "hi", "notify_on_complete": true,
		}},
	})
	if _, isErr := decodeToolResult(t, museNotif); !isErr {
		t.Fatal("muse must not be allowed to set notify_on_complete=true")
	}
	_, badOrig := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 236, "method": "tools/call",
		"params": map[string]any{"name": "create_task", "arguments": map[string]any{
			"kind": "research", "prompt": "hi", "origin_conversation_id": "../evil",
		}},
	})
	if _, isErr := decodeToolResult(t, badOrig); !isErr {
		t.Fatal("invalid origin_conversation_id with path traversal must be rejected")
	}

	// 15. notify_on_complete defaults to false (never) when omitted and becomes always only when explicitly true.
	_, defNotif := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 237, "method": "tools/call",
		"params": map[string]any{"name": "create_task", "arguments": map[string]any{
			"kind": "research", "prompt": "default opt-in check",
		}},
	})
	defObj, isErr := decodeToolResult(t, defNotif)
	if isErr || defObj["notify_mode"] != store.NotifyModeNever {
		t.Fatalf("omitted notify_on_complete must default to never, got isErr=%v resp=%v", isErr, defObj)
	}
	_, onNotif := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 238, "method": "tools/call",
		"params": map[string]any{"name": "create_task", "arguments": map[string]any{
			"kind": "research", "prompt": "explicit notify check", "notify_on_complete": true,
		}},
	})
	onObj, isErr := decodeToolResult(t, onNotif)
	if isErr || onObj["notify_mode"] != store.NotifyModeAlways {
		t.Fatalf("explicit notify_on_complete=true must set always, got isErr=%v resp=%v", isErr, onObj)
	}
}
