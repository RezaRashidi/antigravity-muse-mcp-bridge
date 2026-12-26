package mcp

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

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

	resp, _ := h.callMCP(t, h.museToken, "", "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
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
