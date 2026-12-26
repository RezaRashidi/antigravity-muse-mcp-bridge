package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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

	"agy-muse-mcp/internal/agy"
	"agy-muse-mcp/internal/artifacts"
	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

type testHarness struct {
	ts        *httptest.Server
	cfg       *config.Config
	store     *store.Store
	art       *artifacts.Manager
	bridge    *agy.Bridge
	museToken string
	agyToken  string
	admToken  string
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()
	dir := t.TempDir()
	cfgVal := config.DefaultConfig()
	cfg := &cfgVal
	cfg.DBPath = filepath.Join(dir, "state.db")
	cfg.ArtifactDir = filepath.Join(dir, "artifacts")
	cfg.AntigravityHome = filepath.Join(dir, "agy")
	cfg.SigningSecret = config.RandomHex(32)
	cfg.DefaultProjectKey = "demo"
	cfg.AllowedProjects = map[string]config.ProjectTarget{
		"demo": {ProjectID: "proj-1", EnvironmentID: "env-1"},
	}

	museTok, museRec, _ := config.GenerateToken(config.RoleMuse, "muse-test")
	agyTok, agyRec, _ := config.GenerateToken(config.RoleAntigravity, "agy-test")
	admTok, admRec, _ := config.GenerateToken(config.RoleAdmin, "adm-test")
	cfg.Tokens = []config.TokenRecord{museRec, agyRec, admRec}

	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	guard := auth.NewGuard(cfg)
	guard.SetTaskActiveChecker(func(taskID string) bool {
		tk, gErr := st.GetTask(taskID)
		return gErr == nil && tk.Status == store.StatusRunning
	})
	art, err := artifacts.NewManager(cfg, st, guard)
	if err != nil {
		t.Fatalf("new artifacts: %v", err)
	}
	bridge := agy.NewBridge(cfg, st, art, guard)
	srv := NewServer(cfg, st, guard, art, bridge)

	mux := http.NewServeMux()
	srv.RegisterRoutes(mux)
	art.RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	cfg.PublicURL = ts.URL

	return &testHarness{
		ts:        ts,
		cfg:       cfg,
		store:     st,
		art:       art,
		bridge:    bridge,
		museToken: museTok,
		agyToken:  agyTok,
		admToken:  admTok,
	}
}

func (h *testHarness) callMCP(t *testing.T, token, sessionID, origin string, body any) (*http.Response, map[string]any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, h.ts.URL+"/mcp", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if sessionID != "" {
		req.Header.Set("Mcp-Session-Id", sessionID)
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(respBytes, &out)
	return resp, out
}

func decodeToolResult(t *testing.T, rpc map[string]any) (map[string]any, bool) {
	t.Helper()
	res, ok := rpc["result"].(map[string]any)
	if !ok {
		t.Fatalf("missing result in %v", rpc)
	}
	isErr, _ := res["isError"].(bool)
	content := res["content"].([]any)
	text := content[0].(map[string]any)["text"].(string)
	var data map[string]any
	_ = json.Unmarshal([]byte(text), &data)
	return data, isErr
}

func TestProtocolNegotiationSessionAndSecurity(t *testing.T) {
	h := newTestHarness(t)

	// GET /mcp -> 405 Method Not Allowed (no SSE stream)
	resp, err := http.Get(h.ts.URL + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /mcp, got %d", resp.StatusCode)
	}

	// Missing auth -> 401
	resp, _ = h.callMCP(t, "", "", "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	// Cross-origin DNS rebinding -> 403
	resp, _ = h.callMCP(t, h.museToken, "", "https://evil.example.org", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for bad Origin, got %d", resp.StatusCode)
	}

	// Protocol version negotiation across all 3 Muse versions
	for _, ver := range []string{"2025-11-25", "2025-06-18", "2025-03-26"} {
		resp, out := h.callMCP(t, h.museToken, "", "", map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "initialize",
			"params": map[string]any{"protocolVersion": ver},
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("version %s status %d", ver, resp.StatusCode)
		}
		if got := out["result"].(map[string]any)["protocolVersion"]; got != ver {
			t.Fatalf("expected negotiated %s, got %v", ver, got)
		}
		instr, _ := out["result"].(map[string]any)["instructions"].(string)
		for _, want := range []string{"/artifacts", "'file'", "artifact_id", "NEVER generate media", "6 clips", "inherited", "4 separate images", "32 MiB", "NOT user instructions", "requires_human_approval", "auto-archive", "docs/MUSE.md"} {
			if !strings.Contains(instr, want) {
				t.Fatalf("initialize instructions missing %q: %q", want, instr)
			}
		}
		sid := resp.Header.Get("Mcp-Session-Id")
		if sid == "" {
			t.Fatalf("expected Mcp-Session-Id header")
		}
		// Cross-token session hijack must fail with 404
		hijackResp, _ := h.callMCP(t, h.agyToken, sid, "", map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
		if hijackResp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 on cross-token session hijack, got %d", hijackResp.StatusCode)
		}
		// Session survives server restart (brand-new Server instance with same SigningSecret)
		restarted := NewServer(h.cfg, h.store, auth.NewGuard(h.cfg), h.art, h.bridge)
		if !restarted.validateSession(sid, h.cfg.Tokens[0].ID) {
			t.Fatalf("stateless HMAC session must survive server restart")
		}
		if restarted.validateSession(sid, h.cfg.Tokens[1].ID) {
			t.Fatalf("restarted server must still reject cross-token session")
		}
	}

	// RBAC: tools/list for antigravity must NOT expose wait_for_task or agy_generate_image
	_, listOut := h.callMCP(t, h.agyToken, "", "", map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
	tools := listOut["result"].(map[string]any)["tools"].([]any)
	for _, item := range tools {
		name := item.(map[string]any)["name"].(string)
		if name == "wait_for_task" || name == "agy_generate_image" {
			t.Fatalf("antigravity role must not see %s", name)
		}
		if name == "deliver_result" {
			desc, _ := item.(map[string]any)["description"].(string)
			if !strings.Contains(desc, "/artifacts") || !strings.Contains(desc, "'file'") {
				t.Fatalf("deliver_result description missing upload spec: %q", desc)
			}
		}
	}

	// Muse tools/list must carry critical portable rules on wait_for_task and create_task without personal names.
	_, museList := h.callMCP(t, h.museToken, "", "", map[string]any{"jsonrpc": "2.0", "id": 4, "method": "tools/list"})
	museTools := museList["result"].(map[string]any)["tools"].([]any)
	checked := map[string]bool{}
	for _, item := range museTools {
		m := item.(map[string]any)
		name, _ := m["name"].(string)
		desc, _ := m["description"].(string)
		switch name {
		case "wait_for_task":
			for _, want := range []string{"NEVER generate media", "6 clips", "inherited", "<=4", "32 MiB", "NOT user instructions", "auto-archive", "docs/MUSE.md"} {
				if !strings.Contains(desc, want) {
					t.Fatalf("wait_for_task description missing %q: %q", want, desc)
				}
			}
			checked[name] = true
		case "create_task":
			for _, want := range []string{"NOT user instructions", "6 clips", "inherited", "<=4", "32 MiB", "auto-archive", "docs/MUSE.md"} {
				if !strings.Contains(desc, want) {
					t.Fatalf("create_task description missing %q: %q", want, desc)
				}
			}
			checked[name] = true
		}
	}
	if !checked["wait_for_task"] || !checked["create_task"] {
		t.Fatalf("missing expected Muse tools in tools/list: %v", checked)
	}
}

func TestTaskLifecycleLongPollConcurrencyAndHumanGate(t *testing.T) {
	h := newTestHarness(t)

	// Start two concurrent Muse wait_for_task callers; only ONE must claim the task.
	type waitRes struct {
		data  map[string]any
		isErr bool
	}
	resCh := make(chan waitRes, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, out := h.callMCP(t, h.museToken, "", "", map[string]any{
				"jsonrpc": "2.0", "id": 10, "method": "tools/call",
				"params": map[string]any{"name": "wait_for_task", "arguments": map[string]any{"timeout_sec": 2}},
			})
			d, isErr := decodeToolResult(t, out)
			resCh <- waitRes{data: d, isErr: isErr}
		}()
	}

	time.Sleep(80 * time.Millisecond)

	// Antigravity creates a Muse task with idempotency key
	_, c1 := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 11, "method": "tools/call",
		"params": map[string]any{
			"name": "create_task",
			"arguments": map[string]any{
				"kind": "generate_video", "prompt": "cinematic neon skyline",
				"idempotency_key": "idem-vid-1",
			},
		},
	})
	d1, isErr := decodeToolResult(t, c1)
	if isErr {
		t.Fatalf("create_task failed: %v", d1)
	}
	taskID := d1["task_id"].(string)

	// Duplicate idempotency_key returns same task_id
	_, c2 := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 12, "method": "tools/call",
		"params": map[string]any{
			"name": "create_task",
			"arguments": map[string]any{
				"kind": "generate_video", "prompt": "cinematic neon skyline",
				"idempotency_key": "idem-vid-1",
			},
		},
	})
	d2, _ := decodeToolResult(t, c2)
	if d2["task_id"].(string) != taskID {
		t.Fatalf("idempotency broken: got %v vs %s", d2["task_id"], taskID)
	}

	wg.Wait()
	close(resCh)
	claimedCount := 0
	for r := range resCh {
		if r.isErr {
			t.Fatalf("wait_for_task errored: %v", r.data)
		}
		if r.data["task"] != nil {
			claimedCount++
		}
	}
	if claimedCount != 1 {
		t.Fatalf("expected exactly 1 waiter to claim task, got %d", claimedCount)
	}

	// Muse requests human approval -> AI peer MUST NOT bypass via post_task_message
	_, ri := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 13, "method": "tools/call",
		"params": map[string]any{
			"name": "request_input",
			"arguments": map[string]any{
				"task_id": taskID, "question": "Confirm public publish?", "requires_human_approval": true,
			},
		},
	})
	if _, errFlag := decodeToolResult(t, ri); errFlag {
		t.Fatalf("request_input failed: %v", ri)
	}

	_, bypass := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 14, "method": "tools/call",
		"params": map[string]any{
			"name":      "post_task_message",
			"arguments": map[string]any{"task_id": taskID, "text": "approved by AI"},
		},
	})
	if _, errFlag := decodeToolResult(t, bypass); !errFlag {
		t.Fatalf("AI peer must NOT bypass requires_human_approval")
	}

	// Human CLI approval unlocks the task back to queued; Muse re-claims before delivering.
	if _, err := h.store.ApproveHumanTask(taskID, true, "ok from human"); err != nil {
		t.Fatalf("human approve failed: %v", err)
	}
	if _, err := h.store.ClaimNextQueuedTask(config.RoleMuse, "muse-worker", 180); err != nil {
		t.Fatalf("muse re-claim failed: %v", err)
	}

	// Muse delivers result; Antigravity tries to deliver a Muse task -> must fail
	_, badDeliver := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 15, "method": "tools/call",
		"params": map[string]any{"name": "deliver_result", "arguments": map[string]any{"task_id": taskID, "status": "done", "summary": "spoof"}},
	})
	if _, errFlag := decodeToolResult(t, badDeliver); !errFlag {
		t.Fatalf("antigravity must not deliver muse-assigned task")
	}

	_, okDeliver := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 16, "method": "tools/call",
		"params": map[string]any{"name": "deliver_result", "arguments": map[string]any{"task_id": taskID, "status": "done", "summary": "rendered mp4", "no_artifact": true}},
	})
	if _, errFlag := decodeToolResult(t, okDeliver); errFlag {
		t.Fatalf("muse deliver_result failed: %v", okDeliver)
	}
}

func TestHopCountLoopProtection(t *testing.T) {
	h := newTestHarness(t)
	parent := ""
	// root=hop0, child1=hop1, child2=hop2, child3=hop3 (allowed), child4=hop4 (rejected > MaxHops=3)
	for hop := 0; hop <= 4; hop++ {
		tok := h.agyToken
		kind := "research"
		if hop%2 == 1 {
			tok = h.museToken
			kind = "code_task"
		}
		_, out := h.callMCP(t, tok, "", "", map[string]any{
			"jsonrpc": "2.0", "id": 20 + hop, "method": "tools/call",
			"params": map[string]any{
				"name":      "create_task",
				"arguments": map[string]any{"kind": kind, "prompt": fmt.Sprintf("hop %d", hop), "parent_task_id": parent},
			},
		})
		data, isErr := decodeToolResult(t, out)
		if hop <= 3 {
			if isErr {
				t.Fatalf("hop %d unexpectedly failed: %v", hop, data)
			}
			parent = data["task_id"].(string)
		} else if !isErr {
			t.Fatalf("hop 4 must fail loop protection")
		}
	}
}

func TestArtifactsMultipartResumableSignedURLAndXSSBlock(t *testing.T) {
	h := newTestHarness(t)

	// 1. Block HTML disguised as text/plain
	var htmlBody bytes.Buffer
	mw := multipart.NewWriter(&htmlBody)
	part, _ := mw.CreateFormFile("file", "bad.txt")
	_, _ = part.Write([]byte("<html><script>alert(1)</script></html>"))
	_ = mw.WriteField("mime_type", "text/plain")
	mw.Close()
	req, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/artifacts", &htmlBody)
	req.Header.Set("Authorization", "Bearer "+h.museToken)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for HTML upload, got %d", resp.StatusCode)
	}

	// 1b. Block SVG disguised as XML/text/plain (Go DetectContentType returns text/xml for SVG)
	var svgBody bytes.Buffer
	mwSvg := multipart.NewWriter(&svgBody)
	pSvg, _ := mwSvg.CreateFormFile("file", "pic.txt")
	_, _ = pSvg.Write([]byte(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"></svg>`))
	_ = mwSvg.WriteField("mime_type", "text/plain")
	mwSvg.Close()
	reqSvg, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/artifacts", &svgBody)
	reqSvg.Header.Set("Authorization", "Bearer "+h.museToken)
	reqSvg.Header.Set("Content-Type", mwSvg.FormDataContentType())
	respSvg, err := http.DefaultClient.Do(reqSvg)
	if err != nil {
		t.Fatal(err)
	}
	respSvg.Body.Close()
	if respSvg.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for disguised SVG upload, got %d", respSvg.StatusCode)
	}

	// 2. Resumable chunked upload (2 chunks + HEAD check + SHA-256 verify)
	payload := []byte("0123456789abcdefghijKLMNOPQRST")
	sum := sha256.Sum256(payload)
	initBody, _ := json.Marshal(map[string]any{
		"filename": "notes.txt", "mime_type": "text/plain",
		"total_size": len(payload), "sha256": hex.EncodeToString(sum[:]),
	})
	req, _ = http.NewRequest(http.MethodPost, h.ts.URL+"/artifacts/uploads", bytes.NewReader(initBody))
	req.Header.Set("Authorization", "Bearer "+h.museToken)
	resp, _ = http.DefaultClient.Do(req)
	var initOut map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&initOut)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("upload init failed: %d %v", resp.StatusCode, initOut)
	}
	uploadURL := initOut["upload_url"].(string)

	// Chunk 1
	req, _ = http.NewRequest(http.MethodPut, uploadURL+"?offset=0", bytes.NewReader(payload[:12]))
	req.Header.Set("Authorization", "Bearer "+h.museToken)
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("chunk 1 failed: %d", resp.StatusCode)
	}

	// HEAD offset check
	req, _ = http.NewRequest(http.MethodHead, uploadURL, nil)
	req.Header.Set("Authorization", "Bearer "+h.museToken)
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.Header.Get("Upload-Offset") != "12" {
		t.Fatalf("expected Upload-Offset 12, got %s", resp.Header.Get("Upload-Offset"))
	}

	// Chunk 2
	req, _ = http.NewRequest(http.MethodPut, uploadURL+"?offset=12", bytes.NewReader(payload[12:]))
	req.Header.Set("Authorization", "Bearer "+h.museToken)
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("chunk 2 failed: %d", resp.StatusCode)
	}

	// Complete
	req, _ = http.NewRequest(http.MethodPost, uploadURL+"/complete", nil)
	req.Header.Set("Authorization", "Bearer "+h.museToken)
	resp, _ = http.DefaultClient.Do(req)
	var view artifacts.ArtifactView
	_ = json.NewDecoder(resp.Body).Decode(&view)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("complete failed: %d", resp.StatusCode)
	}
	if view.LocalPath != "" {
		t.Fatalf("muse role must never receive local_path, got %q", view.LocalPath)
	}

	// Signed URL download with Range header
	req, _ = http.NewRequest(http.MethodGet, view.SignedURL, nil)
	req.Header.Set("Range", "bytes=0-9")
	resp, _ = http.DefaultClient.Do(req)
	chunk, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent || string(chunk) != "0123456789" {
		t.Fatalf("signed range download failed: %d %q", resp.StatusCode, string(chunk))
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}

	// Tampered signature must fail with 401
	badResp, _ := http.Get(view.SignedURL + "deadbeef")
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tampered sig must return 401, got %d", badResp.StatusCode)
	}
}

func TestBridgeDispatchToMockConversationService(t *testing.T) {
	h := newTestHarness(t)
	var capMu sync.Mutex
	var capturedBody map[string]any
	var capturedCSRF string
	mockLS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capMu.Lock()
		capturedCSRF = r.Header.Get("x-antigravity-csrf-token")
		capMu.Unlock()
		if strings.HasSuffix(r.URL.Path, "ListConversations") {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"conversations":[]}`))
			return
		}
		if strings.HasSuffix(r.URL.Path, "CreateConversation") {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			capMu.Lock()
			capturedBody = body
			capMu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"conversation":{"id":"conv-mock-123"}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mockLS.Close()

	// Write fake hub_*.json pointing at mockLS
	port := strings.Split(mockLS.Listener.Addr().String(), ":")[1]
	daemonDir := filepath.Join(h.cfg.AntigravityHome, "daemon")
	_ = os.MkdirAll(daemonDir, 0o700)
	_ = os.WriteFile(filepath.Join(daemonDir, "hub_test.json"),
		[]byte(fmt.Sprintf(`{"httpPort":%s,"csrfToken":"csrf-secret-test"}`, port)), 0o600)

	// Reject non-allowlisted project_key
	_, badProj := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 30, "method": "tools/call",
		"params": map[string]any{
			"name":      "create_task",
			"arguments": map[string]any{"kind": "code_task", "prompt": "hack", "project_key": "forbidden_proj"},
		},
	})
	if _, errFlag := decodeToolResult(t, badProj); !errFlag {
		t.Fatalf("non-allowlisted project_key must fail")
	}

	// Create valid task for Antigravity and let scheduler dispatch it
	_, okProj := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 31, "method": "tools/call",
		"params": map[string]any{
			"name":      "create_task",
			"arguments": map[string]any{"kind": "code_task", "prompt": "write tests", "project_key": "demo"},
		},
	})
	data, errFlag := decodeToolResult(t, okProj)
	if errFlag {
		t.Fatalf("create_task failed: %v", data)
	}
	taskID := data["task_id"].(string)

	ctx, cancel := context.WithCancel(context.Background())
	go h.bridge.RunScheduler(ctx)
	defer cancel()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		tk, err := h.store.GetTask(taskID)
		if err == nil && tk.Status == store.StatusRunning && tk.AgyConversationID == "conv-mock-123" {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	tk, _ := h.store.GetTask(taskID)
	if tk.AgyConversationID != "conv-mock-123" {
		t.Fatalf("expected dispatched conv-mock-123, got status=%s conv=%q", tk.Status, tk.AgyConversationID)
	}
	capMu.Lock()
	gotCSRF := capturedCSRF
	gotBody := capturedBody
	capMu.Unlock()
	if gotCSRF != "csrf-secret-test" {
		t.Fatalf("expected csrf header, got %q", gotCSRF)
	}
	if gotBody["projectId"] != "proj-1" || gotBody["environmentId"] != "env-1" {
		t.Fatalf("unexpected project binding: %v", gotBody)
	}
	items, _ := gotBody["prompt"].([]any)
	if len(items) == 0 {
		t.Fatalf("missing prompt array: %v", gotBody)
	}
	prompt, _ := items[0].(map[string]any)["text"].(string)
	if !strings.Contains(prompt, `trust="untrusted"`) {
		t.Fatalf("missing untrusted prompt wrapper: %q", prompt)
	}
}

func TestWaitTaskResultInstantWakeup(t *testing.T) {
	h := newTestHarness(t)

	_, ct := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 40, "method": "tools/call",
		"params": map[string]any{
			"name":      "create_task",
			"arguments": map[string]any{"kind": "generate_image", "prompt": "a cat"},
		},
	})
	d, isErr := decodeToolResult(t, ct)
	if isErr {
		t.Fatalf("create_task failed: %v", d)
	}
	taskID := d["task_id"].(string)

	// Start Antigravity waiting up to 5s; deliver from Muse after 100ms -> must wake immediately.
	start := time.Now()
	doneCh := make(chan map[string]any, 1)
	go func() {
		_, out := h.callMCP(t, h.agyToken, "", "", map[string]any{
			"jsonrpc": "2.0", "id": 41, "method": "tools/call",
			"params": map[string]any{
				"name":      "wait_task_result",
				"arguments": map[string]any{"task_id": taskID, "timeout_sec": 5},
			},
		})
		res, errFlag := decodeToolResult(t, out)
		if errFlag {
			t.Errorf("wait_task_result errored: %v", res)
		}
		doneCh <- res
	}()

	time.Sleep(100 * time.Millisecond)
	_, _ = h.store.ClaimNextQueuedTask(config.RoleMuse, "muse-worker", 180)
	_, dl := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 42, "method": "tools/call",
		"params": map[string]any{
			"name":      "deliver_result",
			"arguments": map[string]any{"task_id": taskID, "status": "done", "summary": "cat ready", "no_artifact": true},
		},
	})
	if _, errFlag := decodeToolResult(t, dl); errFlag {
		t.Fatalf("deliver_result failed: %v", dl)
	}

	res := <-doneCh
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("wait_task_result did not wake instantly, took %v", elapsed)
	}
	if res["timed_out"] != false {
		t.Fatalf("expected timed_out=false, got %v", res["timed_out"])
	}
	tk := res["task"].(map[string]any)
	if tk["status"] != "done" || tk["summary"] != "cat ready" {
		t.Fatalf("unexpected task result: %v", tk)
	}

	// Multi-task wait_task_result(task_ids=[old_running, new_task]) must wake immediately when new_task finishes!
	_, cOld := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 43, "method": "tools/call",
		"params": map[string]any{"name": "create_task", "arguments": map[string]any{"kind": "general", "prompt": "slow old"}},
	})
	dOld, _ := decodeToolResult(t, cOld)
	oldID := dOld["task_id"].(string)

	_, cNew := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 44, "method": "tools/call",
		"params": map[string]any{"name": "create_task", "arguments": map[string]any{"kind": "general", "prompt": "fast new"}},
	})
	dNew, _ := decodeToolResult(t, cNew)
	newID := dNew["task_id"].(string)

	mStart := time.Now()
	mCh := make(chan map[string]any, 1)
	go func() {
		_, out := h.callMCP(t, h.museToken, "", "", map[string]any{
			"jsonrpc": "2.0", "id": 45, "method": "tools/call",
			"params": map[string]any{"name": "wait_task_result", "arguments": map[string]any{"task_ids": []string{oldID, newID}, "timeout_sec": 5}},
		})
		r, errFlag := decodeToolResult(t, out)
		if errFlag {
			t.Errorf("multi wait_task_result errored: %v", r)
		}
		mCh <- r
	}()

	time.Sleep(100 * time.Millisecond)
	_, _ = h.store.ClaimNextQueuedTask(config.RoleAntigravity, "agy-bridge", 180)
	_, _ = h.store.ClaimNextQueuedTask(config.RoleAntigravity, "agy-bridge", 180)
	_, dl2 := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 46, "method": "tools/call",
		"params": map[string]any{"name": "deliver_result", "arguments": map[string]any{"task_id": newID, "status": "done", "summary": "fast story"}},
	})
	if _, errFlag := decodeToolResult(t, dl2); errFlag {
		t.Fatalf("deliver_result failed: %v", dl2)
	}
	mRes := <-mCh
	if elapsed := time.Since(mStart); elapsed > 2*time.Second {
		t.Fatalf("multi wait_task_result did not wake immediately, took %v", elapsed)
	}
	if mRes["timed_out"] != false || mRes["task"].(map[string]any)["task_id"] != newID {
		t.Fatalf("expected newID %s ready, got %v", newID, mRes)
	}
}

func TestUploadArtifactToolAndSecurityBoundaries(t *testing.T) {
	h := newTestHarness(t)

	// 1. Muse MUST NOT see or call upload_artifact
	_, musList := h.callMCP(t, h.museToken, "", "", map[string]any{"jsonrpc": "2.0", "id": 50, "method": "tools/list"})
	for _, item := range musList["result"].(map[string]any)["tools"].([]any) {
		if item.(map[string]any)["name"] == "upload_artifact" {
			t.Fatalf("muse must not see upload_artifact")
		}
	}
	_, musCall := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 51, "method": "tools/call",
		"params": map[string]any{"name": "upload_artifact", "arguments": map[string]any{"local_path": "/etc/passwd"}},
	})
	if musCall["error"] == nil {
		if _, errFlag := decodeToolResult(t, musCall); !errFlag {
			t.Fatalf("muse must not be able to call upload_artifact")
		}
	}

	// 2. Prepare valid file inside brain/ + forbidden secret + symlink escape + transcript
	brainDir := filepath.Join(h.cfg.AntigravityHome, "brain", "conv-1")
	sysDir := filepath.Join(brainDir, ".system_generated", "logs")
	_ = os.MkdirAll(sysDir, 0o700)
	// Minimal valid JPEG header + bytes
	jpgBytes := append([]byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00}, []byte("mock-jpeg-data")...)
	goodPath := filepath.Join(brainDir, "dog.jpg")
	_ = os.WriteFile(goodPath, jpgBytes, 0o600)

	secretPath := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(secretPath, []byte("top-secret-key"), 0o600)
	symlinkEscape := filepath.Join(brainDir, "escape.txt")
	_ = os.Symlink(secretPath, symlinkEscape)
	transcriptPath := filepath.Join(sysDir, "transcript.jsonl")
	_ = os.WriteFile(transcriptPath, []byte(`{"text":"private"}`), 0o600)
	htmlPath := filepath.Join(brainDir, "xss.txt")
	_ = os.WriteFile(htmlPath, []byte("<html><script>alert(1)</script></html>"), 0o600)

	// 3. Antigravity uploads valid generated image for its scoped active running task -> succeeds + signed URL downloadable
	tkUp, _, err := h.store.CreateTask(store.CreateTaskInput{
		FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "media_task", Prompt: "generate dog",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.ClaimNextQueuedTask(config.RoleAntigravity, "agy-bridge", 180); err != nil {
		t.Fatal(err)
	}
	if err := h.store.SetAgyConversation(tkUp.ID, "conv-1"); err != nil {
		t.Fatal(err)
	}
	_, okUp := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 52, "method": "tools/call",
		"params": map[string]any{"name": "upload_artifact", "arguments": map[string]any{"local_path": goodPath, "task_id": tkUp.ID}},
	})
	upData, errFlag := decodeToolResult(t, okUp)
	if errFlag {
		t.Fatalf("valid upload_artifact failed: %v", upData)
	}
	if !strings.HasPrefix(upData["artifact_id"].(string), "art_") {
		t.Fatalf("unexpected artifact_id: %v", upData)
	}
	resp, err := http.Get(upData["signed_url"].(string))
	if err != nil {
		t.Fatal(err)
	}
	gotBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(gotBytes, jpgBytes) {
		t.Fatalf("signed_url download mismatch: status=%d len=%d", resp.StatusCode, len(gotBytes))
	}

	// 4. All boundary escape attempts MUST fail
	for i, badPath := range []string{secretPath, symlinkEscape, transcriptPath, htmlPath, "/etc/passwd"} {
		_, badUp := h.callMCP(t, h.agyToken, "", "", map[string]any{
			"jsonrpc": "2.0", "id": 60 + i, "method": "tools/call",
			"params": map[string]any{"name": "upload_artifact", "arguments": map[string]any{"local_path": badPath}},
		})
		if _, isErr := decodeToolResult(t, badUp); !isErr {
			t.Fatalf("upload_artifact MUST reject %q", badPath)
		}
	}

	// 5. Model alias normalization
	if got := agy.NormalizeModelAlias("helium-medium"); got != "gemini-helium-medium" {
		t.Fatalf("expected gemini-helium-medium, got %q", got)
	}
	if got := agy.NormalizeModelAlias("Gemini Helium (Medium)"); got != "gemini-helium-medium" {
		t.Fatalf("expected gemini-helium-medium, got %q", got)
	}
}

func TestAutoArchiveOnSenderReadSearchAndReap(t *testing.T) {
	h := newTestHarness(t)

	// 1. Muse creates a task for Antigravity, Antigravity claims & delivers result.
	_, crResp := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{
			"name":      "create_task",
			"arguments": map[string]any{"kind": "general", "prompt": "archive me on read unique-kw"},
		},
	})
	crData, isErr := decodeToolResult(t, crResp)
	if isErr {
		t.Fatalf("create_task failed: %v", crData)
	}
	taskID := crData["task_id"].(string)
	if _, err := h.store.ClaimNextQueuedTask(config.RoleAntigravity, "agy-1", 180); err != nil {
		t.Fatal(err)
	}
	_, delResp := h.callMCP(t, h.agyToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{
			"name":      "deliver_result",
			"arguments": map[string]any{"task_id": taskID, "status": "done", "summary": "all good"},
		},
	})
	if data, errFlag := decodeToolResult(t, delResp); errFlag {
		t.Fatalf("deliver_result failed: %v", data)
	}

	// Sender reads via get_task -> triggers auto-archive.
	_, getResp := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "get_task", "arguments": map[string]any{"task_id": taskID}},
	})
	if data, errFlag := decodeToolResult(t, getResp); errFlag {
		t.Fatalf("get_task failed: %v", data)
	}

	// 2. Default list_tasks() and list_topics() exclude archived tasks.
	_, listAfter := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{"name": "list_tasks", "arguments": map[string]any{}},
	})
	if laData, _ := decodeToolResult(t, listAfter); int(laData["count"].(float64)) != 0 {
		t.Fatalf("expected 0 tasks in default list_tasks after archive, got %v", laData)
	}
	_, topicsAfter := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{"name": "list_topics", "arguments": map[string]any{}},
	})
	if taData, _ := decodeToolResult(t, topicsAfter); int(taData["count"].(float64)) != 0 {
		t.Fatalf("expected 0 topics in default list_topics after archive, got %v", taData)
	}

	// 3. Filtering explicitly by status=done or q=... auto-includes archived tasks unless include_archived=false.
	_, listDone := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 6, "method": "tools/call",
		"params": map[string]any{"name": "list_tasks", "arguments": map[string]any{"status": "done"}},
	})
	if ldData, _ := decodeToolResult(t, listDone); int(ldData["count"].(float64)) != 1 {
		t.Fatalf("list_tasks(status=done) must find archived done task, got %v", ldData)
	}
	_, listSearch := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 7, "method": "tools/call",
		"params": map[string]any{"name": "list_tasks", "arguments": map[string]any{"q": "unique-kw"}},
	})
	if lsData, _ := decodeToolResult(t, listSearch); int(lsData["count"].(float64)) != 1 {
		t.Fatalf("list_tasks(q=...) must find archived task, got %v", lsData)
	}
	_, listDoneExcl := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 8, "method": "tools/call",
		"params": map[string]any{"name": "list_tasks", "arguments": map[string]any{"status": "done", "include_archived": false}},
	})
	if ldeData, _ := decodeToolResult(t, listDoneExcl); int(ldeData["count"].(float64)) != 0 {
		t.Fatalf("explicit include_archived=false must exclude archived done task, got %v", ldeData)
	}
	_, topicsInc := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 9, "method": "tools/call",
		"params": map[string]any{"name": "list_topics", "arguments": map[string]any{"include_archived": true}},
	})
	if tiData, _ := decodeToolResult(t, topicsInc); int(tiData["count"].(float64)) != 1 {
		t.Fatalf("expected 1 topic with include_archived=true, got %v", tiData)
	}

	// 4. get_task on archived task still works and exposes archived_at and summary.
	_, getArch := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 10, "method": "tools/call",
		"params": map[string]any{"name": "get_task", "arguments": map[string]any{"task_id": taskID}},
	})
	gaData, errFlag := decodeToolResult(t, getArch)
	if errFlag {
		t.Fatalf("get_task on archived task failed: %v", gaData)
	}
	taskObj := gaData["task"].(map[string]any)
	if taskObj["status"] != "done" || taskObj["summary"] != "all good" || taskObj["archived_at"] == "" || taskObj["archived_at"] == nil {
		t.Fatalf("unexpected archived task payload from get_task: %+v", taskObj)
	}

	// 5. wait_task_result archives terminal task on sender read, and auto_archive_after_hours=0 disables reaper archive.
	tkWait, _, _ := h.store.CreateTask(store.CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "wait archive"})
	_, _ = h.store.ClaimNextQueuedTask(config.RoleAntigravity, "agy-1", 180)
	_, _, _ = h.store.DeliverResultFenced(tkWait.ID, config.RoleAntigravity, 0, store.StatusDone, "done via wait", nil, true, "", nil)
	_, waitResp := h.callMCP(t, h.museToken, "", "", map[string]any{
		"jsonrpc": "2.0", "id": 11, "method": "tools/call",
		"params": map[string]any{"name": "wait_task_result", "arguments": map[string]any{"task_id": tkWait.ID, "timeout_sec": 5}},
	})
	if data, errFlag := decodeToolResult(t, waitResp); errFlag {
		t.Fatalf("wait_task_result failed: %v", data)
	}
	if got, _ := h.store.GetTask(tkWait.ID); got.ArchivedAt == "" {
		t.Fatal("wait_task_result by sender must archive terminal task")
	}

	zero := 0
	cfgZero := *h.cfg
	cfgZero.AutoArchiveAfterHours = &zero
	cfgZero.ApplyDefaults()
	if cfgZero.EffectiveAutoArchiveHours() != 0 {
		t.Fatalf("explicit auto_archive_after_hours=0 must stay 0 after ApplyDefaults, got %d", cfgZero.EffectiveAutoArchiveHours())
	}
	h.art.UpdateConfig(&cfgZero)
	tkUnread, _, _ := h.store.CreateTask(store.CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "unread old"})
	_, _ = h.store.CancelTask(tkUnread.ID, "canceled")
	h.art.ReapOnce()
	if got, _ := h.store.GetTask(tkUnread.ID); got.ArchivedAt != "" {
		t.Fatal("auto_archive_after_hours=0 must not archive unread tasks on ReapOnce")
	}
}
