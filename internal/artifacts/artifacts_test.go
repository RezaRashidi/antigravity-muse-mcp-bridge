package artifacts

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

func TestMIMEHardeningReaperConfinementAndScopedUploadSession(t *testing.T) {
	// 1. Invalid ADTS sampling-frequency index (0x0F) must be rejected.
	badADTS := []byte{0xFF, 0xF1, 0x3C, 0x40, 0x00, 0xDF, 0xFC}
	if isValidADTS(badADTS) {
		t.Fatal("isValidADTS must reject reserved sampling frequency index 0x0F")
	}
	// 2. Invalid UTF-8 bytes disguised as text/plain must be rejected.
	if _, _, ok := normalizeAllowedMIME("text/plain", []byte{0xC3, 0x28, 'h', 'i'}); ok {
		t.Fatal("invalid UTF-8 must be rejected for text/plain")
	}

	// 3. removeManagedFile refuses paths outside ArtifactDir/<sub>.
	dir := t.TempDir()
	cfgVal := config.DefaultConfig()
	cfg := &cfgVal
	cfg.DBPath = filepath.Join(dir, "state.db")
	cfg.ArtifactDir = filepath.Join(dir, "artifacts")
	cfg.SigningSecret = config.RandomHex(32)
	cfg.MinFreeDiskBytes = 1024
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	guard := auth.NewGuard(cfg)
	mgr, err := NewManager(cfg, st, guard)
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(dir, "keep.txt")
	_ = os.WriteFile(outside, []byte("keep"), 0o600)
	if err := mgr.removeManagedFile("files", outside); err == nil {
		t.Fatal("removeManagedFile must refuse path outside ArtifactDir/files")
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal("outside file must not be deleted")
	}

	// 4. Scoped task token for taskA cannot access or complete upload session owned by taskB.
	tkA, _, _ := st.CreateTask(store.CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "A"})
	tkB, _, _ := st.CreateTask(store.CreateTaskInput{FromRole: config.RoleMuse, ToRole: config.RoleAntigravity, Kind: "general", Prompt: "B"})
	_, _ = st.ClaimNextQueuedTask(config.RoleAntigravity, "agy-bridge", 180)
	_, _ = st.ClaimNextQueuedTask(config.RoleAntigravity, "agy-bridge", 180)
	guard.SetTaskActiveChecker(func(id string) bool { return id == tkA.ID || id == tkB.ID })

	mux := http.NewServeMux()
	mgr.RegisterRoutes(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()
	cfg.PublicURL = ts.URL

	tokA := guard.MintTaskToken(tkA.ID, 5*time.Minute)
	tokB := guard.MintTaskToken(tkB.ID, 5*time.Minute)
	initBody, _ := json.Marshal(map[string]any{"filename": "b.txt", "mime_type": "text/plain", "total_size": 5, "task_id": tkB.ID})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/artifacts/uploads", bytes.NewReader(initBody))
	req.Header.Set("Authorization", "Bearer "+tokB)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 init for taskB, got %d %v", resp.StatusCode, out)
	}
	uplURL := out["upload_url"].(string)

	// Task A token attempts HEAD, PUT, and /complete on Task B's upload session -> all MUST return 403.
	for _, tc := range []struct {
		method string
		url    string
		body   []byte
	}{
		{http.MethodHead, uplURL, nil},
		{http.MethodPut, uplURL + "?offset=0", []byte("hello")},
		{http.MethodPost, uplURL + "/complete", nil},
	} {
		r2, _ := http.NewRequest(tc.method, tc.url, bytes.NewReader(tc.body))
		r2.Header.Set("Authorization", "Bearer "+tokA)
		res2, err := http.DefaultClient.Do(r2)
		if err != nil {
			t.Fatal(err)
		}
		res2.Body.Close()
		if res2.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 for cross-task %s %s, got %d", tc.method, tc.url, res2.StatusCode)
		}
	}

	// 5. SaveFromDaemonFile must refuse brain/ paths when DaemonMediaDir is unset.
	brainFile := filepath.Join(dir, "brain", "other-conv", "pic.png")
	_ = os.MkdirAll(filepath.Dir(brainFile), 0o700)
	_ = os.WriteFile(brainFile, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, 0o600)
	cfg.AntigravityHome = dir
	cfg.DaemonMediaDir = ""
	if _, err := mgr.SaveFromDaemonFile(config.RoleMuse, brainFile, "pic.png", "image/png"); err == nil {
		t.Fatal("SaveFromDaemonFile must refuse antigravity/brain paths")
	}

	// 6. earlyChunk0Allowed rejects tiny HTML/script trick chunk 0, while allowing plain text.
	if earlyChunk0Allowed("text/plain", []byte("<script>alert(1)")) {
		t.Fatal("earlyChunk0Allowed must reject HTML/script chunk 0")
	}
	if !earlyChunk0Allowed("text/plain", []byte("0123456789")) {
		t.Fatal("earlyChunk0Allowed must allow normal short text chunk 0")
	}

	// 7. Hardlink (Nlink > 1) inside allowed directory must be rejected on Unix and Windows.
	allowedDir := filepath.Join(dir, "uploads")
	_ = os.MkdirAll(allowedDir, 0o700)
	cfg.AllowedUploadDirs = []string{allowedDir}
	orig := filepath.Join(dir, "orig.txt")
	linked := filepath.Join(allowedDir, "linked.txt")
	_ = os.WriteFile(orig, []byte("secret"), 0o600)
	if err := os.Link(orig, linked); err == nil {
		if _, err := mgr.SaveFromFile(config.RoleAdmin, "", linked, "linked.txt", "text/plain"); err == nil {
			t.Fatal("SaveFromFile must reject hardlinked files (Nlink > 1)")
		}
	}

	// 8. Early chunk-0 binary magic rejection catches 40-byte fake PNG and 40-byte fake AAC / whitespace JSON immediately.
	if earlyChunk0Allowed("image/png", bytes.Repeat([]byte("A"), 40)) {
		t.Fatal("earlyChunk0Allowed must reject 40-byte fake PNG")
	}
	if earlyChunk0Allowed("audio/aac", bytes.Repeat([]byte("A"), 40)) {
		t.Fatal("earlyChunk0Allowed must reject 40-byte fake AAC")
	}
	if earlyChunk0Allowed("application/json", bytes.Repeat([]byte(" "), 40)) {
		t.Fatal("earlyChunk0Allowed must reject 40-byte whitespace-only JSON")
	}
	if earlyChunk0Allowed("application/json", []byte(" ")) {
		t.Fatal("earlyChunk0Allowed must reject 1-byte whitespace-only JSON")
	}

	// 9. Expired signed URLs without Authorization header MUST NOT trigger global IP auth lockout.
	for i := 0; i < 20; i++ {
		resExp, err := http.Get(ts.URL + "/artifacts/art_expired000?exp=1&sig=deadbeef")
		if err != nil {
			t.Fatal(err)
		}
		resExp.Body.Close()
		if resExp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expired signed URL should return 401 without IP lockout, got %d on iter %d", resExp.StatusCode, i)
		}
	}
	if guard.IsAuthBlocked("127.0.0.1") {
		t.Fatal("expired signed URLs without Authorization must not lock out IP")
	}

	// 9b. Valid-HMAC stale/superseded amt.* token retries on /artifacts MUST return 401 without locking out loopback IP.
	guard.SetTaskRunGenChecker(func(taskID string) (int, bool) { return 2, true })
	staleTok := guard.MintTaskTokenWithGen("tsk_stale999", 1, time.Minute)
	for i := 0; i < 20; i++ {
		rStale, _ := http.NewRequest(http.MethodPost, ts.URL+"/artifacts", nil)
		rStale.Header.Set("Authorization", "Bearer "+staleTok)
		resStale, err := http.DefaultClient.Do(rStale)
		if err != nil {
			t.Fatal(err)
		}
		resStale.Body.Close()
		if resStale.StatusCode != http.StatusUnauthorized {
			t.Fatalf("stale amt.* token on /artifacts should return 401 without IP lockout, got %d on iter %d", resStale.StatusCode, i)
		}
	}
	if guard.IsAuthBlocked("127.0.0.1") {
		t.Fatal("stale valid-HMAC amt.* token on /artifacts must not lock out IP")
	}

	// 10. Auth-fail lockout on /artifacts rejects even valid token after repeated invalid Bearer guesses.
	for i := 0; i < 17; i++ {
		rBad, _ := http.NewRequest(http.MethodPost, ts.URL+"/artifacts", nil)
		rBad.Header.Set("Authorization", "Bearer bad_guess")
		resBad, err := http.DefaultClient.Do(rBad)
		if err != nil {
			t.Fatal(err)
		}
		resBad.Body.Close()
	}
	rLock, _ := http.NewRequest(http.MethodPost, ts.URL+"/artifacts", nil)
	rLock.Header.Set("Authorization", "Bearer "+tokA)
	resLock, err := http.DefaultClient.Do(rLock)
	if err != nil {
		t.Fatal(err)
	}
	resLock.Body.Close()
	if resLock.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on /artifacts while IP locked out, got %d", resLock.StatusCode)
	}
}
