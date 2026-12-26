package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"agy-muse-mcp/internal/config"
)

func TestHostCheckAndAuthFailIsolationAndTaskTokens(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.PublicURL = "https://mcp.example.com"
	cfg.SigningSecret = config.RandomHex(32)
	g := NewGuard(&cfg)

	// 1. CheckHost rejects unexpected Host headers while allowing PublicURL and loopback.
	badHost := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	badHost.Host = "evil.attacker.example"
	if g.CheckOrigin(badHost) {
		t.Fatal("CheckOrigin must reject untrusted Host header")
	}
	okHost := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	okHost.Host = "mcp.example.com"
	if !g.CheckOrigin(okHost) {
		t.Fatal("CheckOrigin must allow PublicURL Host header")
	}
	loopHost := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	loopHost.Host = "127.0.0.1:43100"
	if !g.CheckHost(loopHost) {
		t.Fatal("CheckHost must allow loopback Host header")
	}

	// 2. Normal IP flood (5000 distinct IPs) MUST NOT evict an attacker's auth-fail lockout.
	if !g.AllowAuthFailRate("203.0.113.55", 1, 0.001) {
		t.Fatal("first auth fail attempt should pass")
	}
	if g.AllowAuthFailRate("203.0.113.55", 1, 0.001) {
		t.Fatal("second auth fail attempt should be locked out")
	}
	for i := 0; i < 5000; i++ {
		g.AllowIPRate(fmt.Sprintf("198.51.%d.%d", i/256, i%256), "mcp_ip", 5, 5)
	}
	if g.AllowAuthFailRate("203.0.113.55", 1, 0.001) {
		t.Fatal("normal mcp_ip flood evicted auth-fail lockout")
	}

	// 3. MintTaskToken rejects dots / invalid characters and respects taskActiveFn revocation.
	if tok := g.MintTaskToken("tsk.bad.dot", 5*time.Minute); tok != "" {
		t.Fatalf("MintTaskToken must reject dotted task IDs, got %q", tok)
	}
	tok := g.MintTaskToken("tsk_valid123", 5*time.Minute)
	if tok == "" {
		t.Fatal("expected valid ephemeral task token")
	}
	active := true
	g.SetTaskActiveChecker(func(id string) bool { return active && id == "tsk_valid123" })
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	p, ok := g.Authenticate(req)
	if !ok || p.ScopedTaskID != "tsk_valid123" {
		t.Fatalf("expected active ephemeral token to authenticate, got ok=%v p=%+v", ok, p)
	}
	active = false
	if _, ok := g.Authenticate(req); ok {
		t.Fatal("ephemeral token must be rejected immediately after task leaves running")
	}
}
