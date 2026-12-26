package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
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
	loopHost.RemoteAddr = "127.0.0.1:54321"
	loopHost.Host = "127.0.0.1:43100"
	if !g.CheckHost(loopHost) {
		t.Fatal("CheckHost must allow unproxied loopback Host header")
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
	g.InvalidateTaskCache("tsk_valid123")
	if _, ok := g.Authenticate(req); ok {
		t.Fatal("ephemeral token must be rejected immediately after task leaves running")
	}

	// 4. HKDF domain separation, key rotation, proxied loopback rejection, strict rightmost XFF, and JSON redaction.
	sigA := g.SignDomain(DomainArtifact, "artifact:art_1:9999999999", 0)
	if g.VerifyDomain(DomainSession, "artifact:art_1:9999999999", sigA, 0) {
		t.Fatal("HKDF domains must not share signing keys")
	}
	oldSecret := cfg.SigningSecret
	cfg.SigningSecret = config.RandomHex(32)
	cfg.PreviousSigningSecret = oldSecret
	g.ReloadPolicy(&cfg)
	if !g.VerifyDomain(DomainArtifact, "artifact:art_1:9999999999", sigA, 0) {
		t.Fatal("rotation must accept signatures from PreviousSigningSecret")
	}

	proxiedLoop := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	proxiedLoop.RemoteAddr = "127.0.0.1:4321"
	proxiedLoop.Host = "127.0.0.1:43100"
	proxiedLoop.Header.Set("X-Forwarded-For", "1.2.3.4")
	if g.CheckHost(proxiedLoop) {
		t.Fatal("proxied request with Host=127.0.0.1 must be rejected on public deployment")
	}

	badXFF := httptest.NewRequest(http.MethodGet, "/", nil)
	badXFF.RemoteAddr = "127.0.0.1:4321"
	badXFF.Header.Set("X-Forwarded-For", "8.8.8.8, not-an-ip")
	if got := g.ClientIP(badXFF); got != "127.0.0.1" {
		t.Fatalf("malformed rightmost XFF must NOT walk left to spoofed IP, got %q", got)
	}

	rawAgy, recAgy, _ := config.GenerateToken(config.RoleAntigravity, "agy")
	cfg.Tokens = []config.TokenRecord{recAgy}
	cfg.RequireEphemeralTaskTokens = true
	g.ReloadPolicy(&cfg)
	staticAgyReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	staticAgyReq.Header.Set("Authorization", "Bearer "+rawAgy)
	if _, ok := g.Authenticate(staticAgyReq); ok {
		t.Fatal("static antigravity token must be rejected when RequireEphemeralTaskTokens=true")
	}

	if got := Redact(`{"csrfToken":"supersecret123"}`); got != `{[REDACTED]}` {
		t.Fatalf("JSON csrfToken was not redacted: %q", got)
	}

	// 5. IsAuthBlocked activates immediately after lockout; concurrent allowLRU enforces exact burst.
	if !g.IsAuthBlocked("203.0.113.55") {
		t.Fatal("locked-out IP must report IsAuthBlocked=true")
	}
	var passed atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if g.AllowIPRate("198.51.100.77", "race", 3, 0.001) {
				passed.Add(1)
			}
		}()
	}
	wg.Wait()
	if passed.Load() > 3 {
		t.Fatalf("concurrent allowLRU burst race allowed %d requests (expected <= 3)", passed.Load())
	}

	// 6. Generation-bound amt.* token rejects superseded run_gen and reports staleValidSig=true (no loopback self-DoS).
	curGen := 1
	g.SetTaskRunGenChecker(func(id string) (int, bool) { return curGen, id == "tsk_gen1" })
	genTok := g.MintTaskTokenWithGen("tsk_gen1", 1, 5*time.Minute)
	genReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	genReq.Header.Set("Authorization", "Bearer "+genTok)
	if _, ok, _ := g.AuthenticateDetailed(genReq); !ok {
		t.Fatal("gen=1 token should authenticate while task is on gen=1")
	}
	curGen = 2
	g.InvalidateTaskCache("tsk_gen1")
	if _, ok, staleValid := g.AuthenticateDetailed(genReq); ok || !staleValid {
		t.Fatalf("superseded gen=1 token must fail with staleValidSig=true, got ok=%v staleValid=%v", ok, staleValid)
	}

	// 7. Loopback PublicURL defaults trusted_proxy_header to "none" so X-Forwarded-For cannot be spoofed.
	loopCfg := config.DefaultConfig()
	loopCfg.PublicURL = "http://127.0.0.1:43100"
	loopCfg.TrustedProxyHeader = ""
	loopCfg.ApplyDefaults()
	loopGuard := NewGuard(&loopCfg)
	xffReq := httptest.NewRequest(http.MethodGet, "/", nil)
	xffReq.RemoteAddr = "127.0.0.1:5555"
	xffReq.Header.Set("X-Forwarded-For", "8.8.8.8")
	if got := loopGuard.ClientIP(xffReq); got != "127.0.0.1" {
		t.Fatalf("loopback PublicURL must not trust X-Forwarded-For by default, got %q", got)
	}
}
