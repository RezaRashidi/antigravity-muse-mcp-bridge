// Package auth provides constant-time Bearer auth, Origin validation, rate limiting, and redaction.
package auth

import (
	"crypto/subtle"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"agy-muse-mcp/internal/config"
)

// Principal identifies an authenticated caller.
type Principal struct {
	TokenID string
	Role    string
	Label   string
}

// Guard authenticates requests, checks Origin, and enforces per-token rate limits.
type Guard struct {
	mu              sync.RWMutex
	tokens          []config.TokenRecord
	allowedOrigins  map[string]bool
	buckets         map[string]*tokenBucket
	waitConcurrency map[string]int
}

type tokenBucket struct {
	tokens   float64
	max      float64
	refillPS float64
	last     time.Time
}

// NewGuard initializes a Guard from config.
func NewGuard(cfg *config.Config) *Guard {
	origins := map[string]bool{}
	if u, err := url.Parse(cfg.PublicURL); err == nil && u.Scheme != "" && u.Host != "" {
		origins[strings.ToLower(u.Scheme+"://"+u.Host)] = true
	}
	return &Guard{
		tokens:          append([]config.TokenRecord(nil), cfg.Tokens...),
		allowedOrigins:  origins,
		buckets:         map[string]*tokenBucket{},
		waitConcurrency: map[string]int{},
	}
}

// ReloadTokens swaps the active token list safely.
func (g *Guard) ReloadTokens(tokens []config.TokenRecord) {
	g.mu.Lock()
	g.tokens = append([]config.TokenRecord(nil), tokens...)
	g.mu.Unlock()
}

// Authenticate validates the Authorization: Bearer <token> header in constant time.
func (g *Guard) Authenticate(r *http.Request) (Principal, bool) {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(hdr) < 8 || !strings.EqualFold(hdr[:7], "Bearer ") {
		return Principal{}, false
	}
	raw := strings.TrimSpace(hdr[7:])
	if raw == "" {
		return Principal{}, false
	}
	gotHash := []byte(config.HashToken(raw))

	g.mu.RLock()
	defer g.mu.RUnlock()
	var matched *config.TokenRecord
	for i := range g.tokens {
		rec := &g.tokens[i]
		if rec.Revoked || rec.SHA256Hash == "" {
			continue
		}
		wantHash := []byte(strings.ToLower(strings.TrimSpace(rec.SHA256Hash)))
		if len(wantHash) == len(gotHash) && subtle.ConstantTimeCompare(gotHash, wantHash) == 1 {
			matched = rec
		}
	}
	if matched == nil {
		return Principal{}, false
	}
	return Principal{
		TokenID: matched.ID,
		Role:    matched.Role,
		Label:   matched.Label,
	}, true
}

// CheckOrigin enforces MCP Streamable HTTP Origin validation to block DNS rebinding.
// Non-browser MCP clients typically omit Origin, which is allowed.
func (g *Guard) CheckOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	norm := strings.ToLower(u.Scheme + "://" + u.Host)
	g.mu.RLock()
	ok := g.allowedOrigins[norm]
	g.mu.RUnlock()
	if ok {
		return true
	}
	host := strings.ToLower(u.Hostname())
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

// AllowRate checks a named per-token bucket (maxBurst tokens, refillPerMin rate).
func (g *Guard) AllowRate(tokenID, scope string, maxBurst float64, refillPerMin float64) bool {
	key := tokenID + ":" + scope
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	b, ok := g.buckets[key]
	if !ok {
		b = &tokenBucket{tokens: maxBurst, max: maxBurst, refillPS: refillPerMin / 60.0, last: now}
		g.buckets[key] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens = min(b.max, b.tokens+elapsed*b.refillPS)
		b.last = now
	}
	if len(g.buckets) > 512 {
		for k, v := range g.buckets {
			if now.Sub(v.last) > 30*time.Minute {
				delete(g.buckets, k)
			}
		}
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// AcquireWaitSlot limits concurrent wait_for_task long-polls per token.
func (g *Guard) AcquireWaitSlot(tokenID string, maxConcurrent int) (func(), bool) {
	if maxConcurrent <= 0 {
		maxConcurrent = 3
	}
	g.mu.Lock()
	cur := g.waitConcurrency[tokenID]
	if cur >= maxConcurrent {
		g.mu.Unlock()
		return nil, false
	}
	g.waitConcurrency[tokenID] = cur + 1
	g.mu.Unlock()

	released := false
	return func() {
		g.mu.Lock()
		if !released {
			released = true
			if g.waitConcurrency[tokenID] > 0 {
				g.waitConcurrency[tokenID]--
			}
		}
		g.mu.Unlock()
	}, true
}

// ClientIP extracts the client IP honoring X-Real-IP from loopback reverse proxy.
func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if parsed := net.ParseIP(xri); parsed != nil {
				return parsed.String()
			}
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			first := xff
			if cut, _, ok := strings.Cut(xff, ","); ok {
				first = cut
			}
			if parsed := net.ParseIP(strings.TrimSpace(first)); parsed != nil {
				return parsed.String()
			}
		}
	}
	return host
}

var reSecretPattern = regexp.MustCompile(`(?i)(Bearer\s+[A-Za-z0-9._~+/=-]{8,}|am_(?:mus|ant|adm)_[0-9a-f]{8,}|x-antigravity-csrf-token[:=]\s*[^\s,;]+|sig=[0-9a-f]{16,}|AIza[0-9A-Za-z_-]{20,}|sk-[0-9A-Za-z_-]{16,})`)

// Redact strips Bearer tokens and API keys from log strings.
func Redact(s string) string {
	return reSecretPattern.ReplaceAllString(s, "[REDACTED]")
}
