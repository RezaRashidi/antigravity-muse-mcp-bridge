// Package auth provides constant-time Bearer auth, Origin validation, rate limiting, and redaction.
package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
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

type hashedToken struct {
	id    string
	role  string
	label string
	hash  [32]byte
}

// Guard authenticates requests, checks Origin, and enforces per-token and per-IP rate limits.
type Guard struct {
	allowedOrigins map[string]bool
	allowLoopback  bool

	tokenMu sync.RWMutex
	tokens  []hashedToken

	bucketMu sync.Mutex
	buckets  map[string]*tokenBucket

	waitMu          sync.Mutex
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
	allowLoopback := false
	if u, err := url.Parse(cfg.PublicURL); err == nil && u.Scheme != "" && u.Host != "" {
		origins[strings.ToLower(u.Scheme+"://"+u.Host)] = true
		host := strings.ToLower(u.Hostname())
		allowLoopback = host == "127.0.0.1" || host == "localhost" || host == "::1"
	}
	return &Guard{
		allowedOrigins:  origins,
		allowLoopback:   allowLoopback,
		tokens:          compileTokens(cfg.Tokens),
		buckets:         map[string]*tokenBucket{},
		waitConcurrency: map[string]int{},
	}
}

func compileTokens(records []config.TokenRecord) []hashedToken {
	out := make([]hashedToken, 0, len(records))
	for _, rec := range records {
		if rec.Revoked || rec.SHA256Hash == "" {
			continue
		}
		rawHex := strings.ToLower(strings.TrimSpace(rec.SHA256Hash))
		b, err := hex.DecodeString(rawHex)
		if err != nil || len(b) != sha256.Size {
			continue
		}
		var h [32]byte
		copy(h[:], b)
		out = append(out, hashedToken{
			id:    rec.ID,
			role:  rec.Role,
			label: rec.Label,
			hash:  h,
		})
	}
	return out
}

// ReloadTokens swaps the active token list safely without blocking rate limiting or waits.
func (g *Guard) ReloadTokens(tokens []config.TokenRecord) {
	compiled := compileTokens(tokens)
	g.tokenMu.Lock()
	g.tokens = compiled
	g.tokenMu.Unlock()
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
	gotHash := sha256.Sum256([]byte(raw))

	g.tokenMu.RLock()
	defer g.tokenMu.RUnlock()
	var matched *hashedToken
	for i := range g.tokens {
		rec := &g.tokens[i]
		if subtle.ConstantTimeCompare(gotHash[:], rec.hash[:]) == 1 {
			matched = rec
		}
	}
	if matched == nil {
		return Principal{}, false
	}
	return Principal{
		TokenID: matched.id,
		Role:    matched.role,
		Label:   matched.label,
	}, true
}

// CheckOrigin enforces MCP Streamable HTTP Origin validation to block DNS rebinding.
// Non-browser MCP clients typically omit Origin, which is allowed.
// Loopback origins are only accepted when PublicURL itself is loopback.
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
	if g.allowedOrigins[norm] {
		return true
	}
	if g.allowLoopback {
		host := strings.ToLower(u.Hostname())
		return host == "127.0.0.1" || host == "localhost" || host == "::1"
	}
	return false
}

// AllowRate checks a named per-token bucket (maxBurst tokens, refillPerMin rate).
func (g *Guard) AllowRate(tokenID, scope string, maxBurst float64, refillPerMin float64) bool {
	return g.allowBucket("tok:"+tokenID+":"+scope, maxBurst, refillPerMin)
}

// AllowIPRate checks a named per-IP bucket for unauthenticated or download endpoints.
func (g *Guard) AllowIPRate(ip, scope string, maxBurst float64, refillPerMin float64) bool {
	return g.allowBucket("ip:"+ip+":"+scope, maxBurst, refillPerMin)
}

func (g *Guard) allowBucket(key string, maxBurst float64, refillPerMin float64) bool {
	now := time.Now()
	g.bucketMu.Lock()
	defer g.bucketMu.Unlock()
	b, ok := g.buckets[key]
	if !ok {
		if len(g.buckets) > 1024 {
			for k, v := range g.buckets {
				if now.Sub(v.last) > 15*time.Minute {
					delete(g.buckets, k)
				}
			}
		}
		if len(g.buckets) >= 4096 {
			// Hard cap to prevent unauthenticated IP-flood memory exhaustion.
			evicted := 0
			for k := range g.buckets {
				delete(g.buckets, k)
				evicted++
				if evicted >= 512 {
					break
				}
			}
		}
		b = &tokenBucket{tokens: maxBurst, max: maxBurst, refillPS: refillPerMin / 60.0, last: now}
		g.buckets[key] = b
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens = min(b.max, b.tokens+elapsed*b.refillPS)
		b.last = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// AcquireWaitSlot limits concurrent wait_for_task / wait_task_result long-polls per token.
func (g *Guard) AcquireWaitSlot(tokenID string, maxConcurrent int) (func(), bool) {
	if maxConcurrent <= 0 {
		maxConcurrent = 3
	}
	g.waitMu.Lock()
	cur := g.waitConcurrency[tokenID]
	if cur >= maxConcurrent {
		g.waitMu.Unlock()
		return nil, false
	}
	g.waitConcurrency[tokenID] = cur + 1
	g.waitMu.Unlock()

	released := false
	return func() {
		g.waitMu.Lock()
		if !released {
			released = true
			if g.waitConcurrency[tokenID] > 1 {
				g.waitConcurrency[tokenID]--
			} else {
				delete(g.waitConcurrency, tokenID)
			}
		}
		g.waitMu.Unlock()
	}, true
}

// ClientIP extracts the client IP honoring X-Real-IP or the rightmost X-Forwarded-For hop
// only when the direct peer is a trusted loopback reverse proxy.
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
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				if parsed := net.ParseIP(strings.TrimSpace(parts[i])); parsed != nil {
					return parsed.String()
				}
			}
		}
	}
	return host
}

var reSecretPattern = regexp.MustCompile(`(?i)(Bearer\s+[A-Za-z0-9._~+/=-]{8,}|am_(?:mus|ant|adm)_[0-9a-f]{8,}|ses_[0-9]+_[0-9a-f]+_[0-9a-f]{16,}|x-antigravity-csrf-token[:=]\s*[^\s,;]+|sig=[0-9a-f]{16,}|AIza[0-9A-Za-z_-]{20,}|sk-[0-9A-Za-z_-]{16,})`)

// Redact strips Bearer tokens, session IDs, CSRF tokens, HMAC signatures, and API keys from log strings.
func Redact(s string) string {
	return reSecretPattern.ReplaceAllString(s, "[REDACTED]")
}
