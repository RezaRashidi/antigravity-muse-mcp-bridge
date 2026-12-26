// Package auth provides constant-time Bearer auth, Origin validation, rate limiting, and redaction.
package auth

import (
	"container/list"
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

const maxIPBuckets = 4096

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

// Guard authenticates requests, checks Origin, and enforces isolated per-token and per-IP rate limits.
type Guard struct {
	allowedOrigins     map[string]bool
	allowLoopback      bool
	trustedProxyHeader string

	tokenMu sync.RWMutex
	tokens  []hashedToken

	tokMu      sync.Mutex
	tokBuckets map[string]*tokenBucket

	ipMu      sync.Mutex
	ipBuckets map[string]*list.Element
	ipLRU     *list.List

	waitMu          sync.Mutex
	waitConcurrency map[string]int
}

type tokenBucket struct {
	tokens   float64
	max      float64
	refillPS float64
	last     time.Time
}

type ipBucketEntry struct {
	key    string
	bucket *tokenBucket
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
	proxyHdr := strings.ToLower(strings.TrimSpace(cfg.TrustedProxyHeader))
	if proxyHdr == "" {
		proxyHdr = "x-forwarded-for"
	}
	return &Guard{
		allowedOrigins:     origins,
		allowLoopback:      allowLoopback,
		trustedProxyHeader: proxyHdr,
		tokens:             compileTokens(cfg.Tokens),
		tokBuckets:         map[string]*tokenBucket{},
		ipBuckets:          map[string]*list.Element{},
		ipLRU:              list.New(),
		waitConcurrency:    map[string]int{},
	}
}

func compileTokens(records []config.TokenRecord) []hashedToken {
	out := make([]hashedToken, 0, len(records))
	for _, rec := range records {
		if rec.Revoked || rec.SHA256Hash == "" {
			continue
		}
		role := strings.ToLower(strings.TrimSpace(rec.Role))
		id := strings.TrimSpace(rec.ID)
		if !config.ValidRole(role) || id == "" || strings.ContainsAny(id, ": \t\r\n") {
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
			id:    id,
			role:  role,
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

// AllowRate checks an isolated per-token bucket (never evicted by unauthenticated IP floods).
func (g *Guard) AllowRate(tokenID, scope string, maxBurst float64, refillPerMin float64) bool {
	key := tokenID + ":" + scope
	now := time.Now()
	g.tokMu.Lock()
	defer g.tokMu.Unlock()
	b, ok := g.tokBuckets[key]
	if !ok {
		if len(g.tokBuckets) > 1024 {
			for k, v := range g.tokBuckets {
				if now.Sub(v.last) > 30*time.Minute {
					delete(g.tokBuckets, k)
				}
			}
		}
		b = &tokenBucket{tokens: maxBurst, max: maxBurst, refillPS: refillPerMin / 60.0, last: now}
		g.tokBuckets[key] = b
	}
	return consumeBucket(b, now, maxBurst, refillPerMin)
}

// AllowIPRate checks an O(1) LRU-bounded per-IP bucket (IPv6 normalized to /64).
func (g *Guard) AllowIPRate(ip, scope string, maxBurst float64, refillPerMin float64) bool {
	key := normalizeRateIP(ip) + ":" + scope
	now := time.Now()
	g.ipMu.Lock()
	defer g.ipMu.Unlock()
	if el, ok := g.ipBuckets[key]; ok {
		g.ipLRU.MoveToFront(el)
		return consumeBucket(el.Value.(*ipBucketEntry).bucket, now, maxBurst, refillPerMin)
	}
	if g.ipLRU.Len() >= maxIPBuckets {
		// Evict least-recently-used idle bucket in O(1); skip up to 8 active auth-fail lockouts.
		victim := g.ipLRU.Back()
		for checked, cur := 0, victim; cur != nil && checked < 8; cur, checked = cur.Prev(), checked+1 {
			ent := cur.Value.(*ipBucketEntry)
			if !strings.HasSuffix(ent.key, ":mcp_auth_fail") || now.Sub(ent.bucket.last) > 15*time.Minute || ent.bucket.tokens >= 1.0 {
				victim = cur
				break
			}
		}
		if victim != nil {
			ent := victim.Value.(*ipBucketEntry)
			delete(g.ipBuckets, ent.key)
			g.ipLRU.Remove(victim)
		}
	}
	b := &tokenBucket{tokens: maxBurst, max: maxBurst, refillPS: refillPerMin / 60.0, last: now}
	el := g.ipLRU.PushFront(&ipBucketEntry{key: key, bucket: b})
	g.ipBuckets[key] = el
	return consumeBucket(b, now, maxBurst, refillPerMin)
}

func consumeBucket(b *tokenBucket, now time.Time, maxBurst float64, refillPerMin float64) bool {
	b.max = maxBurst
	b.refillPS = refillPerMin / 60.0
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens = min(b.max, b.tokens+elapsed*b.refillPS)
		b.last = now
	}
	if b.tokens > b.max {
		b.tokens = b.max
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

func normalizeRateIP(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return strings.TrimSpace(raw)
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	// Group IPv6 clients by /64 allocation to prevent trivial subnet-rotation rate-limit bypasses.
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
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

// ClientIP extracts the client IP using Guard's explicitly configured trusted proxy header
// when the direct peer is a trusted loopback reverse proxy.
func (g *Guard) ClientIP(r *http.Request) string {
	return extractClientIP(r, g.trustedProxyHeader)
}

// ClientIP extracts the client IP using the rightmost valid X-Forwarded-For hop
// only when the direct peer is a trusted loopback reverse proxy.
func ClientIP(r *http.Request) string {
	return extractClientIP(r, "x-forwarded-for")
}

func extractClientIP(r *http.Request, trustedHeader string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return host
	}
	switch trustedHeader {
	case "none":
		return host
	case "x-real-ip":
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if parsed := net.ParseIP(xri); parsed != nil {
				return parsed.String()
			}
		}
		return host
	default:
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				if parsed := net.ParseIP(strings.TrimSpace(parts[i])); parsed != nil {
					return parsed.String()
				}
			}
		}
		return host
	}
}

var reSecretPattern = regexp.MustCompile(`(?i)(Bearer\s+[A-Za-z0-9._~+/=-]{8,}|am_(?:mus|ant|adm)_[0-9a-f]{8,}|ses_[0-9]+_[0-9a-f]+_[0-9a-f]{16,}|x-antigravity-csrf-token[:=]\s*[^\s,;]+|sig=[0-9a-f]{16,}|AIza[0-9A-Za-z_-]{20,}|sk-[0-9A-Za-z_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})`)

// Redact strips Bearer tokens, session IDs, CSRF tokens, HMAC signatures, JWTs, and API keys from log strings.
func Redact(s string) string {
	return reSecretPattern.ReplaceAllString(s, "[REDACTED]")
}
