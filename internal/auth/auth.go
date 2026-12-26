// Package auth provides constant-time Bearer auth, ephemeral task tokens, Host/Origin
// CrossOriginProtection, isolated standard rate limiters, and secret redaction.
package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"golang.org/x/time/rate"

	"agy-muse-mcp/internal/config"
)

const (
	maxIPBuckets       = 4096
	maxAuthFailBuckets = 2048
	maxTokenBuckets    = 1024
)

var reSafeTaskID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// Principal identifies an authenticated caller.
// When ScopedTaskID is non-empty, access is strictly confined to that single task.
type Principal struct {
	TokenID      string
	Role         string
	Label        string
	ScopedTaskID string
}

type hashedToken struct {
	id    string
	role  string
	label string
	hash  [32]byte
}

// Guard authenticates requests, validates Host/Origin/Sec-Fetch-Site via http.CrossOriginProtection,
// and enforces isolated per-token, per-IP, and auth-fail rate limits backed by golang.org/x/time/rate.
type Guard struct {
	allowedOrigins     map[string]bool
	allowedHosts       map[string]bool
	allowLoopback      bool
	trustedProxyHeader string
	signingSecret      []byte
	cop                *http.CrossOriginProtection
	taskActiveFn       atomic.Pointer[func(string) bool]

	tokenMu sync.RWMutex
	tokens  []hashedToken

	tokBuckets      *lru.Cache[string, *rate.Limiter]
	ipBuckets       *lru.Cache[string, *rate.Limiter]
	authFailBuckets *lru.Cache[string, *rate.Limiter]

	waitMu          sync.Mutex
	waitConcurrency map[string]int
}

// NewGuard initializes a Guard from config.
func NewGuard(cfg *config.Config) *Guard {
	origins := map[string]bool{}
	hosts := map[string]bool{
		"127.0.0.1": true,
		"localhost": true,
		"::1":       true,
	}
	allowLoopback := false
	cop := http.NewCrossOriginProtection()
	if u, err := url.Parse(cfg.PublicURL); err == nil && u.Scheme != "" && u.Host != "" {
		origin := strings.ToLower(u.Scheme + "://" + u.Host)
		origins[origin] = true
		_ = cop.AddTrustedOrigin(origin)
		host := strings.ToLower(u.Hostname())
		hosts[host] = true
		allowLoopback = host == "127.0.0.1" || host == "localhost" || host == "::1"
	}
	proxyHdr := strings.ToLower(strings.TrimSpace(cfg.TrustedProxyHeader))
	if proxyHdr == "" {
		proxyHdr = "x-forwarded-for"
	}
	tokCache, _ := lru.New[string, *rate.Limiter](maxTokenBuckets)
	ipCache, _ := lru.New[string, *rate.Limiter](maxIPBuckets)
	afCache, _ := lru.New[string, *rate.Limiter](maxAuthFailBuckets)
	var secret []byte
	if strings.TrimSpace(cfg.SigningSecret) != "" {
		secret = []byte(cfg.SigningSecret)
	}
	return &Guard{
		allowedOrigins:     origins,
		allowedHosts:       hosts,
		allowLoopback:      allowLoopback,
		trustedProxyHeader: proxyHdr,
		signingSecret:      secret,
		cop:                cop,
		tokens:             compileTokens(cfg.Tokens),
		tokBuckets:         tokCache,
		ipBuckets:          ipCache,
		authFailBuckets:    afCache,
		waitConcurrency:    map[string]int{},
	}
}

// SetTaskActiveChecker registers a callback used to reject ephemeral amt.* tokens once their task leaves running.
func (g *Guard) SetTaskActiveChecker(fn func(taskID string) bool) {
	if fn == nil {
		g.taskActiveFn.Store(nil)
		return
	}
	g.taskActiveFn.Store(&fn)
}

// CrossOriginProtection exposes the configured stdlib protection handler.
func (g *Guard) CrossOriginProtection() *http.CrossOriginProtection {
	return g.cop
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
		out = append(out, hashedToken{id: id, role: role, label: rec.Label, hash: h})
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

// MintTaskToken issues a short-lived HMAC-SHA256 Bearer token scoped strictly to one Antigravity task.
func (g *Guard) MintTaskToken(taskID string, ttl time.Duration) string {
	taskID = strings.TrimSpace(taskID)
	if len(g.signingSecret) == 0 || !reSafeTaskID.MatchString(taskID) {
		return ""
	}
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	exp := strconv.FormatInt(time.Now().Add(ttl).Unix(), 10)
	nonce := config.RandomHex(6)
	sig := g.signTaskToken(taskID, exp, nonce)
	return "amt." + taskID + "." + exp + "." + nonce + "." + sig
}

func (g *Guard) signTaskToken(taskID, exp, nonce string) string {
	mac := hmac.New(sha256.New, g.signingSecret)
	_, _ = mac.Write([]byte("ephem-task:" + taskID + ":" + exp + ":" + nonce))
	return hex.EncodeToString(mac.Sum(nil))[:32]
}

func (g *Guard) verifyTaskToken(raw string) (Principal, bool) {
	if len(g.signingSecret) == 0 || !strings.HasPrefix(raw, "amt.") {
		return Principal{}, false
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 5 || !reSafeTaskID.MatchString(parts[1]) {
		return Principal{}, false
	}
	expUnix, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || time.Now().Unix() > expUnix {
		return Principal{}, false
	}
	want := []byte(g.signTaskToken(parts[1], parts[2], parts[3]))
	got := []byte(strings.ToLower(parts[4]))
	if len(want) != len(got) || subtle.ConstantTimeCompare(want, got) != 1 {
		return Principal{}, false
	}
	if fnPtr := g.taskActiveFn.Load(); fnPtr != nil && !(*fnPtr)(parts[1]) {
		return Principal{}, false
	}
	return Principal{
		TokenID:      "ephem:" + parts[1],
		Role:         config.RoleAntigravity,
		Label:        "ephemeral-task",
		ScopedTaskID: parts[1],
	}, true
}

// Authenticate validates Bearer tokens (static SHA-256 hashed or ephemeral task-scoped HMAC) in constant time.
func (g *Guard) Authenticate(r *http.Request) (Principal, bool) {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(hdr) < 8 || !strings.EqualFold(hdr[:7], "Bearer ") {
		return Principal{}, false
	}
	raw := strings.TrimSpace(hdr[7:])
	if raw == "" {
		return Principal{}, false
	}
	if strings.HasPrefix(raw, "amt.") {
		return g.verifyTaskToken(raw)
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
	return Principal{TokenID: matched.id, Role: matched.role, Label: matched.label}, true
}

// CheckHost blocks DNS-rebinding requests carrying unexpected Host headers behind reverse proxies.
func (g *Guard) CheckHost(r *http.Request) bool {
	rawHost := strings.TrimSpace(r.Host)
	if rawHost == "" {
		return false
	}
	host := rawHost
	if h, _, err := net.SplitHostPort(rawHost); err == nil {
		host = h
	}
	host = strings.ToLower(strings.Trim(host, "[]"))
	return g.allowedHosts[host]
}

// CheckOrigin enforces Host validation, Fetch-Metadata (Sec-Fetch-Site) via http.CrossOriginProtection,
// and strict Origin allowlisting to prevent DNS rebinding and CSRF.
func (g *Guard) CheckOrigin(r *http.Request) bool {
	if !g.CheckHost(r) {
		return false
	}
	if r.Header.Get("Sec-Fetch-Site") != "" {
		if err := g.cop.Check(r); err != nil {
			origin := strings.TrimSpace(r.Header.Get("Origin"))
			if !g.isAllowedOrigin(origin) {
				return false
			}
		}
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	return g.isAllowedOrigin(origin)
}

func (g *Guard) isAllowedOrigin(origin string) bool {
	if origin == "" {
		return false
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
	return allowLRU(g.tokBuckets, tokenID+":"+scope, maxBurst, refillPerMin)
}

// AllowIPRate checks an O(1) LRU-bounded per-IP bucket (IPv6 normalized to /64).
func (g *Guard) AllowIPRate(ip, scope string, maxBurst float64, refillPerMin float64) bool {
	return allowLRU(g.ipBuckets, normalizeRateIP(ip)+":"+scope, maxBurst, refillPerMin)
}

// AllowAuthFailRate checks an isolated LRU cache for brute-force auth lockouts so normal traffic cannot evict it.
func (g *Guard) AllowAuthFailRate(ip string, maxBurst float64, refillPerMin float64) bool {
	return allowLRU(g.authFailBuckets, normalizeRateIP(ip), maxBurst, refillPerMin)
}

func allowLRU(cache *lru.Cache[string, *rate.Limiter], key string, maxBurst float64, refillPerMin float64) bool {
	now := time.Now()
	limRate := rate.Limit(refillPerMin / 60.0)
	burst := max(1, int(maxBurst))
	if lim, ok := cache.Get(key); ok {
		if lim.Limit() != limRate || lim.Burst() != burst {
			lim.SetLimitAt(now, limRate)
			lim.SetBurstAt(now, burst)
		}
		return lim.AllowN(now, 1)
	}
	lim := rate.NewLimiter(limRate, burst)
	allowed := lim.AllowN(now, 1)
	cache.Add(key, lim)
	return allowed
}

func normalizeRateIP(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return strings.TrimSpace(raw)
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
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

// ClientIP extracts the client IP using Guard's configured trusted proxy header on loopback peers.
func (g *Guard) ClientIP(r *http.Request) string {
	return extractClientIP(r, g.trustedProxyHeader)
}

// ClientIP extracts the client IP using the rightmost valid X-Forwarded-For hop on loopback peers.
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

var reSecretPattern = regexp.MustCompile(`(?i)(Bearer\s+[A-Za-z0-9._~+/=-]{8,}|am_(?:mus|ant|adm)_[0-9a-f]{8,}|amt\.[A-Za-z0-9_-]+\.[0-9]+\.[0-9a-f]+\.[0-9a-f]{16,}|ses_[0-9]+_[0-9a-f]+_[0-9a-f]{16,}|x-antigravity-csrf-token[:=]\s*[^\s,;]+|sig=[0-9a-f]{16,}|AIza[0-9A-Za-z_-]{20,}|sk-[0-9A-Za-z_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})`)

// Redact strips Bearer tokens, ephemeral task tokens, session IDs, CSRF tokens, HMAC signatures, JWTs, and API keys.
func Redact(s string) string {
	return reSecretPattern.ReplaceAllString(s, "[REDACTED]")
}
