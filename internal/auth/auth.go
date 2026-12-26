// Package auth provides constant-time Bearer auth, ephemeral task tokens, Host/Origin
// CrossOriginProtection, HKDF domain-separated HMAC keys, isolated rate limiters, and secret redaction.
package auth

import (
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
	maxTaskActiveCache = 1024
	taskActiveCacheTTL = 5 * time.Second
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

type originPolicy struct {
	allowedOrigins     map[string]bool
	allowedHosts       map[string]bool
	allowLoopback      bool
	trustedProxyHeader string
	cop                *http.CrossOriginProtection
}

type taskActiveEntry struct {
	active    bool
	expiresAt time.Time
}

// Guard authenticates requests, validates Host/Origin/Sec-Fetch-Site via http.CrossOriginProtection,
// and enforces isolated per-token, per-IP, and auth-fail rate limits backed by golang.org/x/time/rate.
type Guard struct {
	policy           atomic.Pointer[originPolicy]
	signState        atomic.Pointer[signingState]
	requireEphemeral atomic.Bool
	taskActiveFn     atomic.Pointer[func(string) bool]
	taskActiveCache  *lru.Cache[string, taskActiveEntry]

	tokenMu sync.RWMutex
	tokens  []hashedToken

	tokBuckets      *lru.Cache[string, *rate.Limiter]
	ipBuckets       *lru.Cache[string, *rate.Limiter]
	authFailBuckets *lru.Cache[string, *rate.Limiter]

	waitMu          sync.Mutex
	waitConcurrency map[string]int
}

func buildOriginPolicy(cfg *config.Config) *originPolicy {
	origins := map[string]bool{}
	hosts := map[string]bool{}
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
	if allowLoopback {
		hosts["127.0.0.1"] = true
		hosts["localhost"] = true
		hosts["::1"] = true
	}
	proxyHdr := strings.ToLower(strings.TrimSpace(cfg.TrustedProxyHeader))
	if proxyHdr == "" {
		proxyHdr = "x-forwarded-for"
	}
	return &originPolicy{
		allowedOrigins:     origins,
		allowedHosts:       hosts,
		allowLoopback:      allowLoopback,
		trustedProxyHeader: proxyHdr,
		cop:                cop,
	}
}

// NewGuard initializes a Guard from config.
func NewGuard(cfg *config.Config) *Guard {
	tokCache, _ := lru.New[string, *rate.Limiter](maxTokenBuckets)
	ipCache, _ := lru.New[string, *rate.Limiter](maxIPBuckets)
	afCache, _ := lru.New[string, *rate.Limiter](maxAuthFailBuckets)
	actCache, _ := lru.New[string, taskActiveEntry](maxTaskActiveCache)
	g := &Guard{
		tokens:          compileTokens(cfg.Tokens),
		tokBuckets:      tokCache,
		ipBuckets:       ipCache,
		authFailBuckets: afCache,
		taskActiveCache: actCache,
		waitConcurrency: map[string]int{},
	}
	g.policy.Store(buildOriginPolicy(cfg))
	g.signState.Store(buildSigningState(cfg.SigningSecret, cfg.SigningKeyID, cfg.PreviousSigningSecret, cfg.PreviousSigningKeyID))
	g.requireEphemeral.Store(cfg.RequireEphemeralTaskTokens)
	return g
}

// ReloadPolicy atomically refreshes tokens, origin policy, ephemeral enforcement, and HKDF signing keys.
func (g *Guard) ReloadPolicy(cfg *config.Config) {
	g.ReloadTokens(cfg.Tokens)
	g.policy.Store(buildOriginPolicy(cfg))
	g.requireEphemeral.Store(cfg.RequireEphemeralTaskTokens)
	if strings.TrimSpace(cfg.SigningSecret) != "" {
		g.signState.Store(buildSigningState(cfg.SigningSecret, cfg.SigningKeyID, cfg.PreviousSigningSecret, cfg.PreviousSigningKeyID))
	}
}

// SetTaskActiveChecker registers a callback used to reject ephemeral amt.* tokens once their task leaves running.
func (g *Guard) SetTaskActiveChecker(fn func(taskID string) bool) {
	if fn == nil {
		g.taskActiveFn.Store(nil)
		return
	}
	g.taskActiveFn.Store(&fn)
	g.taskActiveCache.Purge()
}

// InvalidateTaskCache immediately evicts a task's active-status cache entry after a lifecycle transition.
func (g *Guard) InvalidateTaskCache(taskID string) {
	g.taskActiveCache.Remove(strings.TrimSpace(taskID))
}

// CrossOriginProtection exposes the configured stdlib protection handler.
func (g *Guard) CrossOriginProtection() *http.CrossOriginProtection {
	return g.policy.Load().cop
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
	if !reSafeTaskID.MatchString(taskID) {
		return ""
	}
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	exp := strconv.FormatInt(time.Now().Add(ttl).Unix(), 10)
	nonce := config.RandomHex(6)
	sig := g.SignDomain(DomainTaskTok, "ephem-task:"+taskID+":"+exp+":"+nonce, 32)
	if sig == "" {
		return ""
	}
	return "amt." + taskID + "." + exp + "." + nonce + "." + sig
}

func (g *Guard) isTaskActive(taskID string) bool {
	fnPtr := g.taskActiveFn.Load()
	if fnPtr == nil {
		return true
	}
	now := time.Now()
	if ent, ok := g.taskActiveCache.Get(taskID); ok && now.Before(ent.expiresAt) {
		return ent.active
	}
	active := (*fnPtr)(taskID)
	g.taskActiveCache.Add(taskID, taskActiveEntry{active: active, expiresAt: now.Add(taskActiveCacheTTL)})
	return active
}

func (g *Guard) verifyTaskToken(raw string) (Principal, bool) {
	if !strings.HasPrefix(raw, "amt.") {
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
	if !g.VerifyDomain(DomainTaskTok, "ephem-task:"+parts[1]+":"+parts[2]+":"+parts[3], parts[4], 32) {
		return Principal{}, false
	}
	if !g.isTaskActive(parts[1]) {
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
	var matched *hashedToken
	for i := range g.tokens {
		rec := &g.tokens[i]
		if subtle.ConstantTimeCompare(gotHash[:], rec.hash[:]) == 1 {
			matched = rec
		}
	}
	g.tokenMu.RUnlock()
	if matched == nil {
		return Principal{}, false
	}
	// When ephemeral task tokens are required, disable static antigravity tokens.
	if g.requireEphemeral.Load() && matched.role == config.RoleAntigravity {
		return Principal{}, false
	}
	return Principal{TokenID: matched.id, Role: matched.role, Label: matched.label}, true
}

func hasProxyHeaders(r *http.Request) bool {
	return r.Header.Get("X-Forwarded-For") != "" ||
		r.Header.Get("X-Real-IP") != "" ||
		r.Header.Get("Forwarded") != ""
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		host = strings.TrimSpace(addr)
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// CheckHost blocks DNS-rebinding requests carrying unexpected Host headers behind reverse proxies.
// Loopback Host headers on non-loopback PublicURL deployments are accepted only for unproxied local peers.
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
	pol := g.policy.Load()
	if pol.allowedHosts[host] {
		return true
	}
	if (host == "127.0.0.1" || host == "localhost" || host == "::1") && !hasProxyHeaders(r) && isLoopbackAddr(r.RemoteAddr) {
		return true
	}
	return false
}

// CheckOrigin enforces Host validation, Fetch-Metadata (Sec-Fetch-Site) via http.CrossOriginProtection,
// and strict Origin allowlisting to prevent DNS rebinding and CSRF.
func (g *Guard) CheckOrigin(r *http.Request) bool {
	if !g.CheckHost(r) {
		return false
	}
	pol := g.policy.Load()
	if r.Header.Get("Sec-Fetch-Site") != "" {
		if err := pol.cop.Check(r); err != nil {
			origin := strings.TrimSpace(r.Header.Get("Origin"))
			if !g.isAllowedOrigin(pol, origin) {
				return false
			}
		}
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	return g.isAllowedOrigin(pol, origin)
}

func (g *Guard) isAllowedOrigin(pol *originPolicy, origin string) bool {
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	norm := strings.ToLower(u.Scheme + "://" + u.Host)
	if pol.allowedOrigins[norm] {
		return true
	}
	if pol.allowLoopback {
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
	return extractClientIP(r, g.policy.Load().trustedProxyHeader)
}

// ClientIP extracts the client IP using the rightmost X-Forwarded-For hop on loopback peers.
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
			// Only trust the rightmost hop appended by our reverse proxy; never walk left into client-spoofed values.
			last := strings.TrimSpace(parts[len(parts)-1])
			if parsed := net.ParseIP(last); parsed != nil {
				return parsed.String()
			}
		}
		return host
	}
}

var reSecretPattern = regexp.MustCompile(`(?i)(Bearer\s+[A-Za-z0-9._~+/=-]{8,}|am_(?:mus|ant|adm)_[0-9a-f]{8,}|amt\.[A-Za-z0-9_-]+\.[0-9]+\.[0-9a-f]+\.[0-9a-f]{16,}|ses_[0-9]+_[0-9a-f]+_[0-9a-f]{16,}|"csrfToken"\s*:\s*"[^"]+"|"signing_secret"\s*:\s*"[^"]+"|"previous_signing_secret"\s*:\s*"[^"]+"|"authorization"\s*:\s*"[^"]+"|"?x-antigravity-csrf-token"?\s*[:=]\s*"?[^\s",;]+"?|sig(?:=|%3d)[0-9a-f]{16,}|AIza[0-9A-Za-z_-]{20,}|sk-[0-9A-Za-z_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})`)

// Redact strips Bearer tokens, ephemeral task tokens, session IDs, CSRF tokens, HMAC signatures, JWTs, and API keys.
func Redact(s string) string {
	return reSecretPattern.ReplaceAllString(s, "[REDACTED]")
}
