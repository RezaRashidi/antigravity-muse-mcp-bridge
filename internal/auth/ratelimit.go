package auth

import (
	"net"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"golang.org/x/time/rate"
)

// AllowRate checks an isolated per-token bucket (never evicted or lock-contended by unauthenticated IP floods).
func (g *Guard) AllowRate(tokenID, scope string, maxBurst float64, refillPerMin float64) bool {
	return allowLRU(&g.tokMu, g.tokBuckets, tokenID+":"+scope, maxBurst, refillPerMin)
}

// AllowIPRate checks an O(1) LRU-bounded per-IP bucket (IPv6 normalized to /64).
func (g *Guard) AllowIPRate(ip, scope string, maxBurst float64, refillPerMin float64) bool {
	return allowLRU(&g.ipMu, g.ipBuckets, normalizeRateIP(ip)+":"+scope, maxBurst, refillPerMin)
}

// IsAuthBlocked reports whether ip is currently locked out due to repeated auth failures.
// Must be checked BEFORE calling Authenticate so blocked IPs cannot continue guessing tokens.
func (g *Guard) IsAuthBlocked(ip string) bool {
	key := normalizeRateIP(ip)
	g.authFailMu.Lock()
	until, ok := g.authBlockedUntil.Get(key)
	if ok && !time.Now().Before(until) {
		g.authBlockedUntil.Remove(key)
		ok = false
	}
	g.authFailMu.Unlock()
	return ok
}

// AllowAuthFailRate records a failed auth attempt and locks out the IP for 60s when exhausted.
func (g *Guard) AllowAuthFailRate(ip string, maxBurst float64, refillPerMin float64) bool {
	key := normalizeRateIP(ip)
	allowed := allowLRU(&g.authFailMu, g.authFailBuckets, key, maxBurst, refillPerMin)
	if !allowed {
		g.authFailMu.Lock()
		g.authBlockedUntil.Add(key, time.Now().Add(authBlockDuration))
		g.authFailMu.Unlock()
	}
	return allowed
}

func allowLRU(mu *sync.Mutex, cache *lru.Cache[string, *rate.Limiter], key string, maxBurst float64, refillPerMin float64) bool {
	now := time.Now()
	limRate := rate.Limit(refillPerMin / 60.0)
	burst := max(1, int(maxBurst))
	// Hold per-cache mutex across lookup+insert so concurrent misses cannot mint duplicate burst limiters.
	mu.Lock()
	defer mu.Unlock()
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
