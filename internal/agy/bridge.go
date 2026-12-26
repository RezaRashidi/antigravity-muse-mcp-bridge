// Package agy bridges MCP tasks to the local Antigravity language_server
// (ConversationService + Cancel/FollowUp + transcript fallback) and antigravity-daemon media API.
package agy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"agy-muse-mcp/internal/artifacts"
	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

const (
	maxDispatchRetries       = 3
	defaultDispatchRetryBase = 5 * time.Second
	maxCancelRetries         = 5
)

var errPermanentDispatch = errors.New("permanent dispatch error")

type lsStatusError struct {
	path   string
	status int
	body   string
}

func (e *lsStatusError) Error() string {
	return fmt.Sprintf("LS %s HTTP %d: %s", e.path, e.status, e.body)
}

type cancelRetryEntry struct {
	convID   string
	attempts int
	nextAt   time.Time
}

// LSEndpoint holds the discovered local language_server connection info.
type LSEndpoint struct {
	BaseURL   string
	CSRFToken string
}

type asyncScanCache struct {
	modTime time.Time
	size    int64
	offset  int64
	hasWork bool
}

type fileStamp struct {
	path  string
	mod   time.Time
	size  int64
	exist bool
}

func statFileStamp(path string) fileStamp {
	p := strings.TrimSpace(path)
	if p == "" {
		return fileStamp{}
	}
	info, err := os.Stat(p)
	if err != nil {
		return fileStamp{path: p}
	}
	return fileStamp{path: p, mod: info.ModTime(), size: info.Size(), exist: true}
}

// Bridge manages Antigravity task dispatch, concurrency cap, watchdog, cancel retries, and direct media calls.
type Bridge struct {
	cfgPtr      atomic.Pointer[config.Config]
	store       *store.Store
	art         *artifacts.Manager
	guard       *auth.Guard
	lsClientPtr atomic.Pointer[http.Client]
	dmClientPtr atomic.Pointer[http.Client]
	lsClient    *http.Client // kept for direct tests inspecting redirect policy
	lsErrPtr    atomic.Pointer[error]
	dmErrPtr    atomic.Pointer[error]
	lsCAStamp   fileStamp
	dmCAStamp   fileStamp
	imgSem      chan struct{}

	discoverMu     sync.Mutex
	mu             sync.Mutex
	idleSeen       map[string]time.Time
	asyncCache     map[string]asyncScanCache
	pendingCancels map[string]cancelRetryEntry
	retryBaseDelay time.Duration
	cachedLS       LSEndpoint
	cachedLSAt     time.Time
	notifyStamps   []time.Time

	dispatchWG sync.WaitGroup
}

func noRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

func loadTLSBundle(path string, label string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path) // #nosec G304 -- explicit operator-configured CA bundle
	if err != nil {
		log.Printf("[agy-bridge] warning: unable to read %s %s: %v", label, path, err)
		return nil, fmt.Errorf("%s unavailable", label)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		log.Printf("[agy-bridge] warning: invalid PEM in %s %s", label, path)
		return nil, fmt.Errorf("invalid %s", label)
	}
	return pool, nil
}

func buildHTTPClients(cfg *config.Config) (lsClient *http.Client, lsErr error, dmClient *http.Client, dmErr error) {
	lsTLS := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true} // #nosec G402 -- loopback-only unless language_server_ca_file is configured
	if caPath := strings.TrimSpace(cfg.LanguageServerCAFile); caPath != "" {
		pool, err := loadTLSBundle(caPath, "language_server_ca_file")
		if err != nil {
			lsErr = err
			lsTLS.InsecureSkipVerify = false
		} else {
			lsTLS.RootCAs = pool
			lsTLS.InsecureSkipVerify = false
		}
	}
	lsClient = &http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: noRedirect,
		Transport: &http.Transport{
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     60 * time.Second,
			TLSClientConfig:     lsTLS,
		},
	}

	dmTLS := &tls.Config{MinVersion: tls.VersionTLS12}
	if caPath := strings.TrimSpace(cfg.DaemonCAFile); caPath != "" {
		pool, err := loadTLSBundle(caPath, "daemon_ca_file")
		if err != nil {
			dmErr = err
		} else {
			dmTLS.RootCAs = pool
		}
	}
	dmClient = &http.Client{
		Timeout:       28 * time.Second,
		CheckRedirect: noRedirect,
		Transport: &http.Transport{
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     60 * time.Second,
			TLSClientConfig:     dmTLS,
		},
	}
	return lsClient, lsErr, dmClient, dmErr
}

// NewBridge initializes the local Antigravity bridge reusing the shared auth.Guard.
func NewBridge(cfg *config.Config, st *store.Store, art *artifacts.Manager, guard *auth.Guard) *Bridge {
	lsClient, lsErr, dmClient, dmErr := buildHTTPClients(cfg)
	if guard == nil {
		guard = auth.NewGuard(cfg)
	}
	b := &Bridge{
		store:          st,
		art:            art,
		guard:          guard,
		lsClient:       lsClient,
		lsCAStamp:      statFileStamp(cfg.LanguageServerCAFile),
		dmCAStamp:      statFileStamp(cfg.DaemonCAFile),
		imgSem:         make(chan struct{}, 2),
		idleSeen:       map[string]time.Time{},
		asyncCache:     map[string]asyncScanCache{},
		pendingCancels: map[string]cancelRetryEntry{},
		retryBaseDelay: defaultDispatchRetryBase,
	}
	b.cfgPtr.Store(cfg)
	b.lsClientPtr.Store(lsClient)
	b.dmClientPtr.Store(dmClient)
	b.lsErrPtr.Store(&lsErr)
	b.dmErrPtr.Store(&dmErr)
	return b
}

func (b *Bridge) cfgNow() *config.Config {
	return b.cfgPtr.Load()
}

// UpdateConfig atomically swaps the live runtime configuration snapshot, rebuilding TLS clients only
// when a CA file path/mtime/size actually changed (so token reloads do not tear down idle connections).
func (b *Bridge) UpdateConfig(cfg *config.Config) {
	if cfg == nil {
		return
	}
	old := b.cfgPtr.Load()
	b.cfgPtr.Store(cfg)
	if old == nil || old.AntigravityHome != cfg.AntigravityHome {
		b.invalidateLS()
	}
	newLSStamp := statFileStamp(cfg.LanguageServerCAFile)
	newDMStamp := statFileStamp(cfg.DaemonCAFile)
	b.mu.Lock()
	caChanged := newLSStamp != b.lsCAStamp || newDMStamp != b.dmCAStamp
	b.mu.Unlock()
	if !caChanged {
		return
	}
	lsClient, lsErr, dmClient, dmErr := buildHTTPClients(cfg)
	b.mu.Lock()
	if lsErr == nil {
		b.lsCAStamp = newLSStamp
	}
	if dmErr == nil {
		b.dmCAStamp = newDMStamp
	}
	b.mu.Unlock()
	oldLS := b.lsClientPtr.Swap(lsClient)
	oldDM := b.dmClientPtr.Swap(dmClient)
	b.lsErrPtr.Store(&lsErr)
	b.dmErrPtr.Store(&dmErr)
	if oldLS != nil {
		oldLS.CloseIdleConnections()
	}
	if oldDM != nil {
		oldDM.CloseIdleConnections()
	}
}

func (b *Bridge) invalidateLS() {
	b.mu.Lock()
	b.cachedLS = LSEndpoint{}
	b.cachedLSAt = time.Time{}
	b.mu.Unlock()
}

// DiscoverLS finds the latest active hub_*.json written by Antigravity language_server,
// serializing discovery via discoverMu and enforcing O_NOFOLLOW + UID ownership on Unix.
func (b *Bridge) DiscoverLS(ctx context.Context) (LSEndpoint, error) {
	b.mu.Lock()
	if b.cachedLS.BaseURL != "" && time.Since(b.cachedLSAt) < 60*time.Second {
		ep := b.cachedLS
		b.mu.Unlock()
		return ep, nil
	}
	b.mu.Unlock()

	b.discoverMu.Lock()
	defer b.discoverMu.Unlock()

	b.mu.Lock()
	if b.cachedLS.BaseURL != "" && time.Since(b.cachedLSAt) < 60*time.Second {
		ep := b.cachedLS
		b.mu.Unlock()
		return ep, nil
	}
	b.mu.Unlock()

	dir := filepath.Join(b.cfgNow().AntigravityHome, "daemon")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return LSEndpoint{}, fmt.Errorf("read daemon dir %s: %w", dir, err)
	}
	type cand struct {
		path string
		mod  time.Time
	}
	var cands []cand
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "hub_") || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if info, iErr := e.Info(); iErr == nil && info.Mode().IsRegular() && info.Size() <= 64*1024 {
			cands = append(cands, cand{path: filepath.Join(dir, e.Name()), mod: info.ModTime()})
		}
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].mod.After(cands[j].mod) })
	if len(cands) > 5 {
		cands = cands[:5]
	}
	for _, c := range cands {
		raw, rErr := readHubFileSafe(c.path, 64*1024)
		if rErr != nil {
			continue
		}
		var doc struct {
			HTTPPort  int    `json:"httpPort"`
			HTTPSPort int    `json:"httpsPort"`
			CSRFToken string `json:"csrfToken"`
		}
		if json.Unmarshal(raw, &doc) != nil || doc.CSRFToken == "" {
			continue
		}
		pairs := []struct {
			scheme string
			port   int
		}{{"https", doc.HTTPSPort}}
		// Fail closed: never downgrade to plaintext HTTP when language_server_ca_file is configured.
		if strings.TrimSpace(b.cfgNow().LanguageServerCAFile) == "" {
			pairs = append(pairs, struct {
				scheme string
				port   int
			}{"http", doc.HTTPPort})
		}
		for _, pair := range pairs {
			if pair.port <= 0 || pair.port > 65535 {
				continue
			}
			ep := LSEndpoint{BaseURL: fmt.Sprintf("%s://127.0.0.1:%d", pair.scheme, pair.port), CSRFToken: doc.CSRFToken}
			if b.pingLS(ctx, ep) {
				b.mu.Lock()
				b.cachedLS = ep
				b.cachedLSAt = time.Now()
				b.mu.Unlock()
				return ep, nil
			}
		}
	}
	return LSEndpoint{}, fmt.Errorf("no reachable Antigravity language_server found in %s", dir)
}

func (b *Bridge) pingLS(ctx context.Context, ep LSEndpoint) bool {
	pCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()
	out, err := b.callLS(pCtx, ep, "/product.v1.ConversationService/ListConversations", map[string]any{"pageSize": 1})
	if err != nil || len(out) == 0 {
		return false
	}
	var obj map[string]json.RawMessage
	return json.Unmarshal(out, &obj) == nil && obj != nil
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func (b *Bridge) callLS(ctx context.Context, ep LSEndpoint, path string, body any) ([]byte, error) {
	if !isLoopbackURL(ep.BaseURL) {
		return nil, fmt.Errorf("refusing non-loopback language_server URL")
	}
	if strings.HasPrefix(strings.ToLower(ep.BaseURL), "https://") {
		if errPtr := b.lsErrPtr.Load(); errPtr != nil && *errPtr != nil {
			return nil, *errPtr
		}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep.BaseURL+path, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	req.Header.Set("x-antigravity-csrf-token", ep.CSRFToken)
	resp, err := b.lsClientPtr.Load().Do(req)
	if err != nil {
		b.invalidateLS()
		return nil, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
	}()
	out, readErr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if readErr != nil {
		b.invalidateLS()
		return nil, fmt.Errorf("LS %s read error: %w", path, readErr)
	}
	if resp.StatusCode >= 300 {
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			b.invalidateLS()
		}
		return out, &lsStatusError{path: path, status: resp.StatusCode, body: strings.TrimSpace(string(out))}
	}
	return out, nil
}
