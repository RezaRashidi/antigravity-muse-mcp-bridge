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
	"time"

	"agy-muse-mcp/internal/artifacts"
	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

const (
	maxDispatchRetries       = 3
	defaultDispatchRetryBase = 5 * time.Second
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

type dispatchRetryState struct {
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

// Bridge manages Antigravity task dispatch, concurrency cap, watchdog, and direct media calls.
type Bridge struct {
	cfg      *config.Config
	store    *store.Store
	art      *artifacts.Manager
	guard    *auth.Guard
	lsClient *http.Client
	dmClient *http.Client
	dmErr    error
	imgSem   chan struct{}

	discoverMu      sync.Mutex
	mu              sync.Mutex
	idleSeen        map[string]time.Time
	asyncCache      map[string]asyncScanCache
	dispatchRetries map[string]dispatchRetryState
	retryBaseDelay  time.Duration
	cachedLS        LSEndpoint
	cachedLSAt      time.Time
}

func noRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

// NewBridge initializes the local Antigravity bridge reusing the shared auth.Guard.
func NewBridge(cfg *config.Config, st *store.Store, art *artifacts.Manager, guard *auth.Guard) *Bridge {
	lsClient := &http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: noRedirect,
		Transport: &http.Transport{
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     60 * time.Second,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: true, // #nosec G402 -- strictly enforced loopback-only in callLS()
			},
		},
	}
	dmTLS := &tls.Config{MinVersion: tls.VersionTLS12}
	var dmErr error
	if strings.TrimSpace(cfg.DaemonCAFile) != "" {
		pem, err := os.ReadFile(cfg.DaemonCAFile)
		if err != nil {
			dmErr = fmt.Errorf("daemon CA bundle unavailable")
			log.Printf("[agy-bridge] warning: unable to read daemon_ca_file %s: %v", cfg.DaemonCAFile, err)
		} else {
			pool := x509.NewCertPool()
			if pool.AppendCertsFromPEM(pem) {
				dmTLS.RootCAs = pool
			} else {
				dmErr = fmt.Errorf("invalid daemon CA bundle")
				log.Printf("[agy-bridge] warning: invalid PEM in daemon_ca_file %s", cfg.DaemonCAFile)
			}
		}
	}
	dmClient := &http.Client{
		Timeout:       28 * time.Second,
		CheckRedirect: noRedirect,
		Transport: &http.Transport{
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     60 * time.Second,
			TLSClientConfig:     dmTLS,
		},
	}
	if guard == nil {
		guard = auth.NewGuard(cfg)
	}
	return &Bridge{
		cfg:             cfg,
		store:           st,
		art:             art,
		guard:           guard,
		lsClient:        lsClient,
		dmClient:        dmClient,
		dmErr:           dmErr,
		imgSem:          make(chan struct{}, 2),
		idleSeen:        map[string]time.Time{},
		asyncCache:      map[string]asyncScanCache{},
		dispatchRetries: map[string]dispatchRetryState{},
		retryBaseDelay:  defaultDispatchRetryBase,
	}
}

func (b *Bridge) invalidateLS() {
	b.mu.Lock()
	b.cachedLS = LSEndpoint{}
	b.cachedLSAt = time.Time{}
	b.mu.Unlock()
}

// DiscoverLS finds the latest active hub_*.json written by Antigravity language_server,
// serializing discovery via discoverMu to avoid concurrent probe storms.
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

	dir := filepath.Join(b.cfg.AntigravityHome, "daemon")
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
		raw, rErr := readFileLimited(c.path, 64*1024)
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
		// Prefer HTTPS over plaintext HTTP when both are advertised.
		for _, pair := range []struct {
			scheme string
			port   int
		}{{"https", doc.HTTPSPort}, {"http", doc.HTTPPort}} {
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

func readFileLimited(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file")
	}
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func (b *Bridge) pingLS(ctx context.Context, ep LSEndpoint) bool {
	pCtx, cancel := context.WithTimeout(ctx, 1*time.Second)
	defer cancel()
	_, err := b.callLS(pCtx, ep, "/product.v1.ConversationService/ListConversations", map[string]any{"pageSize": 1})
	return err == nil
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
	resp, err := b.lsClient.Do(req)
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

// RunScheduler dispatches queued Antigravity tasks (up to MaxConcurrentAgy) and watches active runs.
func (b *Bridge) RunScheduler(ctx context.Context) {
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	wakeCh, unsub := b.store.Subscribe(config.RoleAntigravity)
	defer unsub()
	var lastWatch time.Time
	for {
		b.drainQueued(ctx)
		if time.Since(lastWatch) >= 5*time.Second {
			b.watchRunning(ctx)
			lastWatch = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-wakeCh:
		case <-tick.C:
		}
	}
}

func (b *Bridge) drainQueued(ctx context.Context) {
	// Reclaim expired leases first and cancel any stale conversations to avoid duplicates.
	if staleConvs, _, err := b.store.RequeueExpiredLeasesWithConvs(config.RoleAntigravity); err == nil {
		for _, cid := range staleConvs {
			cCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_ = b.CancelConversation(cCtx, cid)
			cancel()
		}
	}
	for {
		running, err := b.store.CountRunning(config.RoleAntigravity)
		if err != nil || running >= b.cfg.MaxConcurrentAgy {
			return
		}
		now := time.Now()
		var backoffIDs []string
		b.mu.Lock()
		for id, rs := range b.dispatchRetries {
			if !rs.nextAt.IsZero() && now.Before(rs.nextAt) {
				backoffIDs = append(backoffIDs, id)
			}
		}
		b.mu.Unlock()
		t, err := b.store.ClaimNextQueuedTaskExcluding(config.RoleAntigravity, "agy-bridge", b.cfg.TaskTimeoutMin*60+60, backoffIDs)
		if err != nil || t == nil {
			return
		}
		if err := b.dispatchTask(ctx, t); err != nil {
			log.Printf("[agy-bridge] dispatch %s failed: %s", t.ID, auth.Redact(err.Error()))
			if !errors.Is(err, errPermanentDispatch) {
				b.mu.Lock()
				attempts := b.dispatchRetries[t.ID].attempts + 1
				baseDelay := b.retryBaseDelay
				if baseDelay <= 0 {
					baseDelay = defaultDispatchRetryBase
				}
				b.dispatchRetries[t.ID] = dispatchRetryState{
					attempts: attempts,
					nextAt:   time.Now().Add(time.Duration(attempts) * baseDelay),
				}
				b.mu.Unlock()
				if attempts < maxDispatchRetries {
					_ = b.store.RequeueTask(t.ID)
					continue
				}
			}
			b.mu.Lock()
			delete(b.dispatchRetries, t.ID)
			b.mu.Unlock()
			publicErr := "Antigravity dispatch failed: local worker unavailable"
			if errors.Is(err, errPermanentDispatch) {
				publicErr = "Antigravity dispatch rejected: project or model policy violation"
			}
			_, _ = b.store.DeliverResult(t.ID, config.RoleAdmin, store.StatusFailed, publicErr, nil, "", nil)
			continue
		}
		b.mu.Lock()
		delete(b.dispatchRetries, t.ID)
		b.mu.Unlock()
	}
}

func (b *Bridge) dispatchTask(ctx context.Context, t *store.Task) error {
	projKey := t.ProjectKey
	if projKey == "" {
		projKey = b.cfg.DefaultProjectKey
	}
	var target config.ProjectTarget
	if len(b.cfg.AllowedProjects) == 0 {
		if !b.cfg.AllowUnscopedWorkspace {
			return fmt.Errorf("%w: no allowed_projects configured", errPermanentDispatch)
		}
	} else {
		var ok bool
		target, ok = b.cfg.AllowedProjects[projKey]
		if !ok {
			return fmt.Errorf("%w: project_key %q is not allowlisted", errPermanentDispatch, projKey)
		}
	}

	model, err := ValidateModel(t.Model, b.cfg.AllowedModels)
	if err != nil {
		return fmt.Errorf("%w: %v", errPermanentDispatch, err)
	}

	ep, err := b.DiscoverLS(ctx)
	if err != nil {
		return err
	}
	// If resuming a task that already had a conversation, archive the superseded one cleanly.
	if t.AgyConversationID != "" {
		_ = b.ArchiveConversation(ctx, t.AgyConversationID)
	}

	promptText := b.buildSafePrompt(t)
	payload := map[string]any{
		"title":  fmt.Sprintf("[Muse:%s] %s", t.Kind, shortTitle(t.Prompt)),
		"model":  model,
		"tags":   []string{"muse-bridge", "task-" + t.ID},
		"prompt": []map[string]string{{"text": promptText}},
	}
	if target.ProjectID != "" {
		payload["projectId"] = target.ProjectID
		if target.EnvironmentID != "" {
			payload["environmentId"] = target.EnvironmentID
		}
	}
	out, err := b.callLS(ctx, ep, "/product.v1.ConversationService/CreateConversation", payload)
	var lsErr *lsStatusError
	if err != nil && errors.As(err, &lsErr) &&
		lsErr.status != http.StatusUnauthorized && lsErr.status != http.StatusForbidden &&
		model != fallbackAgyModel && isModelAllowed(fallbackAgyModel, b.cfg.AllowedModels) {
		log.Printf("[agy-bridge] CreateConversation model=%s failed (%s); retrying with %s", model, auth.Redact(err.Error()), fallbackAgyModel)
		payload["model"] = fallbackAgyModel
		out, err = b.callLS(ctx, ep, "/product.v1.ConversationService/CreateConversation", payload)
	}
	if err != nil {
		return err
	}
	var resp struct {
		Conversation struct {
			ID string `json:"id"`
		} `json:"conversation"`
	}
	if err := json.Unmarshal(out, &resp); err != nil || resp.Conversation.ID == "" {
		return fmt.Errorf("unexpected CreateConversation response")
	}
	updated, err := b.store.SetAgyConversationIfRunning(t.ID, resp.Conversation.ID)
	if err != nil {
		_ = b.CancelConversation(ctx, resp.Conversation.ID)
		return err
	}
	if !updated {
		// Task was canceled or finalized while CreateConversation was in flight.
		_ = b.CancelConversation(ctx, resp.Conversation.ID)
		return nil
	}
	return nil
}
