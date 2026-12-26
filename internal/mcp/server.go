// Package mcp implements the Streamable HTTP MCP endpoint (POST /mcp) using the official
// github.com/modelcontextprotocol/go-sdk/mcp server with protocol negotiation
// (2025-11-25, 2025-06-18, 2025-03-26), principal-bound HKDF HMAC sessions, and RBAC.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"agy-muse-mcp/internal/agy"
	"agy-muse-mcp/internal/artifacts"
	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

var allowedProtocolVersions = []string{
	"2025-11-25",
	"2025-06-18",
	"2025-03-26",
}

const (
	sessionTTL       = 24 * time.Hour
	maxConcurrentMCP = 32 // Bounds peak buffered RAM (32 * 2 MiB <= 64 MiB)
)

type ctxKey int

const (
	ctxKeyPrincipal ctxKey = iota + 1
	ctxKeyClientIP
)

type callMeta struct {
	p  auth.Principal
	ip string
}

func metaFromCtx(ctx context.Context) callMeta {
	p, _ := ctx.Value(ctxKeyPrincipal).(auth.Principal)
	ip, _ := ctx.Value(ctxKeyClientIP).(string)
	return callMeta{p: p, ip: ip}
}

// Server handles JSON-RPC 2.0 MCP requests over Streamable HTTP backed by the official MCP Go SDK.
type Server struct {
	cfgPtr   atomic.Pointer[config.Config]
	store    *store.Store
	guard    *auth.Guard
	art      *artifacts.Manager
	agy      *agy.Bridge
	srvPtr   atomic.Pointer[map[string]*sdkmcp.Server]
	handler  http.Handler
	reqSem   chan struct{}
	bgCtx    context.Context
	bgCancel context.CancelFunc
	bgMu     sync.RWMutex
	closing  bool
	bgWG     sync.WaitGroup
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcErrorResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Error   *rpcError       `json:"error"`
}

// sessionHeaderWriter delays setting Mcp-Session-Id until the SDK writes a 2xx response.
type sessionHeaderWriter struct {
	http.ResponseWriter
	sessionID string
	wroteHdr  bool
}

func (w *sessionHeaderWriter) WriteHeader(code int) {
	if !w.wroteHdr {
		w.wroteHdr = true
		if w.sessionID != "" && code >= 200 && code < 300 {
			w.ResponseWriter.Header().Set("Mcp-Session-Id", w.sessionID)
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *sessionHeaderWriter) Write(p []byte) (int, error) {
	if !w.wroteHdr {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}

func (s *Server) buildRoleServers() map[string]*sdkmcp.Server {
	servers := make(map[string]*sdkmcp.Server, 3)
	for _, role := range []string{config.RoleMuse, config.RoleAntigravity, config.RoleAdmin} {
		srv := sdkmcp.NewServer(&sdkmcp.Implementation{
			Name:    "agy-muse-mcp",
			Version: config.Version,
		}, &sdkmcp.ServerOptions{
			Instructions:              s.buildInstructions(role),
			Capabilities:              &sdkmcp.ServerCapabilities{Tools: &sdkmcp.ToolCapabilities{ListChanged: false}},
			SupportedProtocolVersions: allowedProtocolVersions,
		})
		s.registerToolsForRole(srv, role)
		servers[role] = srv
	}
	return servers
}

// NewServer constructs an MCP Streamable HTTP server with immutable per-role SDK server instances.
func NewServer(cfg *config.Config, st *store.Store, guard *auth.Guard, art *artifacts.Manager, bridge *agy.Bridge) *Server {
	bgCtx, bgCancel := context.WithCancel(context.Background())
	s := &Server{
		store:    st,
		guard:    guard,
		art:      art,
		agy:      bridge,
		reqSem:   make(chan struct{}, maxConcurrentMCP),
		bgCtx:    bgCtx,
		bgCancel: bgCancel,
	}
	s.cfgPtr.Store(cfg)
	srvs := s.buildRoleServers()
	s.srvPtr.Store(&srvs)
	s.handler = sdkmcp.NewStreamableHTTPHandler(func(r *http.Request) *sdkmcp.Server {
		p, _ := r.Context().Value(ctxKeyPrincipal).(auth.Principal)
		return (*s.srvPtr.Load())[p.Role]
	}, &sdkmcp.StreamableHTTPOptions{
		Stateless:    true,
		JSONResponse: true,
		// Reverse-proxy deployments connect over loopback with public Host headers;
		// Host/Origin/Sec-Fetch-Site validation is enforced strictly by auth.Guard before calling handler.
		DisableLocalhostProtection: true,
	})
	return s
}

func (s *Server) cfgNow() *config.Config {
	return s.cfgPtr.Load()
}

// UpdateConfig atomically swaps the live runtime configuration snapshot and rebuilds tool schemas if URLs/paths changed.
func (s *Server) UpdateConfig(cfg *config.Config) {
	if cfg == nil {
		return
	}
	old := s.cfgPtr.Load()
	s.cfgPtr.Store(cfg)
	if old == nil || old.PublicURL != cfg.PublicURL || old.AntigravityHome != cfg.AntigravityHome {
		srvs := s.buildRoleServers()
		s.srvPtr.Store(&srvs)
	}
}

func (s *Server) registerToolsForRole(srv *sdkmcp.Server, role string) {
	handlers := map[string]sdkmcp.ToolHandler{
		"create_task":        s.toolCreateTask,
		"get_task":           s.toolGetTask,
		"wait_task_result":   s.toolWaitTaskResult,
		"list_tasks":         s.toolListTasks,
		"list_topics":        s.toolListTopics,
		"post_task_message":  s.toolPostMessage,
		"request_input":      s.toolRequestInput,
		"heartbeat_task":     s.toolHeartbeat,
		"deliver_result":     s.toolDeliverResult,
		"cancel_task":        s.toolCancelTask,
		"upload_artifact":    s.toolUploadArtifact,
		"wait_for_task":      s.toolWaitForTask,
		"agy_generate_image": s.toolGenerateImage,
	}
	for _, def := range s.toolsForRole(role) {
		h, ok := handlers[def.Name]
		if !ok {
			continue
		}
		srv.AddTool(&sdkmcp.Tool{
			Name:        def.Name,
			Description: def.Description,
			InputSchema: def.InputSchema,
		}, h)
	}
}

func (s *Server) goBackground(fn func(context.Context)) {
	s.bgMu.RLock()
	if s.closing {
		s.bgMu.RUnlock()
		return
	}
	bgCtx := s.bgCtx
	s.bgWG.Add(1)
	s.bgMu.RUnlock()
	go func() {
		defer s.bgWG.Done()
		fn(bgCtx)
	}()
}

// Wait blocks new background spawns, cancels active background context, and waits until detached tasks finish.
func (s *Server) Wait() {
	s.bgMu.Lock()
	s.closing = true
	cancel := s.bgCancel
	s.bgMu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.bgWG.Wait()
}

// RegisterRoutes mounts /mcp, /healthz, and admin /metrics cleanly without redirects.
func (s *Server) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/mcp", s.handleMCP)
	mux.HandleFunc("/metrics", s.handleMetrics)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if !s.guard.AllowIPRate(s.guard.ClientIP(r), "healthz_ip", 60, 120) {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := s.store.Ping(ctx); err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"ok":false,"service":"agy-muse-mcp"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true,"service":"agy-muse-mcp"}`))
	})
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if !s.guard.CheckOrigin(r) {
		writeRPCErrorHTTP(w, http.StatusForbidden, nil, -32000, "forbidden origin")
		return
	}
	ip := s.guard.ClientIP(r)
	// Per Streamable HTTP spec: GET /mcp returns 405 when server does not offer SSE stream.
	if r.Method == http.MethodGet {
		w.Header().Set("Allow", "POST, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if s.guard.IsAuthBlocked(ip) {
		writeRPCErrorHTTP(w, http.StatusTooManyRequests, nil, -32002, "too many authentication failures")
		return
	}
	p, ok, staleValidSig := s.guard.AuthenticateDetailed(r)
	if !ok {
		// Always rate-limit unauthenticated requests per IP even on staleValidSig so expired amt.* tokens cannot flood SQLite/HMAC.
		if !s.guard.AllowIPRate(ip, "mcp_unauth_ip", 60, 120) || (!staleValidSig && !s.guard.AllowAuthFailRate(ip, 15, 30)) {
			writeRPCErrorHTTP(w, http.StatusTooManyRequests, nil, -32002, "too many authentication failures")
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="agy-muse-mcp"`)
		writeRPCErrorHTTP(w, http.StatusUnauthorized, nil, -32001, "unauthorized")
		return
	}
	if !s.guard.AllowIPRate(ip, "mcp_ip", 240, 600) || !s.guard.AllowRate(p.TokenID, "mcp_req", 60, 120) {
		writeRPCErrorHTTP(w, http.StatusTooManyRequests, nil, -32002, "rate limit exceeded")
		return
	}
	if r.Method == http.MethodDelete {
		if !s.guard.AllowRate(p.TokenID, "mcp_del", 10, 10) {
			writeRPCErrorHTTP(w, http.StatusTooManyRequests, nil, -32002, "session revoke rate limit exceeded")
			return
		}
		if sid := strings.TrimSpace(r.Header.Get("Mcp-Session-Id")); sid != "" {
			if err := s.deleteSession(sid, p.TokenID); err != nil {
				writeRPCErrorHTTP(w, http.StatusInternalServerError, nil, -32000, "failed to revoke session")
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if sid := strings.TrimSpace(r.Header.Get("Mcp-Session-Id")); sid != "" {
		if !s.validateSession(sid, p.TokenID) {
			writeRPCErrorHTTP(w, http.StatusNotFound, nil, -32003, "invalid or expired Mcp-Session-Id")
			return
		}
		w.Header().Set("Mcp-Session-Id", sid)
	}

	semReleased := false
	releaseSem := func() {
		if !semReleased {
			semReleased = true
			<-s.reqSem
		}
	}
	select {
	case s.reqSem <- struct{}{}:
		defer releaseSem()
	default:
		writeRPCErrorHTTP(w, http.StatusServiceUnavailable, nil, -32002, "server busy")
		return
	}

	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeRPCErrorHTTP(w, http.StatusRequestEntityTooLarge, nil, -32600, "request body exceeds 2 MiB limit")
			return
		}
		writeRPCErrorHTTP(w, http.StatusBadRequest, nil, -32700, "parse error: invalid request body")
		return
	}
	var env struct {
		ID      json.RawMessage `json:"id"`
		JSONRPC string          `json:"jsonrpc"`
		Method  string          `json:"method"`
		Params  struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	// Single-pass json.Unmarshal rejects both syntax errors and trailing non-whitespace tokens.
	if err := json.Unmarshal(raw, &env); err != nil {
		writeRPCErrorHTTP(w, http.StatusBadRequest, nil, -32700, "parse error: invalid JSON")
		return
	}
	if env.JSONRPC != "" && env.JSONRPC != "2.0" {
		writeRPCErrorHTTP(w, http.StatusBadRequest, env.ID, -32600, "jsonrpc must be 2.0")
		return
	}
	// Release reqSem before long-polls or slow I/O tools (which enforce their own semaphores/rate limits)
	// so concurrent waits or image generations can never deadlock deliver_result/cancel_task.
	if env.Method == "tools/call" {
		switch env.Params.Name {
		case "wait_for_task", "wait_task_result", "agy_generate_image", "upload_artifact":
			releaseSem()
		}
	}
	pendingSID := ""
	trimmedID := bytes.TrimSpace(env.ID)
	if env.Method == "initialize" && len(trimmedID) > 0 && !bytes.Equal(trimmedID, []byte("null")) {
		if !s.guard.AllowRate(p.TokenID, "mcp_init", 10, 10) {
			writeRPCErrorHTTP(w, http.StatusTooManyRequests, env.ID, -32002, "initialize rate limit exceeded")
			return
		}
		pendingSID = s.createSession(p)
	}

	r2 := r.Clone(context.WithValue(context.WithValue(r.Context(), ctxKeyPrincipal, p), ctxKeyClientIP, ip))
	// Strip Mcp-Session-Id after our own HMAC+revocation validation so the Stateless SDK handler does not reject it with 404 "session not found".
	r2.Header.Del("Mcp-Session-Id")
	r2.Body = &releaseOnEOFBody{r: bytes.NewReader(raw)}
	r2.ContentLength = int64(len(raw))
	raw = nil
	if r2.Header.Get("Content-Type") == "" {
		r2.Header.Set("Content-Type", "application/json")
	}
	accept := strings.ToLower(r2.Header.Get("Accept"))
	if !strings.Contains(accept, "application/json") || !strings.Contains(accept, "text/event-stream") {
		r2.Header.Set("Accept", "application/json, text/event-stream")
	}
	w.Header().Set("Cache-Control", "no-store")
	if pendingSID != "" {
		s.handler.ServeHTTP(&sessionHeaderWriter{ResponseWriter: w, sessionID: pendingSID}, r2)
		return
	}
	s.handler.ServeHTTP(w, r2)
}

func (s *Server) createSession(p auth.Principal) string {
	exp := strconv.FormatInt(time.Now().Add(sessionTTL).Unix(), 10)
	nonce := config.RandomHex(6)
	sig := s.guard.SignDomain(auth.DomainSession, "mcp-ses:"+p.TokenID+":"+exp+":"+nonce, 32)
	return "ses_" + exp + "_" + nonce + "_" + sig
}

func (s *Server) validateSession(sid, tokenID string) bool {
	_, ok := s.validateSessionExp(sid, tokenID)
	return ok
}

func (s *Server) validateSessionExp(sid, tokenID string) (int64, bool) {
	parts := strings.Split(sid, "_")
	if len(parts) != 4 || parts[0] != "ses" {
		return 0, false
	}
	expUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || time.Now().Unix() > expUnix {
		return 0, false
	}
	if !s.guard.VerifyDomain(auth.DomainSession, "mcp-ses:"+tokenID+":"+parts[1]+":"+parts[2], parts[3], 32) {
		return 0, false
	}
	if s.store.IsSessionRevoked(sid) {
		return 0, false
	}
	return expUnix, true
}

func (s *Server) deleteSession(sid, tokenID string) error {
	expUnix, ok := s.validateSessionExp(sid, tokenID)
	if !ok {
		return nil
	}
	return s.store.RevokeSession(sid, expUnix)
}

func writeRPCErrorHTTP(w http.ResponseWriter, httpStatus int, id json.RawMessage, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(httpStatus)
	_ = json.NewEncoder(w).Encode(rpcErrorResp{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: code, Message: msg},
	})
}

func toolOK(payload any) (*sdkmcp.CallToolResult, error) {
	raw, _ := json.Marshal(payload)
	return &sdkmcp.CallToolResult{
		Content:           []sdkmcp.Content{&sdkmcp.TextContent{Text: string(raw)}},
		StructuredContent: payload,
		IsError:           false,
	}, nil
}

func toolErr(msg string) (*sdkmcp.CallToolResult, error) {
	raw, _ := json.Marshal(map[string]any{"error": auth.Redact(msg)})
	return &sdkmcp.CallToolResult{
		Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: string(raw)}},
		IsError: true,
	}, nil
}

func checkScopedTask(p auth.Principal, taskID string) bool {
	return p.ScopedTaskID == "" || p.ScopedTaskID == taskID
}

type releaseOnEOFBody struct {
	r *bytes.Reader
}

func (b *releaseOnEOFBody) Read(p []byte) (int, error) {
	if b.r == nil {
		return 0, io.EOF
	}
	n, err := b.r.Read(p)
	if err == io.EOF {
		b.r = nil
	}
	return n, err
}

func (b *releaseOnEOFBody) Close() error {
	b.r = nil
	return nil
}
