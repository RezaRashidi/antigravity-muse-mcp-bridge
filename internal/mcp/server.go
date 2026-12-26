// Package mcp implements the Streamable HTTP MCP endpoint (POST /mcp) with protocol
// negotiation (2025-11-25, 2025-06-18, 2025-03-26), principal-bound HMAC sessions, and RBAC.
package mcp

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"agy-muse-mcp/internal/agy"
	"agy-muse-mcp/internal/artifacts"
	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

var supportedProtocolVersions = map[string]bool{
	"2025-11-25": true,
	"2025-06-18": true,
	"2025-03-26": true,
}

const defaultProtocolVersion = "2025-11-25"

// Server handles JSON-RPC 2.0 MCP requests over Streamable HTTP.
type Server struct {
	cfg   *config.Config
	store *store.Store
	guard *auth.Guard
	art   *artifacts.Manager
	agy   *agy.Bridge
	bgWG  sync.WaitGroup
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// NewServer constructs an MCP Streamable HTTP server.
func NewServer(cfg *config.Config, st *store.Store, guard *auth.Guard, art *artifacts.Manager, bridge *agy.Bridge) *Server {
	return &Server{
		cfg:   cfg,
		store: st,
		guard: guard,
		art:   art,
		agy:   bridge,
	}
}

// Wait blocks until any detached background tasks (e.g. post-delivery archive) finish.
func (s *Server) Wait() {
	s.bgWG.Wait()
}

// RegisterRoutes mounts /mcp and /healthz cleanly without redirects.
func (s *Server) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/mcp", s.handleMCP)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(`{"ok":true,"service":"agy-muse-mcp"}`))
	})
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	if !s.guard.CheckOrigin(r) {
		writeRPCErrorHTTP(w, http.StatusForbidden, nil, -32000, "forbidden origin")
		return
	}
	ip := auth.ClientIP(r)
	if !s.guard.AllowIPRate(ip, "mcp_ip", 120, 300) {
		writeRPCErrorHTTP(w, http.StatusTooManyRequests, nil, -32002, "rate limit exceeded")
		return
	}
	// Per Streamable HTTP spec: GET /mcp returns 405 when server does not offer SSE stream.
	if r.Method == http.MethodGet {
		w.Header().Set("Allow", "POST, DELETE")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	p, ok := s.guard.Authenticate(r)
	if !ok {
		if !s.guard.AllowIPRate(ip, "mcp_auth_fail", 15, 30) {
			writeRPCErrorHTTP(w, http.StatusTooManyRequests, nil, -32002, "too many authentication failures")
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="agy-muse-mcp"`)
		writeRPCErrorHTTP(w, http.StatusUnauthorized, nil, -32001, "unauthorized")
		return
	}
	if !s.guard.AllowRate(p.TokenID, "mcp_req", 60, 120) {
		writeRPCErrorHTTP(w, http.StatusTooManyRequests, nil, -32002, "rate limit exceeded")
		return
	}
	if r.Method == http.MethodDelete {
		if sid := strings.TrimSpace(r.Header.Get("Mcp-Session-Id")); sid != "" {
			s.deleteSession(sid, p.TokenID)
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

	var req rpcRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeRPCErrorHTTP(w, http.StatusBadRequest, nil, -32700, "parse error: "+err.Error())
		return
	}
	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		writeRPCErrorHTTP(w, http.StatusBadRequest, req.ID, -32600, "jsonrpc must be 2.0")
		return
	}

	// JSON-RPC notification (no id) -> 202 Accepted per Streamable HTTP spec.
	if len(req.ID) == 0 || string(req.ID) == "null" {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch req.Method {
	case "initialize":
		s.handleInitialize(w, p, req)
	case "ping":
		writeRPCResult(w, req.ID, map[string]any{})
	case "tools/list":
		writeRPCResult(w, req.ID, map[string]any{"tools": s.toolsForRole(p.Role)})
	case "tools/call":
		s.handleToolCall(w, r, p, req)
	default:
		writeRPCErrorHTTP(w, http.StatusOK, req.ID, -32601, "method not found: "+req.Method)
	}
}

func (s *Server) handleInitialize(w http.ResponseWriter, p auth.Principal, req rpcRequest) {
	var in struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(req.Params, &in)
	ver := defaultProtocolVersion
	if supportedProtocolVersions[strings.TrimSpace(in.ProtocolVersion)] {
		ver = strings.TrimSpace(in.ProtocolVersion)
	}
	sid := s.createSession(p)
	w.Header().Set("Mcp-Session-Id", sid)
	writeRPCResult(w, req.ID, map[string]any{
		"protocolVersion": ver,
		"capabilities": map[string]any{
			"tools": map[string]any{"listChanged": false},
		},
		"serverInfo": map[string]any{
			"name":    "agy-muse-mcp",
			"version": config.Version,
		},
		"instructions": s.buildInstructions(p.Role),
	})
}

// createSession issues a stateless HMAC-SHA256 session ID bound to TokenID and SigningSecret
// so client sessions survive service restarts without allowing cross-token hijacking.
func (s *Server) createSession(p auth.Principal) string {
	exp := strconv.FormatInt(time.Now().Add(30*24*time.Hour).Unix(), 10)
	nonce := config.RandomHex(6)
	sig := s.signSession(p.TokenID, exp, nonce)
	return "ses_" + exp + "_" + nonce + "_" + sig
}

func (s *Server) signSession(tokenID, exp, nonce string) string {
	mac := hmac.New(sha256.New, []byte(s.cfg.SigningSecret))
	_, _ = mac.Write([]byte("mcp-ses:" + tokenID + ":" + exp + ":" + nonce))
	return hex.EncodeToString(mac.Sum(nil))[:32]
}

func (s *Server) validateSession(sid, tokenID string) bool {
	_, ok := s.validateSessionExp(sid, tokenID)
	return ok
}

func (s *Server) validateSessionExp(sid, tokenID string) (int64, bool) {
	if s.store.IsSessionRevoked(sid) {
		return 0, false
	}
	parts := strings.Split(sid, "_")
	if len(parts) != 4 || parts[0] != "ses" {
		return 0, false
	}
	expUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || time.Now().Unix() > expUnix {
		return 0, false
	}
	want := []byte(s.signSession(tokenID, parts[1], parts[2]))
	got := []byte(parts[3])
	if len(want) != len(got) || subtle.ConstantTimeCompare(want, got) != 1 {
		return 0, false
	}
	return expUnix, true
}

func (s *Server) deleteSession(sid, tokenID string) {
	expUnix, ok := s.validateSessionExp(sid, tokenID)
	if !ok {
		return
	}
	_ = s.store.RevokeSession(sid, expUnix)
}

func writeRPCResult(w http.ResponseWriter, id json.RawMessage, result any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(rpcResponse{JSONRPC: "2.0", ID: id, Result: result})
}

func writeRPCErrorHTTP(w http.ResponseWriter, httpStatus int, id json.RawMessage, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(httpStatus)
	_ = json.NewEncoder(w).Encode(rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: code, Message: msg},
	})
}

func writeToolOK(w http.ResponseWriter, id json.RawMessage, payload any) {
	raw, _ := json.Marshal(payload)
	writeRPCResult(w, id, map[string]any{
		"content":           []map[string]any{{"type": "text", "text": string(raw)}},
		"structuredContent": payload,
		"isError":           false,
	})
}

func writeToolErr(w http.ResponseWriter, id json.RawMessage, msg string) {
	raw, _ := json.Marshal(map[string]any{"error": msg})
	writeRPCResult(w, id, map[string]any{
		"content": []map[string]any{{"type": "text", "text": string(raw)}},
		"isError": true,
	})
}
