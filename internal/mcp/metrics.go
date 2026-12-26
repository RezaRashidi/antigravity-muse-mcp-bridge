package mcp

import (
	"encoding/json"
	"net/http"

	"agy-muse-mcp/internal/config"
)

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !s.guard.CheckOrigin(r) {
		writeRPCErrorHTTP(w, http.StatusForbidden, nil, -32000, "forbidden origin")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	ip := s.guard.ClientIP(r)
	if s.guard.IsAuthBlocked(ip) {
		writeRPCErrorHTTP(w, http.StatusTooManyRequests, nil, -32002, "too many authentication failures")
		return
	}
	p, ok, staleValidSig := s.guard.AuthenticateDetailed(r)
	if !ok {
		if !s.guard.AllowIPRate(ip, "metrics_unauth_ip", 30, 60) || (!staleValidSig && !s.guard.AllowAuthFailRate(ip, 15, 30)) {
			writeRPCErrorHTTP(w, http.StatusTooManyRequests, nil, -32002, "too many authentication failures")
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="agy-muse-mcp"`)
		writeRPCErrorHTTP(w, http.StatusUnauthorized, nil, -32001, "unauthorized")
		return
	}
	if p.Role != config.RoleAdmin {
		writeRPCErrorHTTP(w, http.StatusForbidden, nil, -32001, "admin role required")
		return
	}
	if !s.guard.AllowRate(p.TokenID, "metrics_req", 30, 60) {
		writeRPCErrorHTTP(w, http.StatusTooManyRequests, nil, -32002, "rate limit exceeded")
		return
	}
	snap, err := s.store.MetricsSnapshot()
	if err != nil {
		writeRPCErrorHTTP(w, http.StatusInternalServerError, nil, -32000, "metrics query failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(snap)
}
