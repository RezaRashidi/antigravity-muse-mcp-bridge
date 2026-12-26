package artifacts

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

func (m *Manager) handleUploadInit(w http.ResponseWriter, r *http.Request) {
	if !m.guard.CheckOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden origin"})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
		return
	}
	ip := auth.ClientIP(r)
	if !m.guard.AllowIPRate(ip, "artifact_ip", 60, 180) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate limit exceeded"})
		return
	}
	p, ok := m.guard.Authenticate(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	if !m.guard.AllowRate(p.TokenID, "artifact_upload_init", 10, 20) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "upload init rate limit exceeded"})
		return
	}
	var in struct {
		Filename       string `json:"filename"`
		MimeType       string `json:"mime_type"`
		TotalSize      int64  `json:"total_size"`
		ExpectedSHA256 string `json:"sha256"`
		TaskID         string `json:"task_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	normMIME, _, okMIME := normalizeAllowedMIME(in.MimeType, nil)
	if !okMIME {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "disallowed mime_type"})
		return
	}
	if in.TotalSize <= 0 || in.TotalSize > m.cfg.MaxArtifactBytes {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("total_size must be 1..%d bytes", m.cfg.MaxArtifactBytes)})
		return
	}
	if active, err := m.store.CountActiveUploads(p.Role); err == nil && active >= maxActiveUploadsRole {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many concurrent active upload sessions"})
		return
	}
	if err := m.checkDiskQuota(in.TotalSize); err != nil {
		writeJSON(w, http.StatusInsufficientStorage, map[string]any{"error": err.Error()})
		return
	}
	id := "upl_" + config.RandomHex(10)
	tmpPath := filepath.Join(m.cfg.ArtifactDir, "tmp", id+".part")
	if err := os.WriteFile(tmpPath, nil, 0o600); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to create temp file"})
		return
	}
	u := store.UploadSession{
		ID:             id,
		OwnerRole:      p.Role,
		TaskID:         strings.TrimSpace(in.TaskID),
		Filename:       sanitizeFilename(in.Filename, id),
		MimeType:       normMIME,
		TotalSize:      in.TotalSize,
		ExpectedSHA256: strings.ToLower(strings.TrimSpace(in.ExpectedSHA256)),
		TempPath:       tmpPath,
	}
	if err := m.store.CreateUpload(u); err != nil {
		_ = os.Remove(tmpPath)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to create upload session"})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"upload_id":  id,
		"chunk_size": defaultChunkSize,
		"upload_url": fmt.Sprintf("%s/artifacts/uploads/%s", m.cfg.PublicURL, id),
	})
}

func (m *Manager) handleUploadByID(w http.ResponseWriter, r *http.Request) {
	if !m.guard.CheckOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden origin"})
		return
	}
	ip := auth.ClientIP(r)
	if !m.guard.AllowIPRate(ip, "artifact_ip", 90, 240) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate limit exceeded"})
		return
	}
	p, ok := m.guard.Authenticate(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	if !m.guard.AllowRate(p.TokenID, "artifact_upload_chunk", 30, 120) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "upload rate limit exceeded"})
		return
	}
	tail := strings.TrimPrefix(r.URL.Path, "/artifacts/uploads/")
	if strings.HasSuffix(tail, "/complete") {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "POST required"})
			return
		}
		m.handleUploadComplete(w, r, p, strings.TrimSuffix(tail, "/complete"))
		return
	}
	uploadID := strings.Trim(tail, "/")
	if !strings.HasPrefix(uploadID, "upl_") || len(uploadID) > 64 || strings.Contains(uploadID, "/") {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "upload not found"})
		return
	}

	unlock := m.lockUpload(uploadID)
	defer unlock()

	u, err := m.store.GetUpload(uploadID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "upload not found"})
		return
	}
	if u.OwnerRole != p.Role && p.Role != config.RoleAdmin {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	if r.Method == http.MethodHead || r.Method == http.MethodGet {
		w.Header().Set("Upload-Offset", strconv.FormatInt(u.ReceivedBytes, 10))
		w.Header().Set("Upload-Length", strconv.FormatInt(u.TotalSize, 10))
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.Method != http.MethodPut && r.Method != http.MethodPatch {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "PUT or HEAD required"})
		return
	}
	offStr := strings.TrimSpace(r.URL.Query().Get("offset"))
	if offStr == "" {
		offStr = strings.TrimSpace(r.Header.Get("Upload-Offset"))
	}
	offset, err := strconv.ParseInt(offStr, 10, 64)
	if err != nil || offset != u.ReceivedBytes {
		w.Header().Set("Upload-Offset", strconv.FormatInt(u.ReceivedBytes, 10))
		writeJSON(w, http.StatusConflict, map[string]any{"error": "offset mismatch", "expected_offset": u.ReceivedBytes})
		return
	}
	remain := u.TotalSize - u.ReceivedBytes
	limit := min(remain, maxSingleUploadBytes)
	f, err := os.OpenFile(u.TempPath, os.O_WRONLY, 0o600)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "open temp failed"})
		return
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "seek failed"})
		return
	}
	n, err := io.Copy(f, io.LimitReader(r.Body, limit+1))
	if err != nil {
		_ = f.Truncate(offset)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "chunk read failed"})
		return
	}
	if n == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "empty chunk"})
		return
	}
	if n > limit {
		_ = f.Truncate(offset)
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "chunk exceeds allowed chunk/total size"})
		return
	}
	newOff := offset + n
	if err := m.store.UpdateUploadOffset(u.ID, newOff); err != nil {
		_ = f.Truncate(offset)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to update upload offset"})
		return
	}
	w.Header().Set("Upload-Offset", strconv.FormatInt(newOff, 10))
	writeJSON(w, http.StatusOK, map[string]any{"upload_id": u.ID, "offset": newOff, "total_size": u.TotalSize})
}

func (m *Manager) handleUploadComplete(w http.ResponseWriter, r *http.Request, p auth.Principal, uploadID string) {
	if !strings.HasPrefix(uploadID, "upl_") || len(uploadID) > 64 || strings.Contains(uploadID, "/") {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "upload not found"})
		return
	}
	unlock := m.lockUpload(uploadID)
	defer unlock()

	u, err := m.store.GetUpload(uploadID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "upload not found"})
		return
	}
	if u.OwnerRole != p.Role && p.Role != config.RoleAdmin {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	if u.ReceivedBytes != u.TotalSize {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "incomplete upload", "received": u.ReceivedBytes, "total_size": u.TotalSize})
		return
	}
	f, err := os.Open(u.TempPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "temp missing"})
		return
	}
	headBuf := make([]byte, sniffWindow)
	hn, readErr := io.ReadFull(f, headBuf)
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		_ = f.Close()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "read failed"})
		return
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		_ = f.Close()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "seek failed"})
		return
	}
	h := sha256.New()
	_, copyErr := io.Copy(h, f)
	_ = f.Close()
	if copyErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "hash failed"})
		return
	}
	actualSHA := hex.EncodeToString(h.Sum(nil))
	if u.ExpectedSHA256 != "" && !strings.EqualFold(actualSHA, u.ExpectedSHA256) {
		_ = os.Remove(u.TempPath)
		_ = m.store.DeleteUpload(u.ID)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "sha256 mismatch", "actual": actualSHA})
		return
	}
	normMIME, ext, okMIME := normalizeAllowedMIME(u.MimeType, headBuf[:hn])
	if !okMIME {
		_ = os.Remove(u.TempPath)
		_ = m.store.DeleteUpload(u.ID)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "content failed MIME validation"})
		return
	}
	artID := "art_" + config.RandomHex(10)
	finalPath := filepath.Join(m.cfg.ArtifactDir, "files", artID+ext)
	if err := os.Rename(u.TempPath, finalPath); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "finalize failed"})
		return
	}
	art := store.Artifact{
		ID:        artID,
		OwnerRole: u.OwnerRole,
		TaskID:    u.TaskID,
		Filename:  sanitizeFilename(u.Filename, artID+ext),
		MimeType:  normMIME,
		SizeBytes: u.TotalSize,
		SHA256:    actualSHA,
		DiskPath:  finalPath,
	}
	if err := m.store.SaveArtifact(art); err != nil {
		_ = os.Remove(finalPath)
		_ = m.store.DeleteUpload(u.ID)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to persist artifact"})
		return
	}
	_ = m.store.DeleteUpload(u.ID)
	view := m.View(&art, p.Role)
	m.store.LogAudit(p.Role, p.TokenID, auth.ClientIP(r), "artifact_complete", u.TaskID, "ok", artID)
	writeJSON(w, http.StatusCreated, view)
}
