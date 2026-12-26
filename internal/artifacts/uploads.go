package artifacts

import (
	"crypto/sha256"
	"encoding"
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
	"time"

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
	ip := m.guard.ClientIP(r)
	if !m.guard.AllowIPRate(ip, "artifact_upload_ip", 60, 180) {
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
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024))
	if err := dec.Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON"})
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unexpected trailing JSON data"})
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
	if p.ScopedTaskID != "" && strings.TrimSpace(in.TaskID) != p.ScopedTaskID {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden task_id for task-scoped token"})
		return
	}
	if err := m.ValidateTaskForRole(in.TaskID, p.Role); err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		return
	}
	id := "upl_" + config.RandomHex(10)
	tmpPath := filepath.Join(m.cfg.ArtifactDir, "tmp", id+".part")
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
	if err := m.checkFreeDisk(in.TotalSize); err != nil {
		writeJSON(w, http.StatusInsufficientStorage, map[string]any{"error": err.Error()})
		return
	}
	if err := m.store.CreateUploadAtomic(u, maxActiveUploadsRole, m.cfg.MaxArtifactDiskBytes); err != nil {
		switch {
		case errors.Is(err, store.ErrTooManyUploads):
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": err.Error()})
		case errors.Is(err, store.ErrQuotaExceeded):
			writeJSON(w, http.StatusInsufficientStorage, map[string]any{"error": err.Error()})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to create upload session"})
		}
		return
	}
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		_ = m.store.DeleteUpload(id)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to create temp file"})
		return
	}
	_ = f.Close()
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
	ip := m.guard.ClientIP(r)
	if !m.guard.AllowIPRate(ip, "artifact_chunk_ip", 100, 300) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "rate limit exceeded"})
		return
	}
	p, ok := m.guard.Authenticate(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	if !m.guard.AllowRate(p.TokenID, "artifact_upload_chunk", 80, 240) {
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
	if p.ScopedTaskID != "" && u.TaskID != p.ScopedTaskID {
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
	if r.ContentLength > limit {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "chunk exceeds allowed chunk/total size"})
		return
	}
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

	// Maintain incremental SHA-256 hash state across chunks so /complete runs in O(1).
	h := sha256.New()
	canIncremental := offset == 0
	if offset > 0 && len(u.SHAState) > 0 {
		if bu, ok := h.(encoding.BinaryUnmarshaler); ok && bu.UnmarshalBinary(u.SHAState) == nil {
			canIncremental = true
		}
	}

	var sniff *limitedCollector
	writers := []io.Writer{f}
	if canIncremental {
		writers = append(writers, h)
	}
	if offset == 0 {
		sniff = &limitedCollector{max: sniffWindow}
		writers = append(writers, sniff)
	}

	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(5 * time.Minute))

	body := http.MaxBytesReader(w, r.Body, limit)
	n, err := io.Copy(io.MultiWriter(writers...), body)
	if err != nil {
		_ = f.Truncate(offset)
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "chunk exceeds allowed chunk/total size"})
			return
		}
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

	// Fail fast on chunk 0 once we have either the full sniff window or the entire file.
	if offset == 0 && sniff != nil && (len(sniff.buf) >= sniffWindow || newOff == u.TotalSize) {
		if _, _, okMIME := normalizeAllowedMIME(u.MimeType, sniff.buf); !okMIME {
			_ = f.Close()
			_ = os.Remove(u.TempPath)
			_ = m.store.DeleteUpload(u.ID)
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "content failed MIME validation"})
			return
		}
	}

	var shaState []byte
	if canIncremental {
		if bm, ok := h.(encoding.BinaryMarshaler); ok {
			if state, mErr := bm.MarshalBinary(); mErr == nil {
				shaState = state
			}
		}
	}
	if err := m.store.UpdateUploadProgress(u.ID, newOff, shaState); err != nil {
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
	if p.ScopedTaskID != "" && u.TaskID != p.ScopedTaskID {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}
	if u.ReceivedBytes != u.TotalSize {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "incomplete upload", "received": u.ReceivedBytes, "total_size": u.TotalSize})
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Minute))

	f, err := os.Open(u.TempPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "temp missing"})
		return
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() != u.TotalSize {
		_ = f.Close()
		writeJSON(w, http.StatusConflict, map[string]any{"error": "upload file size mismatch"})
		return
	}
	headBuf := make([]byte, sniffWindow)
	hn, readErr := io.ReadFull(f, headBuf)
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		_ = f.Close()
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "read failed"})
		return
	}

	var actualSHA string
	if len(u.SHAState) > 0 {
		h := sha256.New()
		if bu, ok := h.(encoding.BinaryUnmarshaler); ok && bu.UnmarshalBinary(u.SHAState) == nil {
			actualSHA = hex.EncodeToString(h.Sum(nil))
		}
	}
	if actualSHA == "" {
		// Fallback for uploads started before incremental SHA state existed.
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			_ = f.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "seek failed"})
			return
		}
		h := sha256.New()
		written, copyErr := io.Copy(h, f)
		if copyErr != nil || written != u.TotalSize {
			_ = f.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "hash failed"})
			return
		}
		actualSHA = hex.EncodeToString(h.Sum(nil))
	}
	_ = f.Close()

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
	// Refresh mtime on finalized file so the orphan reaper never mistakes a long upload for an old orphan.
	now := time.Now()
	_ = os.Chtimes(finalPath, now, now)
	if err := fsyncFile(finalPath); err != nil {
		if rErr := os.Rename(finalPath, u.TempPath); rErr != nil {
			_ = os.Remove(finalPath)
			_ = m.store.DeleteUpload(u.ID)
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to flush artifact"})
		return
	}
	_ = syncDir(filepath.Dir(finalPath))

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
	if err := m.store.SaveArtifactAtomic(art, m.cfg.MaxArtifactDiskBytes, u.ID); err != nil {
		if errors.Is(err, store.ErrQuotaExceeded) {
			_ = os.Remove(finalPath)
			_ = m.store.DeleteUpload(u.ID)
			writeJSON(w, http.StatusInsufficientStorage, map[string]any{"error": err.Error()})
			return
		}
		// Roll back rename on transient DB errors so the client can retry /complete without re-uploading.
		if rErr := os.Rename(finalPath, u.TempPath); rErr != nil {
			_ = os.Remove(finalPath)
			_ = m.store.DeleteUpload(u.ID)
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to persist artifact"})
		return
	}
	view := m.View(&art, p.Role)
	m.store.LogAudit(p.Role, p.TokenID, m.guard.ClientIP(r), "artifact_complete", u.TaskID, "ok", artID)
	writeJSON(w, http.StatusCreated, view)
}
