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
	"time"

	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

// SignedURL generates an HKDF domain-separated HMAC-SHA256 expiring download URL without exposing Bearer tokens.
func (m *Manager) SignedURL(id string, exp time.Time) string {
	expUnix := strconv.FormatInt(exp.Unix(), 10)
	sig := m.guard.SignDomain(auth.DomainArtifact, "artifact:"+id+":"+expUnix, 0)
	return fmt.Sprintf("%s/artifacts/%s?exp=%s&sig=%s", m.cfgNow().PublicURL, id, expUnix, sig)
}

func (m *Manager) verifySig(id, expUnix, gotSig string) bool {
	ts, err := strconv.ParseInt(expUnix, 10, 64)
	if err != nil || time.Now().Unix() > ts {
		return false
	}
	return m.guard.VerifyDomain(auth.DomainArtifact, "artifact:"+id+":"+expUnix, gotSig, 0)
}

func (m *Manager) handleArtifactsRoot(w http.ResponseWriter, r *http.Request) {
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
	if m.guard.IsAuthBlocked(ip) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many authentication failures"})
		return
	}
	p, ok, staleValidSig := m.guard.AuthenticateDetailed(r)
	if !ok {
		if !staleValidSig && !m.guard.AllowAuthFailRate(ip, 15, 30) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many authentication failures"})
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	if !m.guard.AllowRate(p.TokenID, "artifact_upload", 15, 30) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "upload rate limit exceeded"})
		return
	}
	if r.ContentLength > maxSingleUploadBytes+multipartOverheadBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "file exceeds 32 MiB single upload limit; use /artifacts/uploads for chunked upload"})
		return
	}

	// Pre-validate query/header task_id before any disk write so scoped tokens fail fast.
	preTaskID := strings.TrimSpace(r.URL.Query().Get("task_id"))
	if preTaskID == "" {
		preTaskID = strings.TrimSpace(r.Header.Get("X-Task-Id"))
	}
	if preTaskID != "" {
		if p.ScopedTaskID != "" && preTaskID != p.ScopedTaskID {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden task_id for task-scoped token"})
			return
		}
		if err := m.ValidateTaskForRole(preTaskID, p.Role); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
			return
		}
	}

	expectedBytes := int64(maxSingleUploadBytes)
	if r.ContentLength > 0 && r.ContentLength < expectedBytes {
		expectedBytes = r.ContentLength
	}
	releaseDisk, err := m.reserveDisk(expectedBytes)
	if err != nil {
		writeJSON(w, http.StatusInsufficientStorage, map[string]any{"error": err.Error()})
		return
	}
	defer releaseDisk()
	cfg := m.cfgNow()
	remainingQuota := int64(-1)
	if cfg.MaxArtifactDiskBytes > 0 {
		used, qErr := m.store.TotalStorageBytes()
		if qErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "storage quota check failed"})
			return
		}
		used += max(int64(0), m.inFlightBytes.Load()-expectedBytes)
		remainingQuota = cfg.MaxArtifactDiskBytes - used
		if remainingQuota <= 0 {
			writeJSON(w, http.StatusInsufficientStorage, map[string]any{"error": fmt.Sprintf("%s (%d/%d bytes)", store.ErrQuotaExceeded, used, cfg.MaxArtifactDiskBytes)})
			return
		}
	}

	rc := http.NewResponseController(w)
	r.Body = http.MaxBytesReader(w, r.Body, maxSingleUploadBytes+multipartOverheadBytes)
	mr, err := r.MultipartReader()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid multipart request"})
		return
	}

	var reqMIME, taskID, filename, partMIME, tmpPath, actualSHA string
	taskID = preTaskID
	taskValidated := preTaskID != ""
	var sniffBuf []byte
	var written int64
	hasFile := false

	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	for {
		part, pErr := mr.NextPart()
		if errors.Is(pErr, io.EOF) {
			break
		}
		if pErr != nil {
			var maxErr *http.MaxBytesError
			if errors.As(pErr, &maxErr) {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "file exceeds 32 MiB single upload limit; use /artifacts/uploads for chunked upload"})
				return
			}
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "failed reading multipart stream"})
			return
		}
		switch part.FormName() {
		case "mime_type":
			b, _ := io.ReadAll(io.LimitReader(part, 256))
			reqMIME = strings.TrimSpace(string(b))
			_ = part.Close()
		case "task_id":
			b, _ := io.ReadAll(io.LimitReader(part, 128))
			taskID = strings.TrimSpace(string(b))
			_ = part.Close()
			if p.ScopedTaskID != "" && taskID != p.ScopedTaskID {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden task_id for task-scoped token"})
				return
			}
			if err := m.ValidateTaskForRole(taskID, p.Role); err != nil {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
				return
			}
			taskValidated = true
		case "file":
			if hasFile {
				_ = part.Close()
				continue
			}
			// Require task-scoped tokens to supply task_id via query, header, or earlier multipart field before streaming to disk.
			if p.ScopedTaskID != "" && !taskValidated {
				_ = part.Close()
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "task_id must precede file part (or be passed as query/X-Task-Id) for task-scoped tokens"})
				return
			}
			hasFile = true
			filename = part.FileName()
			partMIME = part.Header.Get("Content-Type")
			tmpPath = filepath.Join(cfg.ArtifactDir, "tmp", "single_"+config.RandomHex(10)+".part")
			dst, oErr := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600) // #nosec G304 -- internal generated path
			if oErr != nil {
				_ = part.Close()
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to create temp file"})
				return
			}
			streamCap := int64(maxSingleUploadBytes)
			if remainingQuota > 0 && remainingQuota < streamCap {
				streamCap = remainingQuota
			}
			h := sha256.New()
			sniff := &limitedCollector{max: sniffWindow}
			dr := newDeadlineReader(part, rc, maxUploadWallDuration)
			n, cErr := io.Copy(io.MultiWriter(dst, h, sniff), io.LimitReader(dr, streamCap+1))
			var syncErr error
			if cErr == nil && n > 0 && n <= maxSingleUploadBytes {
				syncErr = dst.Sync()
			}
			closeErr := dst.Close()
			_ = part.Close()
			if cErr != nil || syncErr != nil || closeErr != nil {
				var maxErr *http.MaxBytesError
				if errors.As(cErr, &maxErr) {
					writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "file exceeds 32 MiB single upload limit; use /artifacts/uploads for chunked upload"})
					return
				}
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "file stream failed"})
				return
			}
			if n > maxSingleUploadBytes {
				writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "file exceeds 32 MiB single upload limit; use /artifacts/uploads for chunked upload"})
				return
			}
			if remainingQuota > 0 && n > remainingQuota {
				writeJSON(w, http.StatusInsufficientStorage, map[string]any{"error": store.ErrQuotaExceeded.Error()})
				return
			}
			written = n
			sniffBuf = sniff.buf
			actualSHA = hex.EncodeToString(h.Sum(nil))
		default:
			_ = part.Close()
		}
	}

	if !hasFile || written == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing or empty 'file' form field"})
		return
	}
	if p.ScopedTaskID != "" && taskID != p.ScopedTaskID {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden task_id for task-scoped token"})
		return
	}
	if !taskValidated {
		if err := m.ValidateTaskForRole(taskID, p.Role); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
			return
		}
	}
	if reqMIME == "" {
		reqMIME = partMIME
	}
	normMIME, ext, okMIME := normalizeAllowedMIME(reqMIME, sniffBuf)
	if !okMIME {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "disallowed mime type"})
		return
	}
	id := "art_" + config.RandomHex(10)
	finalPath := filepath.Join(cfg.ArtifactDir, "files", id+ext)
	if err := os.Rename(tmpPath, finalPath); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to finalize artifact"})
		return
	}
	tmpPath = ""
	now := time.Now()
	_ = os.Chtimes(finalPath, now, now)
	_ = syncDir(filepath.Dir(finalPath))

	art := store.Artifact{
		ID:        id,
		OwnerRole: p.Role,
		TaskID:    taskID,
		Filename:  sanitizeFilename(filename, id+ext),
		MimeType:  normMIME,
		SizeBytes: written,
		SHA256:    actualSHA,
		DiskPath:  finalPath,
	}
	if err := m.store.SaveArtifactAtomic(art, cfg.MaxArtifactDiskBytes, ""); err != nil {
		_ = os.Remove(finalPath)
		_ = syncDir(filepath.Dir(finalPath))
		if errors.Is(err, store.ErrQuotaExceeded) {
			writeJSON(w, http.StatusInsufficientStorage, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "failed to persist artifact"})
		return
	}
	view := m.View(&art, p.Role)
	m.store.LogAudit(p.Role, p.TokenID, ip, "artifact_upload", taskID, "ok", view.ID)
	writeJSON(w, http.StatusCreated, view)
}

type limitedCollector struct {
	buf []byte
	max int
}

func (l *limitedCollector) Write(p []byte) (int, error) {
	if rem := l.max - len(l.buf); rem > 0 {
		if len(p) > rem {
			l.buf = append(l.buf, p[:rem]...)
		} else {
			l.buf = append(l.buf, p...)
		}
	}
	return len(p), nil
}

func (m *Manager) handleArtifactDownload(w http.ResponseWriter, r *http.Request) {
	if !m.guard.CheckOrigin(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden origin"})
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "GET required"})
		return
	}
	ip := m.guard.ClientIP(r)
	if !m.guard.AllowIPRate(ip, "artifact_dl", 60, 240) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "download rate limit exceeded"})
		return
	}
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/artifacts/"), "/")
	if !strings.HasPrefix(id, "art_") || len(id) > 64 || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	sigOK := m.verifySig(id, r.URL.Query().Get("exp"), r.URL.Query().Get("sig"))
	var principal auth.Principal
	if !sigOK {
		// Only apply shared Bearer auth lockout when an Authorization header is actually presented,
		// so expired signed URLs in browser UIs never lock out valid POST /mcp calls from the same IP.
		if strings.TrimSpace(r.Header.Get("Authorization")) == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid or expired artifact signature"})
			return
		}
		if m.guard.IsAuthBlocked(ip) {
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many authentication failures"})
			return
		}
		var authOK, staleValidSig bool
		principal, authOK, staleValidSig = m.guard.AuthenticateDetailed(r)
		if !authOK {
			if !staleValidSig && !m.guard.AllowAuthFailRate(ip, 15, 30) {
				writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "too many authentication failures"})
				return
			}
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid or expired artifact signature"})
			return
		}
	}
	art, err := m.store.GetArtifact(id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "internal storage error"})
		return
	}
	if sigOK && m.store.IsArtifactRevokedByCanceledTask(art) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "artifact URL revoked for canceled task"})
		return
	}
	if !sigOK && (!m.store.CanRoleAccessArtifact(art, principal.Role) || (principal.ScopedTaskID != "" && !m.store.CanTaskAccessArtifact(art, principal.ScopedTaskID))) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
		return
	}

	filesRoot, err := os.OpenRoot(filepath.Join(m.cfgNow().ArtifactDir, "files"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer filesRoot.Close()

	baseName := filepath.Base(art.DiskPath)
	f, err := filesRoot.Open(baseName)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}

	dw := newDeadlineWriter(w, maxDownloadWallTimeout)
	ct := art.MimeType
	if strings.HasPrefix(ct, "text/") && !strings.Contains(ct, "charset=") {
		ct += "; charset=utf-8"
	}
	dw.Header().Set("Content-Type", ct)
	dw.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, art.Filename))
	dw.Header().Set("X-Content-Type-Options", "nosniff")
	dw.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	dw.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	dw.Header().Set("Referrer-Policy", "no-referrer")
	dw.Header().Set("Cache-Control", "private, no-store")
	if r.Method == http.MethodGet {
		if sigOK {
			m.store.LogAudit("signed_url", "", ip, "artifact_download_signed", art.TaskID, "ok", art.ID)
		} else {
			m.store.LogAudit(principal.Role, principal.TokenID, ip, "artifact_download", art.TaskID, "ok", art.ID)
		}
	}
	http.ServeContent(dw, r, art.Filename, st.ModTime(), f)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
