// Package artifacts implements secure single-shot and resumable chunked uploads,
// HMAC-SHA256 signed download URLs, MIME allowlisting, and disk-quota reaping.
package artifacts

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

const (
	defaultChunkSize     = 8 * 1024 * 1024  // 8 MiB chunks stay well under 45s timeout
	maxSingleUploadBytes = 32 * 1024 * 1024 // 32 MiB multipart cap
	defaultSignedURLTTL  = 60 * time.Minute
)

// allowedMIMEs strictly excludes HTML, SVG, JS, and executable formats to prevent Stored XSS.
var allowedMIMEs = map[string]string{
	"image/png":        ".png",
	"image/jpeg":       ".jpg",
	"image/webp":       ".webp",
	"image/gif":        ".gif",
	"audio/mpeg":       ".mp3",
	"audio/mp3":        ".mp3",
	"audio/wav":        ".wav",
	"audio/x-wav":      ".wav",
	"audio/ogg":        ".ogg",
	"audio/mp4":        ".m4a",
	"audio/aac":        ".aac",
	"audio/flac":       ".flac",
	"video/mp4":        ".mp4",
	"video/webm":       ".webm",
	"video/quicktime":  ".mov",
	"application/pdf":  ".pdf",
	"text/plain":       ".txt",
	"text/markdown":    ".md",
	"application/json": ".json",
}

// ArtifactView is the API/MCP representation of an artifact.
type ArtifactView struct {
	ID        string `json:"artifact_id"`
	Filename  string `json:"filename"`
	MimeType  string `json:"mime_type"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
	SignedURL string `json:"signed_url"`
	ExpiresAt string `json:"expires_at"`
	LocalPath string `json:"local_path,omitempty"` // Only populated for role=antigravity/admin
}

// Manager handles artifact persistence, HTTP endpoints, and background reaping.
type Manager struct {
	cfg      *config.Config
	store    *store.Store
	guard    *auth.Guard
	uploadMu sync.Mutex
}

// NewManager creates an artifact Manager and ensures storage directories exist.
func NewManager(cfg *config.Config, st *store.Store, guard *auth.Guard) (*Manager, error) {
	if err := os.MkdirAll(filepath.Join(cfg.ArtifactDir, "files"), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir artifacts/files: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(cfg.ArtifactDir, "tmp"), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir artifacts/tmp: %w", err)
	}
	return &Manager{cfg: cfg, store: st, guard: guard}, nil
}

// RegisterRoutes mounts /artifacts endpoints on mux.
func (m *Manager) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/artifacts", m.handleArtifactsRoot)
	mux.HandleFunc("/artifacts/uploads", m.handleUploadInit)
	mux.HandleFunc("/artifacts/uploads/", m.handleUploadByID)
	mux.HandleFunc("/artifacts/", m.handleArtifactDownload)
}

// SaveBytes saves raw bytes (e.g. from local image generation) as a managed artifact.
func (m *Manager) SaveBytes(ownerRole, taskID, filename, mimeType string, data []byte) (*ArtifactView, error) {
	normMIME, ext, ok := normalizeAllowedMIME(mimeType, data)
	if !ok {
		return nil, fmt.Errorf("disallowed mime type %q", mimeType)
	}
	if int64(len(data)) > m.cfg.MaxArtifactBytes {
		return nil, fmt.Errorf("artifact exceeds max size %d bytes", m.cfg.MaxArtifactBytes)
	}
	id := "art_" + config.RandomHex(10)
	diskPath := filepath.Join(m.cfg.ArtifactDir, "files", id+ext)
	if err := os.WriteFile(diskPath, data, 0o600); err != nil {
		return nil, fmt.Errorf("write artifact: %w", err)
	}
	sum := sha256.Sum256(data)
	art := store.Artifact{
		ID:        id,
		OwnerRole: ownerRole,
		TaskID:    taskID,
		Filename:  sanitizeFilename(filename, id+ext),
		MimeType:  normMIME,
		SizeBytes: int64(len(data)),
		SHA256:    hex.EncodeToString(sum[:]),
		DiskPath:  diskPath,
	}
	if err := m.store.SaveArtifact(art); err != nil {
		_ = os.Remove(diskPath)
		return nil, err
	}
	v := m.View(&art, ownerRole)
	return &v, nil
}

// SaveFromFile validates a local file path against the strict allowlist, streams it into
// managed artifact storage with SHA-256 hashing and MIME/magic-byte verification, and returns its view.
func (m *Manager) SaveFromFile(ownerRole, taskID, localPath, filename, mimeType string) (*ArtifactView, error) {
	cleaned := strings.TrimSpace(localPath)
	if cleaned == "" || !filepath.IsAbs(cleaned) {
		return nil, fmt.Errorf("local_path must be an absolute path")
	}
	realPath, err := filepath.EvalSymlinks(filepath.Clean(cleaned))
	if err != nil {
		return nil, fmt.Errorf("resolve local_path: %w", err)
	}
	if !m.isAllowedLocalPath(realPath) {
		return nil, fmt.Errorf("local_path is outside allowed artifact directories or blocked by denylist")
	}
	st, err := os.Stat(realPath)
	if err != nil {
		return nil, fmt.Errorf("stat local_path: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("local_path must be a regular file")
	}
	if st.Size() <= 0 || st.Size() > m.cfg.MaxArtifactBytes {
		return nil, fmt.Errorf("file size must be 1..%d bytes", m.cfg.MaxArtifactBytes)
	}

	src, err := os.Open(realPath)
	if err != nil {
		return nil, fmt.Errorf("open local_path: %w", err)
	}
	defer src.Close()

	headBuf := make([]byte, 512)
	hn, _ := io.ReadFull(src, headBuf)
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seek local_path: %w", err)
	}
	reqMIME := strings.TrimSpace(mimeType)
	if reqMIME == "" {
		if extMIME := mime.TypeByExtension(strings.ToLower(filepath.Ext(realPath))); extMIME != "" {
			reqMIME = extMIME
		}
	}
	normMIME, ext, ok := normalizeAllowedMIME(reqMIME, headBuf[:hn])
	if !ok {
		return nil, fmt.Errorf("disallowed mime type for file %q", filepath.Base(realPath))
	}

	id := "art_" + config.RandomHex(10)
	diskPath := filepath.Join(m.cfg.ArtifactDir, "files", id+ext)
	dst, err := os.OpenFile(diskPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create artifact file: %w", err)
	}
	h := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(dst, h), io.LimitReader(src, m.cfg.MaxArtifactBytes+1))
	closeErr := dst.Close()
	if copyErr != nil || closeErr != nil || written > m.cfg.MaxArtifactBytes {
		_ = os.Remove(diskPath)
		return nil, fmt.Errorf("copy artifact failed")
	}

	if strings.TrimSpace(filename) == "" {
		filename = filepath.Base(realPath)
	}
	art := store.Artifact{
		ID:        id,
		OwnerRole: ownerRole,
		TaskID:    strings.TrimSpace(taskID),
		Filename:  sanitizeFilename(filename, id+ext),
		MimeType:  normMIME,
		SizeBytes: written,
		SHA256:    hex.EncodeToString(h.Sum(nil)),
		DiskPath:  diskPath,
	}
	if err := m.store.SaveArtifact(art); err != nil {
		_ = os.Remove(diskPath)
		return nil, err
	}
	v := m.View(&art, ownerRole)
	return &v, nil
}

func (m *Manager) isAllowedLocalPath(realPath string) bool {
	lower := strings.ToLower(filepath.ToSlash(realPath))
	base := strings.ToLower(filepath.Base(realPath))
	if strings.Contains(lower, "/.system_generated/") || strings.Contains(lower, "/.ssh/") || strings.Contains(lower, "/.gnupg/") {
		return false
	}
	for _, blocked := range []string{"transcript.jsonl", "transcript_full.jsonl", "mcp_config.json", "config.json", ".env", "id_rsa", "id_ed25519"} {
		if base == blocked || strings.HasPrefix(base, ".env.") {
			return false
		}
	}
	for _, ext := range []string{".key", ".pem", ".p12", ".pfx", ".db", ".sqlite", ".sqlite3"} {
		if strings.HasSuffix(base, ext) {
			return false
		}
	}

	roots := []string{
		filepath.Join(m.cfg.AntigravityHome, "brain"),
		filepath.Join(m.cfg.ArtifactDir, "files"),
	}
	roots = append(roots, m.cfg.AllowedUploadDirs...)
	for _, root := range roots {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		if resolvedRoot, err := filepath.EvalSymlinks(filepath.Clean(root)); err == nil {
			root = resolvedRoot
		} else {
			root = filepath.Clean(root)
		}
		rel, err := filepath.Rel(root, realPath)
		if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

// View builds a signed download view; local_path is strictly withheld from Muse.
func (m *Manager) View(a *store.Artifact, callerRole string) ArtifactView {
	exp := time.Now().UTC().Add(defaultSignedURLTTL)
	v := ArtifactView{
		ID:        a.ID,
		Filename:  a.Filename,
		MimeType:  a.MimeType,
		SizeBytes: a.SizeBytes,
		SHA256:    a.SHA256,
		SignedURL: m.SignedURL(a.ID, exp),
		ExpiresAt: exp.Format(time.RFC3339),
	}
	if callerRole == config.RoleAntigravity || callerRole == config.RoleAdmin {
		v.LocalPath = a.DiskPath
	}
	return v
}

// ResolveViews resolves a list of artifact IDs into role-scoped views.
func (m *Manager) ResolveViews(ids []string, callerRole string) []ArtifactView {
	var out []ArtifactView
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if a, err := m.store.GetArtifact(id); err == nil && a != nil {
			out = append(out, m.View(a, callerRole))
		}
	}
	return out
}

// SignedURL generates an HMAC-SHA256 expiring download URL without exposing Bearer tokens.
func (m *Manager) SignedURL(id string, exp time.Time) string {
	expUnix := strconv.FormatInt(exp.Unix(), 10)
	sig := m.signArtifact(id, expUnix)
	return fmt.Sprintf("%s/artifacts/%s?exp=%s&sig=%s", m.cfg.PublicURL, id, expUnix, sig)
}

func (m *Manager) signArtifact(id, expUnix string) string {
	mac := hmac.New(sha256.New, []byte(m.cfg.SigningSecret))
	_, _ = mac.Write([]byte("artifact:" + id + ":" + expUnix))
	return hex.EncodeToString(mac.Sum(nil))
}

func (m *Manager) verifySig(id, expUnix, gotSig string) bool {
	ts, err := strconv.ParseInt(expUnix, 10, 64)
	if err != nil || time.Now().Unix() > ts {
		return false
	}
	want := []byte(m.signArtifact(id, expUnix))
	got := []byte(strings.ToLower(strings.TrimSpace(gotSig)))
	return len(want) == len(got) && subtle.ConstantTimeCompare(want, got) == 1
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
	p, ok := m.guard.Authenticate(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
		return
	}
	if !m.guard.AllowRate(p.TokenID, "artifact_upload", 15, 30) {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "upload rate limit exceeded"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSingleUploadBytes)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid multipart form: " + err.Error()})
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()
	file, hdr, err := r.FormFile("file")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "missing 'file' form field"})
		return
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, maxSingleUploadBytes+1))
	if err != nil || int64(len(data)) > maxSingleUploadBytes {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "file exceeds 32 MiB single upload limit; use /artifacts/uploads for chunked upload"})
		return
	}
	reqMIME := strings.TrimSpace(r.FormValue("mime_type"))
	if reqMIME == "" {
		reqMIME = hdr.Header.Get("Content-Type")
	}
	taskID := strings.TrimSpace(r.FormValue("task_id"))
	view, err := m.SaveBytes(p.Role, taskID, hdr.Filename, reqMIME, data)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	m.store.LogAudit(p.Role, p.TokenID, auth.ClientIP(r), "artifact_upload", taskID, "ok", view.ID)
	writeJSON(w, http.StatusCreated, view)
}

func (m *Manager) handleArtifactDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "GET required"})
		return
	}
	id := strings.Trim(strings.TrimPrefix(r.URL.Path, "/artifacts/"), "/")
	if !strings.HasPrefix(id, "art_") || len(id) > 64 || strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	// Accept either valid HMAC signed URL OR valid Bearer token.
	sigOK := m.verifySig(id, r.URL.Query().Get("exp"), r.URL.Query().Get("sig"))
	if !sigOK {
		if _, authOK := m.guard.Authenticate(r); !authOK {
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
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	f, err := os.Open(art.DiskPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", art.MimeType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, art.Filename))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	http.ServeContent(w, r, art.Filename, st.ModTime(), f)
}

func normalizeAllowedMIME(raw string, sniff []byte) (string, string, bool) {
	base := strings.ToLower(strings.TrimSpace(strings.Split(raw, ";")[0]))
	if base == "" || base == "application/octet-stream" {
		if len(sniff) > 0 {
			base = strings.ToLower(strings.TrimSpace(strings.Split(http.DetectContentType(sniff), ";")[0]))
		}
	}
	// Block HTML/SVG/JS masquerading as plain text/XML via magic-byte sniff.
	if len(sniff) > 0 {
		detected := strings.ToLower(http.DetectContentType(sniff))
		lowerHead := strings.ToLower(string(sniff))
		if strings.Contains(detected, "text/html") || strings.Contains(detected, "image/svg") || strings.Contains(detected, "javascript") ||
			strings.Contains(lowerHead, "<svg") || strings.Contains(lowerHead, "<!doctype html") || strings.Contains(lowerHead, "<script") {
			return "", "", false
		}
	}
	ext, ok := allowedMIMEs[base]
	return base, ext, ok
}

func sanitizeFilename(name, fallback string) string {
	base := filepath.Base(strings.TrimSpace(name))
	if base == "" || base == "." || base == "/" {
		return fallback
	}
	var sb strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			sb.WriteRune(r)
		} else {
			sb.WriteByte('_')
		}
	}
	out := strings.Trim(sb.String(), "._")
	if out == "" {
		return fallback
	}
	if len(out) > 96 {
		out = out[:96]
	}
	return out
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
