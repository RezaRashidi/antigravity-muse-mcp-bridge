// Package artifacts implements secure streaming single-shot and resumable chunked uploads,
// HMAC-SHA256 signed download URLs, magic-byte MIME validation, os.OpenRoot path confinement, and reaping.
package artifacts

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"agy-muse-mcp/internal/auth"
	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

const (
	defaultChunkSize       = 8 * 1024 * 1024  // 8 MiB chunks stay well under 45s timeout
	maxSingleUploadBytes   = 32 * 1024 * 1024 // 32 MiB single-file cap
	multipartOverheadBytes = 2 * 1024 * 1024  // extra allowance for multipart framing
	defaultSignedURLTTL    = 60 * time.Minute
	maxActiveUploadsRole   = 20
)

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

type uploadLockEntry struct {
	mu   sync.Mutex
	refs int
}

// Manager handles artifact persistence, HTTP endpoints, and background reaping.
type Manager struct {
	cfg   *config.Config
	store *store.Store
	guard *auth.Guard

	lockMu      sync.Mutex
	uploadLocks map[string]*uploadLockEntry
}

// NewManager creates an artifact Manager and ensures storage directories exist.
func NewManager(cfg *config.Config, st *store.Store, guard *auth.Guard) (*Manager, error) {
	if err := os.MkdirAll(filepath.Join(cfg.ArtifactDir, "files"), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir artifacts/files: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(cfg.ArtifactDir, "tmp"), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir artifacts/tmp: %w", err)
	}
	return &Manager{
		cfg:         cfg,
		store:       st,
		guard:       guard,
		uploadLocks: map[string]*uploadLockEntry{},
	}, nil
}

func (m *Manager) lockUpload(id string) func() {
	m.lockMu.Lock()
	e, ok := m.uploadLocks[id]
	if !ok {
		e = &uploadLockEntry{}
		m.uploadLocks[id] = e
	}
	e.refs++
	m.lockMu.Unlock()

	e.mu.Lock()
	var once sync.Once
	return func() {
		once.Do(func() {
			e.mu.Unlock()
			m.lockMu.Lock()
			e.refs--
			if e.refs <= 0 {
				delete(m.uploadLocks, id)
			}
			m.lockMu.Unlock()
		})
	}
}

func (m *Manager) checkDiskQuota(addBytes int64) error {
	if addBytes <= 0 || m.cfg.MaxArtifactDiskBytes <= 0 {
		return nil
	}
	used, err := m.store.TotalStorageBytes()
	if err != nil {
		return fmt.Errorf("storage quota check failed")
	}
	if used+addBytes > m.cfg.MaxArtifactDiskBytes {
		return fmt.Errorf("artifact disk quota exceeded (%d/%d bytes)", used, m.cfg.MaxArtifactDiskBytes)
	}
	return nil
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
	if len(data) == 0 || int64(len(data)) > m.cfg.MaxArtifactBytes {
		return nil, fmt.Errorf("artifact size must be 1..%d bytes", m.cfg.MaxArtifactBytes)
	}
	sniff := data
	if len(sniff) > sniffWindow {
		sniff = sniff[:sniffWindow]
	}
	normMIME, ext, ok := normalizeAllowedMIME(mimeType, sniff)
	if !ok {
		return nil, fmt.Errorf("disallowed mime type %q", mimeType)
	}
	if err := m.checkDiskQuota(int64(len(data))); err != nil {
		return nil, err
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

// SaveFromFile validates a local file path against the strict allowlist using kernel-enforced
// os.OpenRoot confinement (TOCTOU-safe), verifies magic bytes, and streams it into artifact storage.
func (m *Manager) SaveFromFile(ownerRole, taskID, localPath, filename, mimeType string) (*ArtifactView, error) {
	roots, err := m.allowedUploadRoots(ownerRole, strings.TrimSpace(taskID))
	if err != nil {
		return nil, err
	}
	return m.saveConfinedFile(ownerRole, strings.TrimSpace(taskID), localPath, filename, mimeType, roots, false)
}

// SaveFromDaemonFile safely ingests an image file saved by the local antigravity-daemon.
func (m *Manager) SaveFromDaemonFile(ownerRole, savedPath, filename, mimeType string) (*ArtifactView, error) {
	roots := []string{m.cfg.AntigravityHome, os.TempDir()}
	roots = append(roots, m.cfg.AllowedUploadDirs...)
	return m.saveConfinedFile(ownerRole, "", savedPath, filename, mimeType, roots, true)
}

func (m *Manager) allowedUploadRoots(ownerRole, taskID string) ([]string, error) {
	brainRoot := filepath.Join(m.cfg.AntigravityHome, "brain")
	if taskID != "" && ownerRole == config.RoleAntigravity {
		t, err := m.store.GetTask(taskID)
		if err == nil && t != nil {
			if t.FromRole != ownerRole && t.ToRole != ownerRole {
				return nil, fmt.Errorf("forbidden task_id for upload_artifact")
			}
			if t.AgyConversationID != "" {
				brainRoot = filepath.Join(brainRoot, t.AgyConversationID)
			}
		}
	}
	roots := []string{brainRoot}
	roots = append(roots, m.cfg.AllowedUploadDirs...)
	return roots, nil
}

func (m *Manager) saveConfinedFile(ownerRole, taskID, localPath, filename, mimeType string, roots []string, imagesOnly bool) (*ArtifactView, error) {
	cleaned := strings.TrimSpace(localPath)
	if cleaned == "" || !filepath.IsAbs(cleaned) {
		return nil, fmt.Errorf("local_path must be an absolute path")
	}
	cleanAbs := filepath.Clean(cleaned)
	if isBlockedLocalPath(cleanAbs) {
		return nil, fmt.Errorf("local_path is blocked by denylist")
	}
	realPath, err := filepath.EvalSymlinks(cleanAbs)
	if err != nil {
		return nil, fmt.Errorf("resolve local_path: %w", err)
	}
	if isBlockedLocalPath(realPath) {
		return nil, fmt.Errorf("local_path is blocked by denylist")
	}

	rootDir, relPath, ok := matchConfinedRoot(realPath, roots)
	if !ok {
		return nil, fmt.Errorf("local_path is outside allowed artifact directories")
	}
	rootFS, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, fmt.Errorf("open root dir: %w", err)
	}
	defer rootFS.Close()

	src, err := rootFS.Open(relPath)
	if err != nil {
		return nil, fmt.Errorf("open local_path: %w", err)
	}
	defer src.Close()

	st, err := src.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat local_path: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("local_path must be a regular file")
	}
	if st.Size() <= 0 || st.Size() > m.cfg.MaxArtifactBytes {
		return nil, fmt.Errorf("file size must be 1..%d bytes", m.cfg.MaxArtifactBytes)
	}
	if err := m.checkDiskQuota(st.Size()); err != nil {
		return nil, err
	}

	headBuf := make([]byte, sniffWindow)
	hn, readErr := io.ReadFull(src, headBuf)
	if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("read local_path header: %w", readErr)
	}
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
	if !ok || (imagesOnly && !strings.HasPrefix(normMIME, "image/")) {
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
	if copyErr != nil || closeErr != nil || written == 0 || written > m.cfg.MaxArtifactBytes {
		_ = os.Remove(diskPath)
		return nil, fmt.Errorf("copy artifact failed")
	}

	if strings.TrimSpace(filename) == "" {
		filename = filepath.Base(realPath)
	}
	art := store.Artifact{
		ID:        id,
		OwnerRole: ownerRole,
		TaskID:    taskID,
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

func matchConfinedRoot(realPath string, roots []string) (string, string, bool) {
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
			return root, rel, true
		}
	}
	return "", "", false
}

// ValidateAccess verifies that every artifact ID exists and is accessible by role.
func (m *Manager) ValidateAccess(ids []string, role string) error {
	clean := cleanIDList(ids)
	if len(clean) == 0 {
		return nil
	}
	arts, err := m.store.GetArtifactsByIDs(clean)
	if err != nil {
		return fmt.Errorf("validate artifacts: %w", err)
	}
	for _, id := range clean {
		a, ok := arts[id]
		if !ok {
			return fmt.Errorf("artifact %q not found", id)
		}
		if !m.store.CanRoleAccessArtifact(a, role) {
			return fmt.Errorf("forbidden artifact %q", id)
		}
	}
	return nil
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

// ResolveViews resolves a list of artifact IDs into role-scoped views in one batched query.
func (m *Manager) ResolveViews(ids []string, callerRole string) []ArtifactView {
	clean := cleanIDList(ids)
	if len(clean) == 0 {
		return nil
	}
	arts, err := m.store.GetArtifactsByIDs(clean)
	if err != nil {
		return nil
	}
	out := make([]ArtifactView, 0, len(clean))
	for _, id := range clean {
		if a, ok := arts[id]; ok {
			out = append(out, m.View(a, callerRole))
		}
	}
	return out
}

func cleanIDList(ids []string) []string {
	var out []string
	seen := make(map[string]bool, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id != "" && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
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
