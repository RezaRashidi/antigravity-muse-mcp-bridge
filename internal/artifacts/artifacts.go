// Package artifacts implements secure streaming single-shot and resumable chunked uploads,
// HMAC-SHA256 signed download URLs, magic-byte MIME validation, os.OpenRoot path confinement, and reaping.
package artifacts

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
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
	cfgPtr atomic.Pointer[config.Config]
	store  *store.Store
	guard  *auth.Guard

	diskMu        sync.Mutex
	inFlightBytes atomic.Int64
	lockMu        sync.Mutex
	uploadLocks   map[string]*uploadLockEntry
}

// NewManager creates an artifact Manager and ensures storage directories exist.
func NewManager(cfg *config.Config, st *store.Store, guard *auth.Guard) (*Manager, error) {
	if err := os.MkdirAll(filepath.Join(cfg.ArtifactDir, "files"), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir artifacts/files: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(cfg.ArtifactDir, "tmp"), 0o700); err != nil {
		return nil, fmt.Errorf("mkdir artifacts/tmp: %w", err)
	}
	m := &Manager{
		store:       st,
		guard:       guard,
		uploadLocks: map[string]*uploadLockEntry{},
	}
	m.cfgPtr.Store(cfg)
	return m, nil
}

func (m *Manager) cfgNow() *config.Config {
	return m.cfgPtr.Load()
}

// UpdateConfig atomically swaps the live runtime configuration snapshot and ensures storage subdirs exist.
func (m *Manager) UpdateConfig(cfg *config.Config) {
	if cfg == nil {
		return
	}
	old := m.cfgPtr.Load()
	if old == nil || old.ArtifactDir != cfg.ArtifactDir {
		_ = os.MkdirAll(filepath.Join(cfg.ArtifactDir, "files"), 0o700)
		_ = os.MkdirAll(filepath.Join(cfg.ArtifactDir, "tmp"), 0o700)
	}
	m.cfgPtr.Store(cfg)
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

// reserveDisk atomically checks free disk space and accounts for in-flight single/stream uploads.
func (m *Manager) reserveDisk(bytes int64) (func(), error) {
	if bytes <= 0 {
		return func() {}, nil
	}
	m.diskMu.Lock()
	if err := m.checkFreeDiskLocked(bytes); err != nil {
		m.diskMu.Unlock()
		return nil, err
	}
	m.inFlightBytes.Add(bytes)
	m.diskMu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			m.inFlightBytes.Add(-bytes)
		})
	}, nil
}

// checkFreeDisk enforces MinFreeDiskBytes fail-closed on Unix while subtracting
// unreceived bytes already reserved by concurrent active upload sessions and in-flight streams.
func (m *Manager) checkFreeDisk(addBytes int64) error {
	m.diskMu.Lock()
	defer m.diskMu.Unlock()
	return m.checkFreeDiskLocked(addBytes)
}

func (m *Manager) checkFreeDiskLocked(addBytes int64) error {
	cfg := m.cfgNow()
	if cfg.MinFreeDiskBytes <= 0 || runtime.GOOS == "windows" {
		return nil
	}
	avail, err := availableDiskBytes(cfg.ArtifactDir)
	if err != nil || avail == 0 {
		return fmt.Errorf("%w: unable to verify free disk space", store.ErrQuotaExceeded)
	}
	reserved, rErr := m.store.ReservedUploadBytes()
	if rErr != nil {
		return fmt.Errorf("%w: unable to verify reserved upload space", store.ErrQuotaExceeded)
	}
	reserved += m.inFlightBytes.Load()
	effectiveAvail := avail
	if reserved > 0 {
		if uint64(reserved) >= effectiveAvail {
			effectiveAvail = 0
		} else {
			effectiveAvail -= uint64(reserved)
		}
	}
	need := uint64(cfg.MinFreeDiskBytes)
	if addBytes > 0 {
		need += uint64(addBytes)
	}
	if effectiveAvail < need {
		return fmt.Errorf("%w: insufficient free disk space (%d bytes effective free, %d needed)", store.ErrQuotaExceeded, effectiveAvail, need)
	}
	return nil
}

func fsyncFile(path string) error {
	// Open O_RDWR because Windows FlushFileBuffers (File.Sync) requires write access.
	f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- internal managed artifact path
	if err != nil {
		return err
	}
	syncErr := f.Sync()
	_ = f.Close()
	return syncErr
}

func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir) // #nosec G304 -- internal managed artifact directory
	if err != nil {
		return err
	}
	syncErr := d.Sync()
	_ = d.Close()
	return syncErr
}

func (m *Manager) checkDiskQuota(addBytes int64) error {
	cfg := m.cfgNow()
	if err := m.checkFreeDisk(addBytes); err != nil {
		return err
	}
	if addBytes <= 0 || cfg.MaxArtifactDiskBytes <= 0 {
		return nil
	}
	used, err := m.store.TotalStorageBytes()
	if err != nil {
		return fmt.Errorf("storage quota check failed")
	}
	if used+addBytes > cfg.MaxArtifactDiskBytes {
		return fmt.Errorf("%w (%d/%d bytes)", store.ErrQuotaExceeded, used, cfg.MaxArtifactDiskBytes)
	}
	return nil
}

// ValidateTaskForRole ensures that an optional task_id exists and is accessible to role.
func (m *Manager) ValidateTaskForRole(taskID, role string) error {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil
	}
	t, err := m.store.GetTask(taskID)
	if err != nil {
		return fmt.Errorf("invalid task_id")
	}
	if role != config.RoleAdmin && t.FromRole != role && t.ToRole != role {
		return fmt.Errorf("forbidden task_id")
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

// SaveBytes saves raw bytes atomically via tmp/ + fsync + rename with disk quota enforcement.
func (m *Manager) SaveBytes(ownerRole, taskID, filename, mimeType string, data []byte) (*ArtifactView, error) {
	cfg := m.cfgNow()
	if len(data) == 0 || int64(len(data)) > cfg.MaxArtifactBytes {
		return nil, fmt.Errorf("artifact size must be 1..%d bytes", cfg.MaxArtifactBytes)
	}
	sniff := data
	if len(sniff) > sniffWindow {
		sniff = sniff[:sniffWindow]
	}
	normMIME, ext, ok := normalizeAllowedMIME(mimeType, sniff)
	if !ok {
		return nil, fmt.Errorf("disallowed mime type %q", mimeType)
	}
	releaseDisk, err := m.reserveDisk(int64(len(data)))
	if err != nil {
		return nil, err
	}
	defer releaseDisk()
	if cfg.MaxArtifactDiskBytes > 0 {
		used, qErr := m.store.TotalStorageBytes()
		if qErr != nil {
			return nil, fmt.Errorf("storage quota check failed")
		}
		used += max(int64(0), m.inFlightBytes.Load()-int64(len(data)))
		if used+int64(len(data)) > cfg.MaxArtifactDiskBytes {
			return nil, fmt.Errorf("%w (%d/%d bytes)", store.ErrQuotaExceeded, used, cfg.MaxArtifactDiskBytes)
		}
	}
	id := "art_" + config.RandomHex(10)
	tmpPath := filepath.Join(cfg.ArtifactDir, "tmp", "bytes_"+config.RandomHex(10)+".part")
	finalPath := filepath.Join(cfg.ArtifactDir, "files", id+ext)
	dst, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600) // #nosec G304 -- internal generated path
	if err != nil {
		return nil, fmt.Errorf("write temp artifact: %w", err)
	}
	_, wErr := dst.Write(data)
	syncErr := dst.Sync()
	closeErr := dst.Close()
	if wErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("sync temp artifact: %w", firstErr(wErr, syncErr, closeErr))
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("finalize artifact: %w", err)
	}
	_ = syncDir(filepath.Dir(finalPath))

	sum := sha256.Sum256(data)
	art := store.Artifact{
		ID:        id,
		OwnerRole: ownerRole,
		TaskID:    taskID,
		Filename:  sanitizeFilename(filename, id+ext),
		MimeType:  normMIME,
		SizeBytes: int64(len(data)),
		SHA256:    hex.EncodeToString(sum[:]),
		DiskPath:  finalPath,
	}
	if err := m.store.SaveArtifactAtomic(art, cfg.MaxArtifactDiskBytes, ""); err != nil {
		_ = os.Remove(finalPath)
		_ = syncDir(filepath.Dir(finalPath))
		return nil, err
	}
	v := m.View(&art, ownerRole)
	return &v, nil
}

// SaveReader streams a reader directly to disk and SHA-256 without buffering the full file in RAM.
func (m *Manager) SaveReader(ownerRole, taskID, filename, mimeType string, r io.Reader, maxBytes int64, imagesOnly bool) (*ArtifactView, error) {
	cfg := m.cfgNow()
	if maxBytes <= 0 || maxBytes > cfg.MaxArtifactBytes {
		maxBytes = cfg.MaxArtifactBytes
	}
	releaseDisk, err := m.reserveDisk(maxBytes)
	if err != nil {
		return nil, err
	}
	defer releaseDisk()
	remainingQuota := int64(-1)
	if cfg.MaxArtifactDiskBytes > 0 {
		used, qErr := m.store.TotalStorageBytes()
		if qErr != nil {
			return nil, fmt.Errorf("storage quota check failed")
		}
		used += max(int64(0), m.inFlightBytes.Load()-maxBytes)
		remainingQuota = cfg.MaxArtifactDiskBytes - used
		if remainingQuota <= 0 {
			return nil, fmt.Errorf("%w (%d/%d bytes)", store.ErrQuotaExceeded, used, cfg.MaxArtifactDiskBytes)
		}
	}
	streamCap := maxBytes
	if remainingQuota > 0 && remainingQuota < streamCap {
		streamCap = remainingQuota
	}
	tmpPath := filepath.Join(cfg.ArtifactDir, "tmp", "stream_"+config.RandomHex(10)+".part")
	dst, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600) // #nosec G304 -- internal generated path
	if err != nil {
		return nil, fmt.Errorf("create temp artifact: %w", err)
	}
	defer func() {
		if tmpPath != "" {
			_ = os.Remove(tmpPath)
		}
	}()

	h := sha256.New()
	sniff := &limitedCollector{max: sniffWindow}
	written, copyErr := io.Copy(io.MultiWriter(dst, h, sniff), io.LimitReader(r, streamCap+1))
	var syncErr error
	if copyErr == nil && written > 0 && written <= maxBytes {
		syncErr = dst.Sync()
	}
	closeErr := dst.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil || written == 0 || written > maxBytes {
		return nil, fmt.Errorf("stream artifact failed")
	}
	if remainingQuota > 0 && written > remainingQuota {
		return nil, store.ErrQuotaExceeded
	}
	normMIME, ext, ok := normalizeAllowedMIME(mimeType, sniff.buf)
	if !ok || (imagesOnly && !strings.HasPrefix(normMIME, "image/")) {
		return nil, fmt.Errorf("disallowed mime type %q", mimeType)
	}
	id := "art_" + config.RandomHex(10)
	finalPath := filepath.Join(cfg.ArtifactDir, "files", id+ext)
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return nil, fmt.Errorf("finalize artifact: %w", err)
	}
	tmpPath = ""
	now := time.Now()
	_ = os.Chtimes(finalPath, now, now)
	_ = syncDir(filepath.Dir(finalPath))

	art := store.Artifact{
		ID:        id,
		OwnerRole: ownerRole,
		TaskID:    taskID,
		Filename:  sanitizeFilename(filename, id+ext),
		MimeType:  normMIME,
		SizeBytes: written,
		SHA256:    hex.EncodeToString(h.Sum(nil)),
		DiskPath:  finalPath,
	}
	if err := m.store.SaveArtifactAtomic(art, cfg.MaxArtifactDiskBytes, ""); err != nil {
		_ = os.Remove(finalPath)
		_ = syncDir(filepath.Dir(finalPath))
		return nil, err
	}
	v := m.View(&art, ownerRole)
	return &v, nil
}

// ValidateAccess verifies in batched indexed queries that every artifact ID exists and is accessible by role.
func (m *Manager) ValidateAccess(ids []string, role string) error {
	return m.ValidateAccessForTask(ids, role, "")
}

// ValidateAccessForTask additionally confines task-scoped tokens strictly to artifacts linked to scopedTaskID.
func (m *Manager) ValidateAccessForTask(ids []string, role, scopedTaskID string) error {
	clean := cleanIDList(ids)
	if len(clean) == 0 {
		return nil
	}
	arts, err := m.store.GetArtifactsByIDs(clean)
	if err != nil {
		return fmt.Errorf("validate artifacts: %w", err)
	}
	return m.store.CheckArtifactsAccessForTask(arts, clean, role, scopedTaskID)
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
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
