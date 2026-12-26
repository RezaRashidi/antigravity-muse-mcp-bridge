package artifacts

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"os"
	"path/filepath"
	"strings"

	"agy-muse-mcp/internal/config"
	"agy-muse-mcp/internal/store"
)

// SaveFromFile validates a local file path against the strict fail-closed allowlist using
// os.OpenRoot + inode-verified no-symlink checks (TOCTOU-safe), verifies magic bytes, and streams to storage.
func (m *Manager) SaveFromFile(ownerRole, taskID, localPath, filename, mimeType string) (*ArtifactView, error) {
	roots, err := m.allowedUploadRoots(ownerRole, strings.TrimSpace(taskID))
	if err != nil {
		return nil, err
	}
	return m.saveConfinedFile(ownerRole, strings.TrimSpace(taskID), localPath, filename, mimeType, roots, false)
}

// SaveFromDaemonFile safely ingests an image file saved by the local antigravity-daemon.
func (m *Manager) SaveFromDaemonFile(ownerRole, savedPath, filename, mimeType string) (*ArtifactView, error) {
	var roots []string
	if strings.TrimSpace(m.cfg.DaemonMediaDir) != "" {
		roots = []string{strings.TrimSpace(m.cfg.DaemonMediaDir)}
	} else {
		roots = []string{
			filepath.Join(m.cfg.AntigravityHome, "media"),
			filepath.Join(m.cfg.AntigravityHome, "brain"),
		}
		roots = append(roots, m.cfg.AllowedUploadDirs...)
	}
	return m.saveConfinedFile(ownerRole, "", savedPath, filename, mimeType, roots, true)
}

func isSafeConvID(id string) bool {
	return id != "" && len(id) <= 128 && !strings.ContainsAny(id, `/\`) && !strings.Contains(id, "..")
}

func (m *Manager) allowedUploadRoots(ownerRole, taskID string) ([]string, error) {
	brainRoot := filepath.Join(m.cfg.AntigravityHome, "brain")
	if ownerRole == config.RoleAdmin {
		roots := []string{brainRoot}
		roots = append(roots, m.cfg.AllowedUploadDirs...)
		return roots, nil
	}
	var roots []string
	if taskID != "" {
		t, err := m.store.GetTask(taskID)
		if err != nil || t == nil {
			return nil, fmt.Errorf("invalid task_id for upload_artifact")
		}
		if t.FromRole != ownerRole && t.ToRole != ownerRole {
			return nil, fmt.Errorf("forbidden task_id for upload_artifact")
		}
		if t.ToRole == config.RoleAntigravity {
			if t.Status != store.StatusRunning {
				return nil, fmt.Errorf("task_id must be an active running task for upload_artifact")
			}
			if isSafeConvID(t.AgyConversationID) {
				roots = append(roots, filepath.Join(brainRoot, t.AgyConversationID))
			}
		}
	}
	roots = append(roots, m.cfg.AllowedUploadDirs...)
	if len(roots) == 0 {
		return nil, fmt.Errorf("task_id with an active Antigravity conversation (or allowed_upload_dirs) is required for upload_artifact")
	}
	return roots, nil
}

func (m *Manager) saveConfinedFile(ownerRole, taskID, localPath, filename, mimeType string, roots []string, imagesOnly bool) (*ArtifactView, error) {
	cleaned := strings.TrimSpace(localPath)
	if cleaned == "" || !filepath.IsAbs(cleaned) {
		return nil, fmt.Errorf("local_path must be an absolute path")
	}
	cleanAbs := filepath.Clean(cleaned)
	// Enforce lexical confinement before any filesystem syscall so out-of-root paths cannot probe host existence.
	rootDir, relPath, ok := matchLexicalRoot(cleanAbs, roots)
	if !ok {
		return nil, fmt.Errorf("local_path is invalid or outside allowed artifact directories")
	}
	confinedPath := filepath.Join(rootDir, relPath)
	if isBlockedLocalPath(cleanAbs) || isBlockedLocalPath(confinedPath) {
		return nil, fmt.Errorf("local_path is invalid or outside allowed artifact directories")
	}
	if !isAllowedUploadExt(relPath) {
		return nil, fmt.Errorf("file extension %q is not allowed for local upload", filepath.Ext(relPath))
	}
	rootFS, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, fmt.Errorf("local_path is invalid or outside allowed artifact directories")
	}
	defer rootFS.Close()

	// Reject any symlink component inside rootDir without dereferencing targets, and verify inode after Open.
	linfo, err := verifyNoSymlinkInRoot(rootFS, relPath)
	if err != nil {
		return nil, err
	}
	src, err := rootFS.Open(relPath)
	if err != nil {
		return nil, fmt.Errorf("local_path is invalid or inaccessible")
	}
	defer src.Close()

	st, err := src.Stat()
	if err != nil {
		return nil, fmt.Errorf("local_path is invalid or inaccessible")
	}
	if !st.Mode().IsRegular() || !os.SameFile(linfo, st) {
		return nil, fmt.Errorf("local_path must be an unchanged regular file")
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
		if extMIME := mime.TypeByExtension(strings.ToLower(filepath.Ext(relPath))); extMIME != "" {
			reqMIME = extMIME
		}
	}
	normMIME, ext, ok := normalizeAllowedMIME(reqMIME, headBuf[:hn])
	if !ok || (imagesOnly && !strings.HasPrefix(normMIME, "image/")) {
		return nil, fmt.Errorf("disallowed mime type for file %q", filepath.Base(relPath))
	}

	id := "art_" + config.RandomHex(10)
	diskPath := filepath.Join(m.cfg.ArtifactDir, "files", id+ext)
	dst, err := os.OpenFile(diskPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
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
		filename = filepath.Base(relPath)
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
	if err := m.store.SaveArtifactAtomic(art, m.cfg.MaxArtifactDiskBytes, ""); err != nil {
		_ = os.Remove(diskPath)
		return nil, err
	}
	v := m.View(&art, ownerRole)
	return &v, nil
}

func verifyNoSymlinkInRoot(rootFS *os.Root, relPath string) (os.FileInfo, error) {
	parts := strings.Split(filepath.ToSlash(relPath), "/")
	cur := ""
	var last os.FileInfo
	for i, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return nil, fmt.Errorf("invalid relative path")
		}
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		info, err := rootFS.Lstat(cur)
		if err != nil {
			return nil, fmt.Errorf("local_path is invalid or inaccessible")
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("symlinks are not permitted inside upload root")
		}
		if i < len(parts)-1 && !info.IsDir() {
			return nil, fmt.Errorf("invalid directory component")
		}
		last = info
	}
	if last == nil || !last.Mode().IsRegular() {
		return nil, fmt.Errorf("local_path must be a regular file")
	}
	return last, nil
}

func matchLexicalRoot(cleanAbs string, roots []string) (string, string, bool) {
	for _, root := range roots {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		cleanRoot := filepath.Clean(root)
		resolvedRoot := cleanRoot
		candidates := []string{cleanRoot}
		if r, err := filepath.EvalSymlinks(cleanRoot); err == nil {
			resolvedRoot = r
			if r != cleanRoot {
				candidates = append(candidates, r)
			}
		}
		for _, cand := range candidates {
			rel, err := filepath.Rel(cand, cleanAbs)
			if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
				return resolvedRoot, rel, true
			}
		}
	}
	return "", "", false
}
