package artifacts

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"agy-muse-mcp/internal/store"
)

func (m *Manager) removeManagedFile(sub, path string) error {
	baseDir := filepath.Clean(filepath.Join(m.cfg.ArtifactDir, sub))
	cleanPath := filepath.Clean(path)
	rel, err := filepath.Rel(baseDir, cleanPath)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return os.ErrPermission
	}
	return os.Remove(cleanPath)
}

// RunReaper periodically deletes expired artifacts, stale uploads, orphaned files,
// expired revoked sessions, old audit/task entries, and enforces the total disk cap.
func (m *Manager) RunReaper(ctx context.Context) {
	t := time.NewTicker(30 * time.Minute)
	defer t.Stop()
	m.ReapOnce()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.ReapOnce()
		}
	}
}

// ReapOnce runs one cleanup pass.
func (m *Manager) ReapOnce() {
	if stale, err := m.store.ListStaleUploads(time.Now().Add(-6 * time.Hour)); err == nil {
		for _, u := range stale {
			unlock := m.lockUpload(u.ID)
			// Re-verify still stale under the per-upload lock.
			if cur, gErr := m.store.GetUpload(u.ID); gErr == nil {
				if ut, pErr := time.Parse(time.RFC3339, cur.UpdatedAt); pErr == nil && time.Since(ut) >= 6*time.Hour {
					if rErr := m.removeManagedFile("tmp", cur.TempPath); rErr == nil || errors.Is(rErr, os.ErrNotExist) {
						_ = m.store.DeleteUpload(cur.ID)
					}
				}
			}
			unlock()
		}
	}
	arts, err := m.store.ListArtifactsOldestFirst()
	if err == nil {
		cutoff := time.Now().UTC().AddDate(0, 0, -m.cfg.ArtifactRetentionDays)
		var totalBytes int64
		var kept []store.Artifact
		var deleteIDs []string
		for _, a := range arts {
			ct, pErr := time.Parse(time.RFC3339, a.CreatedAt)
			if pErr == nil && ct.Before(cutoff) {
				if rErr := m.removeManagedFile("files", a.DiskPath); rErr == nil || errors.Is(rErr, os.ErrNotExist) {
					deleteIDs = append(deleteIDs, a.ID)
				}
				continue
			}
			totalBytes += a.SizeBytes
			kept = append(kept, a)
		}
		for _, a := range kept {
			if totalBytes <= m.cfg.MaxArtifactDiskBytes {
				break
			}
			if rErr := m.removeManagedFile("files", a.DiskPath); rErr == nil || errors.Is(rErr, os.ErrNotExist) {
				deleteIDs = append(deleteIDs, a.ID)
				totalBytes -= a.SizeBytes
			}
		}
		_ = m.store.DeleteArtifactsByIDs(deleteIDs)
	}

	// Reap orphaned files on disk older than 1 hour that are not tracked in SQLite.
	if tracked, err := m.store.TrackedPaths(); err == nil {
		orphanCutoff := time.Now().Add(-1 * time.Hour)
		for _, sub := range []string{"files", "tmp"} {
			dir := filepath.Join(m.cfg.ArtifactDir, sub)
			entries, rErr := os.ReadDir(dir)
			if rErr != nil {
				continue
			}
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				full := filepath.Join(dir, e.Name())
				if tracked[full] {
					continue
				}
				info, iErr := e.Info()
				if iErr != nil || !info.ModTime().Before(orphanCutoff) {
					continue
				}
				// Re-verify live DB state before unlinking so a just-finalized upload is never lost.
				if stillTracked, tErr := m.store.IsPathTracked(full); tErr == nil && !stillTracked {
					_ = os.Remove(full)
				}
			}
		}
	}

	m.store.PruneOldRecords(90, m.cfg.TaskRetentionDays)
}
