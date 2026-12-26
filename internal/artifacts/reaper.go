package artifacts

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"agy-muse-mcp/internal/store"
)

// RunReaper periodically deletes expired artifacts, stale uploads, orphaned files,
// expired revoked sessions, old audit entries, and enforces the total disk cap.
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
					_ = os.Remove(cur.TempPath)
					_ = m.store.DeleteUpload(cur.ID)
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
		for _, a := range arts {
			ct, pErr := time.Parse(time.RFC3339, a.CreatedAt)
			if pErr == nil && ct.Before(cutoff) {
				_ = os.Remove(a.DiskPath)
				_ = m.store.DeleteArtifact(a.ID)
				continue
			}
			totalBytes += a.SizeBytes
			kept = append(kept, a)
		}
		for _, a := range kept {
			if totalBytes <= m.cfg.MaxArtifactDiskBytes {
				break
			}
			_ = os.Remove(a.DiskPath)
			_ = m.store.DeleteArtifact(a.ID)
			totalBytes -= a.SizeBytes
		}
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
				if info, iErr := e.Info(); iErr == nil && info.ModTime().Before(orphanCutoff) {
					_ = os.Remove(full)
				}
			}
		}
	}

	m.store.PruneOldRecords(90)
}
