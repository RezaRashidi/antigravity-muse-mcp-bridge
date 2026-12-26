package artifacts

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"agy-muse-mcp/internal/store"
)

func (m *Manager) removeManagedFile(sub, path string) error {
	baseDir := filepath.Clean(filepath.Join(m.cfgNow().ArtifactDir, sub))
	cleanPath := filepath.Clean(path)
	rel, err := filepath.Rel(baseDir, cleanPath)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return os.ErrPermission
	}
	return os.Remove(cleanPath)
}

// RunReaper periodically deletes expired artifacts, stale uploads, orphaned files,
// expired revoked sessions, old audit/task entries, enforces disk caps, and checkpoints WAL.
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
	cfg := m.cfgNow()
	if stale, err := m.store.ListStaleUploads(time.Now().Add(-6 * time.Hour)); err == nil {
		for _, u := range stale {
			unlock := m.lockUpload(u.ID)
			if cur, gErr := m.store.GetUpload(u.ID); gErr == nil {
				if ut, pErr := time.Parse(time.RFC3339, cur.UpdatedAt); pErr == nil && time.Since(ut) >= 6*time.Hour {
					rErr := m.removeManagedFile("tmp", cur.TempPath)
					if errors.Is(rErr, os.ErrPermission) {
						rErr = m.removeManagedFile("files", cur.TempPath)
					}
					if rErr == nil || errors.Is(rErr, os.ErrNotExist) {
						_ = m.store.DeleteUpload(cur.ID)
					}
				}
			}
			unlock()
		}
	}
	arts, err := m.store.ListArtifactsOldestFirst()
	if err == nil {
		cutoff := time.Now().UTC().AddDate(0, 0, -cfg.ArtifactRetentionDays)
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
		var availBytes uint64
		var minFree uint64
		haveAvail := false
		if cfg.MinFreeDiskBytes > 0 && runtime.GOOS != "windows" {
			minFree = uint64(cfg.MinFreeDiskBytes) // #nosec G115 -- guarded by > 0 above
			if av, aErr := availableDiskBytes(cfg.ArtifactDir); aErr == nil && av > 0 {
				availBytes = av
				haveAvail = true
			}
		}
		for _, a := range kept {
			overCap := cfg.MaxArtifactDiskBytes > 0 && totalBytes > cfg.MaxArtifactDiskBytes
			lowDisk := haveAvail && availBytes < minFree
			if !overCap && !lowDisk {
				break
			}
			if rErr := m.removeManagedFile("files", a.DiskPath); rErr == nil || errors.Is(rErr, os.ErrNotExist) {
				deleteIDs = append(deleteIDs, a.ID)
				totalBytes -= a.SizeBytes
				if haveAvail && a.SizeBytes > 0 {
					availBytes += uint64(a.SizeBytes)
				}
			}
		}
		_ = m.store.DeleteArtifactsByIDs(deleteIDs)
	}

	// Reap orphaned files on disk older than 1 hour that are not tracked in SQLite.
	if tracked, err := m.store.TrackedPaths(); err == nil {
		orphanCutoff := time.Now().Add(-1 * time.Hour)
		for _, sub := range []string{"files", "tmp"} {
			dir := filepath.Join(cfg.ArtifactDir, sub)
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
				if stillTracked, tErr := m.store.IsPathTracked(full); tErr == nil && !stillTracked {
					_ = m.removeManagedFile(sub, full)
				}
			}
		}
	}

	if cfg.AutoArchiveDone {
		if hrs := cfg.EffectiveAutoArchiveHours(); hrs > 0 {
			_, _ = m.store.ArchiveExpiredTasks(hrs)
		}
	}
	m.store.PruneOldRecords(90, cfg.TaskRetentionDays)
	m.store.Checkpoint()
}
