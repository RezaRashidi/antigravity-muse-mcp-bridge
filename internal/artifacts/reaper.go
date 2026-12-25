package artifacts

import (
	"context"
	"os"
	"time"

	"agy-muse-mcp/internal/store"
)

// RunReaper periodically deletes expired artifacts, stale uploads, and enforces total disk cap.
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
			_ = os.Remove(u.TempPath)
			_ = m.store.DeleteUpload(u.ID)
		}
	}
	arts, err := m.store.ListArtifactsOldestFirst()
	if err != nil {
		return
	}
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
