package artifacts

import (
	"io"
	"net/http"
	"time"
)

const (
	transferStallTimeout   = 30 * time.Second
	maxUploadWallDuration  = 5 * time.Minute
	maxChunkWallDuration   = 2 * time.Minute
	maxDownloadWallTimeout = 10 * time.Minute
)

// deadlineReader enforces both a per-Read idle stall timeout and a hard wall-clock limit
// so slowloris uploads cannot pin goroutines or file descriptors indefinitely.
type deadlineReader struct {
	r    io.Reader
	rc   *http.ResponseController
	hard time.Time
}

func newDeadlineReader(r io.Reader, rc *http.ResponseController, maxWall time.Duration) *deadlineReader {
	dr := &deadlineReader{r: r, rc: rc, hard: time.Now().Add(maxWall)}
	dr.bump()
	return dr
}

func (d *deadlineReader) bump() {
	if d.rc == nil {
		return
	}
	next := time.Now().Add(transferStallTimeout)
	if next.After(d.hard) {
		next = d.hard
	}
	_ = d.rc.SetReadDeadline(next)
}

func (d *deadlineReader) Read(p []byte) (int, error) {
	d.bump()
	return d.r.Read(p)
}

// deadlineWriter wraps http.ResponseWriter to reset write deadlines on active progress
// while capping stalled slow-read clients and total transfer duration.
type deadlineWriter struct {
	http.ResponseWriter
	rc   *http.ResponseController
	hard time.Time
}

func newDeadlineWriter(w http.ResponseWriter, maxWall time.Duration) *deadlineWriter {
	rc := http.NewResponseController(w)
	dw := &deadlineWriter{ResponseWriter: w, rc: rc, hard: time.Now().Add(maxWall)}
	dw.bump()
	return dw
}

func (d *deadlineWriter) bump() {
	if d.rc == nil {
		return
	}
	next := time.Now().Add(transferStallTimeout)
	if next.After(d.hard) {
		next = d.hard
	}
	_ = d.rc.SetWriteDeadline(next)
}

func (d *deadlineWriter) Write(p []byte) (int, error) {
	d.bump()
	return d.ResponseWriter.Write(p)
}

func (d *deadlineWriter) Unwrap() http.ResponseWriter {
	return d.ResponseWriter
}
