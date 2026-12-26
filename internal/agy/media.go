package agy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"agy-muse-mcp/internal/artifacts"
	"agy-muse-mcp/internal/auth"
)

// GenerateImage calls local antigravity-daemon /api/media/image/generate and saves it as a signed artifact.
func (b *Bridge) GenerateImage(ctx context.Context, ownerRole, prompt, aspectRatio, model string) (*artifacts.ArtifactView, error) {
	cfg := b.cfgNow()
	if !isLoopbackURL(cfg.DaemonURL) {
		return nil, fmt.Errorf("refusing non-loopback daemon_url")
	}
	if strings.HasPrefix(strings.ToLower(cfg.DaemonURL), "https://") {
		if errPtr := b.dmErrPtr.Load(); errPtr != nil && *errPtr != nil {
			return nil, *errPtr
		}
	}
	// Bound concurrent image generations so peak JSON/base64 memory stays well below MemoryMax.
	select {
	case b.imgSem <- struct{}{}:
		defer func() { <-b.imgSem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	reqBody := map[string]any{"prompt": prompt}
	if strings.TrimSpace(aspectRatio) != "" {
		reqBody["aspect_ratio"] = strings.TrimSpace(aspectRatio)
	}
	if strings.TrimSpace(model) != "" {
		reqBody["model"] = strings.TrimSpace(model)
	}
	raw, _ := json.Marshal(reqBody)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(cfg.DaemonURL, "/")+"/api/media/image/generate", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.dmClientPtr.Load().Do(req)
	if err != nil {
		return nil, fmt.Errorf("daemon media request failed: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
	}()
	var out struct {
		OK     bool   `json:"ok"`
		Error  string `json:"error"`
		Result struct {
			MimeType  string `json:"mime_type"`
			DataB64   string `json:"data_b64"`
			SavedPath string `json:"saved_path"`
		} `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 25<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("invalid media daemon response (HTTP %d)", resp.StatusCode)
	}
	if !out.OK || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("media image error: %s", auth.Redact(out.Error))
	}
	mime := strings.TrimSpace(out.Result.MimeType)
	if mime == "" {
		mime = "image/png"
	}
	if out.Result.DataB64 != "" {
		// Stream base64 decode directly to disk to keep peak RAM far below MemoryMax.
		dec := base64.NewDecoder(base64.StdEncoding, strings.NewReader(out.Result.DataB64))
		return b.art.SaveReader(ownerRole, "", "generated.png", mime, dec, 20<<20, true)
	}
	if out.Result.SavedPath != "" {
		return b.art.SaveFromDaemonFile(ownerRole, out.Result.SavedPath, "generated.png", mime)
	}
	return nil, fmt.Errorf("daemon returned empty image payload")
}

func (b *Bridge) extractTranscriptReply(convID string) string {
	if !isSafeConvID(convID) {
		return ""
	}
	rootFS, err := os.OpenRoot(filepath.Join(b.cfgNow().AntigravityHome, "brain", convID))
	if err != nil {
		return ""
	}
	defer rootFS.Close()
	f, err := rootFS.Open(filepath.Join(".system_generated", "logs", "transcript.jsonl"))
	if err != nil {
		return ""
	}
	defer f.Close()

	const (
		tailWindow   = 2 * 1024 * 1024
		maxLineBytes = 4 * 1024 * 1024
	)
	if st, sErr := f.Stat(); sErr == nil && st.Size() > tailWindow {
		if _, seekErr := f.Seek(st.Size()-tailWindow, io.SeekStart); seekErr == nil {
			// Discard initial partial line after seeking into the tail window.
			brTmp := bufio.NewReaderSize(f, 64*1024)
			_, _, _ = readLineBounded(brTmp, maxLineBytes)
			return extractFromReader(brTmp, maxLineBytes)
		}
	}
	return extractFromReader(bufio.NewReaderSize(f, 64*1024), maxLineBytes)
}

func extractFromReader(br *bufio.Reader, maxLineBytes int) string {
	var last string
	for {
		line, tooLong, rErr := readLineBounded(br, maxLineBytes)
		if !tooLong && len(line) > 0 {
			if reply := parseAssistantLine(line); reply != "" {
				last = reply
			}
		}
		if rErr != nil {
			break
		}
	}
	return auth.Redact(truncateUTF8(last, 4000))
}

// readLineBounded reads a newline-delimited line without allocating unbounded memory on huge lines.
func readLineBounded(br *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	var buf []byte
	tooLong := false
	for {
		frag, err := br.ReadSlice('\n')
		if !tooLong {
			if len(buf)+len(frag) > maxBytes {
				buf = nil
				tooLong = true
			} else {
				buf = append(buf, frag...)
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return buf, tooLong, err
	}
}

func parseAssistantLine(line []byte) string {
	if !bytes.Contains(line, []byte("PLANNER_RESPONSE")) && !bytes.Contains(line, []byte(`"assistant"`)) {
		return ""
	}
	var obj map[string]any
	if json.Unmarshal(line, &obj) != nil {
		return ""
	}
	role, _ := obj["role"].(string)
	typ, _ := obj["type"].(string)
	if !strings.EqualFold(role, "assistant") && !strings.EqualFold(typ, "PLANNER_RESPONSE") {
		return ""
	}
	for _, k := range []string{"response", "text", "content", "message"} {
		if s, ok := obj[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

// transcriptHasAsyncWork reports whether the conversation launched a subagent, timer, or background command.
// Results are latched when true and incrementally scanned from the previous offset to avoid O(N^2) I/O.
func (b *Bridge) transcriptHasAsyncWork(convID string) bool {
	p := filepath.Join(b.cfgNow().AntigravityHome, "brain", convID, ".system_generated", "logs", "transcript.jsonl")
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	var startOffset int64
	b.mu.Lock()
	if c, ok := b.asyncCache[convID]; ok {
		if c.size == st.Size() && c.modTime.Equal(st.ModTime()) {
			b.mu.Unlock()
			return c.hasWork
		}
		// Only latch or scan incrementally when file genuinely grew with a newer mtime (append-only).
		if st.Size() > c.size && st.ModTime().After(c.modTime) {
			if c.hasWork {
				b.asyncCache[convID] = asyncScanCache{modTime: st.ModTime(), size: st.Size(), offset: st.Size(), hasWork: true}
				b.mu.Unlock()
				return true
			}
			startOffset = c.offset
		}
	}
	b.mu.Unlock()

	found, newOffset := scanFileContainsAnyFrom(p, startOffset, [][]byte{
		[]byte(`"invoke_subagent"`),
		[]byte(`"name":"schedule"`),
		[]byte(`"name": "schedule"`),
		[]byte(`"background_task"`),
	})
	b.mu.Lock()
	b.asyncCache[convID] = asyncScanCache{modTime: st.ModTime(), size: st.Size(), offset: newOffset, hasWork: found}
	b.mu.Unlock()
	return found
}

func scanFileContainsAnyFrom(path string, startOffset int64, needles [][]byte) (bool, int64) {
	f, err := os.Open(path) // #nosec G304 -- internal conversation transcript path
	if err != nil {
		return false, startOffset
	}
	defer f.Close()
	const overlap = 64
	seekTo := startOffset - overlap
	if seekTo < 0 {
		seekTo = 0
	}
	if seekTo > 0 {
		if _, err := f.Seek(seekTo, io.SeekStart); err != nil {
			seekTo = 0
		}
	}
	buf := make([]byte, 32*1024+overlap)
	carry := 0
	pos := seekTo
	for {
		n, rErr := f.Read(buf[carry:])
		pos += int64(n)
		total := carry + n
		if total > 0 {
			window := buf[:total]
			for _, needle := range needles {
				if bytes.Contains(window, needle) {
					return true, pos
				}
			}
			if total > overlap {
				copy(buf[:overlap], window[total-overlap:])
				carry = overlap
			} else {
				carry = total
			}
		}
		if rErr != nil {
			return false, pos
		}
	}
}

func truncateUTF8(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i] + "..."
		}
		count++
	}
	return s
}
