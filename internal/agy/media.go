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
)

// GenerateImage calls local antigravity-daemon /api/media/image/generate and saves it as a signed artifact.
func (b *Bridge) GenerateImage(ctx context.Context, ownerRole, prompt, aspectRatio, model string) (*artifacts.ArtifactView, error) {
	if !isLoopbackURL(b.cfg.DaemonURL) {
		return nil, fmt.Errorf("refusing non-loopback daemon_url")
	}
	reqBody := map[string]any{"prompt": prompt}
	if strings.TrimSpace(aspectRatio) != "" {
		reqBody["aspect_ratio"] = strings.TrimSpace(aspectRatio)
	}
	if strings.TrimSpace(model) != "" {
		reqBody["model"] = strings.TrimSpace(model)
	}
	raw, _ := json.Marshal(reqBody)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(b.cfg.DaemonURL, "/")+"/api/media/image/generate", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.dmClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("daemon media request failed: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		_ = resp.Body.Close()
	}()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 25<<20))
	var out struct {
		OK     bool   `json:"ok"`
		Error  string `json:"error"`
		Result struct {
			MimeType  string `json:"mime_type"`
			DataB64   string `json:"data_b64"`
			SavedPath string `json:"saved_path"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("invalid media daemon response (HTTP %d)", resp.StatusCode)
	}
	if !out.OK || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("media image error: %s", out.Error)
	}
	mime := strings.TrimSpace(out.Result.MimeType)
	if mime == "" {
		mime = "image/png"
	}
	if out.Result.DataB64 != "" {
		imgBytes, err := base64.StdEncoding.DecodeString(out.Result.DataB64)
		if err != nil {
			return nil, fmt.Errorf("decode image base64: %w", err)
		}
		return b.art.SaveBytes(ownerRole, "", "generated.png", mime, imgBytes)
	}
	if out.Result.SavedPath != "" {
		return b.art.SaveFromDaemonFile(ownerRole, out.Result.SavedPath, "generated.png", mime)
	}
	return nil, fmt.Errorf("daemon returned empty image payload")
}

func (b *Bridge) extractTranscriptReply(convID string) string {
	p := filepath.Join(b.cfg.AntigravityHome, "brain", convID, ".system_generated", "logs", "transcript.jsonl")
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()

	const maxLineBytes = 4 * 1024 * 1024
	br := bufio.NewReaderSize(f, 64*1024)
	var last string
	for {
		line, rErr := br.ReadBytes('\n')
		if len(line) > 0 && len(line) <= maxLineBytes {
			if reply := parseAssistantLine(line); reply != "" {
				last = reply
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				break
			}
			break
		}
	}
	return truncateUTF8(last, 4000)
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
// Results are cached per (convID, modTime, size) and scanned in fixed-size streaming chunks.
func (b *Bridge) transcriptHasAsyncWork(convID string) bool {
	p := filepath.Join(b.cfg.AntigravityHome, "brain", convID, ".system_generated", "logs", "transcript.jsonl")
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() {
		return false
	}
	b.mu.Lock()
	if c, ok := b.asyncCache[convID]; ok && c.size == st.Size() && c.modTime.Equal(st.ModTime()) {
		b.mu.Unlock()
		return c.hasWork
	}
	b.mu.Unlock()

	found := scanFileContainsAny(p, [][]byte{
		[]byte("invoke_subagent"),
		[]byte(`"schedule"`),
		[]byte("background task"),
	})
	b.mu.Lock()
	b.asyncCache[convID] = asyncScanCache{modTime: st.ModTime(), size: st.Size(), hasWork: found}
	b.mu.Unlock()
	return found
}

func scanFileContainsAny(path string, needles [][]byte) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	const overlap = 64
	buf := make([]byte, 32*1024+overlap)
	carry := 0
	for {
		n, rErr := f.Read(buf[carry:])
		total := carry + n
		if total > 0 {
			window := buf[:total]
			for _, needle := range needles {
				if bytes.Contains(window, needle) {
					return true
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
			return false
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
