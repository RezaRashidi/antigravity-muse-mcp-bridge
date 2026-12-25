package agy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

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
	defer resp.Body.Close()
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
	var imgBytes []byte
	if out.Result.DataB64 != "" {
		imgBytes, err = base64.StdEncoding.DecodeString(out.Result.DataB64)
		if err != nil {
			return nil, fmt.Errorf("decode image base64: %w", err)
		}
	} else if out.Result.SavedPath != "" {
		imgBytes, err = os.ReadFile(out.Result.SavedPath)
		if err != nil {
			return nil, fmt.Errorf("read saved image: %w", err)
		}
	} else {
		return nil, fmt.Errorf("daemon returned empty image payload")
	}
	mime := out.Result.MimeType
	if mime == "" {
		mime = "image/png"
	}
	return b.art.SaveBytes(ownerRole, "", "generated.png", mime, imgBytes)
}

func (b *Bridge) extractTranscriptReply(convID string) string {
	p := filepath.Join(b.cfg.AntigravityHome, "brain", convID, ".system_generated", "logs", "transcript.jsonl")
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	var last string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if !bytes.Contains(line, []byte("PLANNER_RESPONSE")) && !bytes.Contains(line, []byte(`"assistant"`)) {
			continue
		}
		var obj map[string]any
		if json.Unmarshal(line, &obj) != nil {
			continue
		}
		for _, k := range []string{"response", "text", "content", "message"} {
			if s, ok := obj[k].(string); ok && strings.TrimSpace(s) != "" {
				last = strings.TrimSpace(s)
			}
		}
	}
	if len(last) > 4000 {
		last = last[:4000] + "..."
	}
	return last
}

// transcriptHasAsyncWork reports whether the conversation launched a subagent, timer, or background command.
func (b *Bridge) transcriptHasAsyncWork(convID string) bool {
	p := filepath.Join(b.cfg.AntigravityHome, "brain", convID, ".system_generated", "logs", "transcript.jsonl")
	raw, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	return bytes.Contains(raw, []byte("invoke_subagent")) ||
		bytes.Contains(raw, []byte(`"schedule"`)) ||
		bytes.Contains(raw, []byte("background task"))
}
