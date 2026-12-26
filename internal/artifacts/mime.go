package artifacts

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/gabriel-vasile/mimetype"
)

const sniffWindow = 64 * 1024

// allowedMIMEs strictly excludes HTML, SVG, JS, and executable formats to prevent Stored XSS.
var allowedMIMEs = map[string]string{
	"image/png":        ".png",
	"image/jpeg":       ".jpg",
	"image/webp":       ".webp",
	"image/gif":        ".gif",
	"audio/mpeg":       ".mp3",
	"audio/mp3":        ".mp3",
	"audio/wav":        ".wav",
	"audio/x-wav":      ".wav",
	"audio/ogg":        ".ogg",
	"audio/mp4":        ".m4a",
	"audio/x-m4a":      ".m4a",
	"audio/aac":        ".aac",
	"audio/flac":       ".flac",
	"video/mp4":        ".mp4",
	"video/webm":       ".webm",
	"video/quicktime":  ".mov",
	"application/pdf":  ".pdf",
	"text/plain":       ".txt",
	"text/markdown":    ".md",
	"text/csv":         ".csv",
	"application/json": ".json",
}

var allowedLocalExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".webp": true, ".gif": true,
	".mp3": true, ".wav": true, ".ogg": true, ".m4a": true, ".aac": true, ".flac": true,
	".mp4": true, ".webm": true, ".mov": true,
	".pdf": true, ".txt": true, ".md": true, ".json": true, ".csv": true,
}

var (
	reDangerousMarkup = regexp.MustCompile(`(?i)<\s*(?:!doctype\s+html|html|head|body|script|svg|iframe|object|embed|math|style|img|link|meta|form|details|video|audio|marquee|base|template|frameset|input|textarea)\b`)
	reDangerousScript = regexp.MustCompile(`(?i)(?:(?:java|vb)script\s*:|data\s*:\s*text/html|\bon(?:load|error|click|auxclick|contextmenu|mouseover|focus|focusin|toggle|start|canplay|animationstart|animationend|transitionend|pointerover|pointerenter|beforeinput|copy|paste|drag|drop|wheel|scroll)\s*=)`)
)

func isAllowedUploadExt(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == "" {
		return false
	}
	return allowedLocalExts[ext]
}

func detectMIME(b []byte) string {
	m := mimetype.Detect(b)
	return strings.ToLower(strings.TrimSpace(strings.Split(m.String(), ";")[0]))
}

func normalizeAllowedMIME(raw string, sniff []byte) (string, string, bool) {
	base := strings.ToLower(strings.TrimSpace(strings.Split(raw, ";")[0]))
	if base == "" || base == "application/octet-stream" {
		if len(sniff) > 0 {
			base = detectMIME(sniff)
		}
	}
	ext, ok := allowedMIMEs[base]
	if !ok {
		return "", "", false
	}
	if len(sniff) == 0 {
		return base, ext, true
	}
	if !matchesDetectedAndSafe(base, sniff) {
		return "", "", false
	}
	return base, ext, true
}

func isTextMIME(mimeType string) bool {
	base := strings.ToLower(strings.TrimSpace(strings.Split(mimeType, ";")[0]))
	return base == "text/plain" || base == "text/markdown" || base == "text/csv" || base == "application/json"
}

// earlyChunk0Allowed rejects obviously malicious or mismatched chunk-0 uploads even when < 64 KiB.
func earlyChunk0Allowed(mimeType string, sniff []byte) bool {
	if len(sniff) == 0 {
		return true
	}
	base := strings.ToLower(strings.TrimSpace(strings.Split(mimeType, ";")[0]))
	if isTextMIME(base) {
		if bytes.IndexByte(sniff, 0) >= 0 || reDangerousMarkup.Match(sniff) || reDangerousScript.Match(sniff) {
			return false
		}
		if base == "application/json" {
			trimmed := bytes.TrimSpace(sniff)
			if len(trimmed) == 0 {
				return len(sniff) < 32
			}
			switch trimmed[0] {
			case '{', '[', '"', '-', 't', 'f', 'n', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			default:
				return false
			}
		}
		return true
	}
	if len(sniff) >= 512 {
		return matchesDetectedAndSafe(base, sniff)
	}
	det := detectMIME(sniff)
	if det == "text/html" || strings.Contains(det, "image/svg") || strings.Contains(det, "javascript") ||
		strings.Contains(det, "executable") || det == "application/x-elf" || det == "application/x-mach-binary" ||
		det == "application/x-msdownload" {
		return false
	}
	// Reject mismatched binary magic headers as soon as 32 bytes arrive (including audio/aac ADTS which needs 7 bytes).
	if len(sniff) >= 32 {
		return matchesDetectedAndSafe(base, sniff)
	}
	return true
}

func isValidADTS(b []byte) bool {
	if len(b) < 7 || b[0] != 0xFF || (b[1]&0xF6) != 0xF0 {
		return false
	}
	sfIdx := (b[2] >> 2) & 0x0F
	if sfIdx == 0x0F {
		return false
	}
	frameLen := (int(b[3]&0x03) << 11) | (int(b[4]) << 3) | int(b[5]>>5)
	return frameLen >= 7
}

func matchesDetectedAndSafe(want string, b []byte) bool {
	detected := detectMIME(b)
	switch want {
	case "text/plain", "text/markdown", "text/csv", "application/json":
		return isSafeTextPayload(want, detected, b)
	case "audio/wav", "audio/x-wav":
		return detected == "audio/wav" || detected == "audio/x-wav"
	case "audio/mpeg", "audio/mp3":
		return detected == "audio/mpeg" || detected == "audio/mp3"
	case "audio/mp4", "audio/x-m4a":
		return detected == "audio/mp4" || detected == "audio/x-m4a"
	case "video/mp4":
		return detected == "video/mp4"
	case "video/quicktime":
		return detected == "video/quicktime" || detected == "video/mp4"
	case "audio/ogg":
		return detected == "audio/ogg" || detected == "application/ogg" || detected == "video/ogg"
	case "audio/aac":
		if detected == "audio/aac" {
			return true
		}
		return isValidADTS(b)
	default:
		return detected == want
	}
}

func isValidUTF8Window(b []byte) bool {
	if utf8.Valid(b) {
		return true
	}
	if len(b) == sniffWindow {
		for trim := 1; trim <= 3 && trim < len(b); trim++ {
			if utf8.Valid(b[:len(b)-trim]) {
				return true
			}
		}
	}
	return false
}

func isValidJSONPrefix(trimmed []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	for {
		_, err := dec.Token()
		if err == nil {
			continue
		}
		return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || strings.Contains(err.Error(), "unexpected EOF")
	}
}

func isSafeTextPayload(mimeType, detected string, b []byte) bool {
	if bytes.IndexByte(b, 0) >= 0 || !isValidUTF8Window(b) {
		return false
	}
	httpDet := strings.ToLower(strings.TrimSpace(strings.Split(http.DetectContentType(b), ";")[0]))
	for _, d := range []string{detected, httpDet} {
		if strings.Contains(d, "text/html") || strings.Contains(d, "image/svg") ||
			strings.Contains(d, "javascript") || strings.Contains(d, "application/xml") ||
			strings.Contains(d, "text/xml") || strings.Contains(d, "application/octet-stream") {
			return false
		}
		if d != "" && !strings.HasPrefix(d, "text/") && d != "application/json" && d != "text/csv" {
			return false
		}
	}
	if reDangerousMarkup.Match(b) || reDangerousScript.Match(b) {
		return false
	}
	if mimeType == "application/json" {
		trimmed := bytes.TrimSpace(b)
		if len(trimmed) == 0 {
			return false
		}
		if len(b) < sniffWindow {
			return json.Valid(trimmed)
		}
		switch trimmed[0] {
		case '{', '[', '"', '-', 't', 'f', 'n', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		default:
			return false
		}
		return isValidJSONPrefix(trimmed)
	}
	return true
}

func isBlockedLocalPath(realPath string) bool {
	lower := strings.ToLower(filepath.ToSlash(realPath))
	base := strings.ToLower(filepath.Base(realPath))
	for _, seg := range []string{"/.system_generated/", "/.ssh/", "/.gnupg/", "/.aws/", "/.kube/", "/.git/", "/daemon/", "/etc/"} {
		if strings.Contains(lower, seg) {
			return true
		}
	}
	if strings.HasPrefix(base, "hub_") && strings.HasSuffix(base, ".json") {
		return true
	}
	if strings.HasPrefix(base, ".env") || strings.HasSuffix(base, ".env") {
		return true
	}
	for _, blocked := range []string{
		"transcript.jsonl", "transcript_full.jsonl", "mcp_config.json", "config.json",
		"credentials.json", "token.json", "tokens.json", "auth.json", "cookies.json",
		"session.json", "secrets.yaml", "secrets.yml", "secrets.json", "keys_pool.json",
		"service-account.json", "kubeconfig",
		".npmrc", ".netrc", ".pypirc", ".pgpass", ".htpasswd", ".bash_history", ".zsh_history", ".git-credentials",
		"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "authorized_keys", "known_hosts",
		"shadow", "passwd",
	} {
		if base == blocked {
			return true
		}
	}
	for _, sub := range []string{"credential", "secret", "private_key", "id_rsa", "id_ed25519"} {
		if strings.Contains(base, sub) {
			return true
		}
	}
	for _, ext := range []string{".key", ".pem", ".p12", ".pfx", ".p8", ".jks", ".kdbx", ".db", ".sqlite", ".sqlite3", ".wal", ".shm"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}
