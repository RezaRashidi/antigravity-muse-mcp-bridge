package artifacts

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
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
	"audio/aac":        ".aac",
	"audio/flac":       ".flac",
	"video/mp4":        ".mp4",
	"video/webm":       ".webm",
	"video/quicktime":  ".mov",
	"application/pdf":  ".pdf",
	"text/plain":       ".txt",
	"text/markdown":    ".md",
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
	reDangerousScript = regexp.MustCompile(`(?i)(?:(?:java|vb)script\s*:|data\s*:\s*text/html|\bon(?:load|error|click|mouseover|focus|focusin|toggle|start|canplay|animationstart|pointerover)\s*=)`)
)

func isAllowedUploadExt(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == "" {
		return false
	}
	return allowedLocalExts[ext]
}

func normalizeAllowedMIME(raw string, sniff []byte) (string, string, bool) {
	base := strings.ToLower(strings.TrimSpace(strings.Split(raw, ";")[0]))
	if base == "" || base == "application/octet-stream" {
		if len(sniff) > 0 {
			if m := detectMagicMIME(sniff); m != "" {
				base = m
			} else {
				base = strings.ToLower(strings.TrimSpace(strings.Split(http.DetectContentType(sniff), ";")[0]))
			}
		}
	}
	ext, ok := allowedMIMEs[base]
	if !ok {
		return "", "", false
	}
	if len(sniff) == 0 {
		return base, ext, true
	}
	if !matchesMagicAndSafe(base, sniff) {
		return "", "", false
	}
	return base, ext, true
}

func detectMagicMIME(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")):
		return "image/png"
	case bytes.HasPrefix(b, []byte{0xFF, 0xD8, 0xFF}):
		return "image/jpeg"
	case bytes.HasPrefix(b, []byte("GIF87a")) || bytes.HasPrefix(b, []byte("GIF89a")):
		return "image/gif"
	case len(b) >= 12 && bytes.Equal(b[:4], []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP")):
		return "image/webp"
	case bytes.HasPrefix(b, []byte("%PDF-")):
		return "application/pdf"
	case len(b) >= 12 && bytes.Equal(b[:4], []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WAVE")):
		return "audio/wav"
	case bytes.HasPrefix(b, []byte("OggS")):
		return "audio/ogg"
	case bytes.HasPrefix(b, []byte("fLaC")):
		return "audio/flac"
	case bytes.HasPrefix(b, []byte{0x1A, 0x45, 0xDF, 0xA3}):
		return "video/webm"
	case len(b) >= 8 && binary.BigEndian.Uint32(b[:4]) >= 8 && bytes.Equal(b[4:8], []byte("ftyp")):
		return "video/mp4"
	case bytes.HasPrefix(b, []byte("ID3")):
		return "audio/mpeg"
	default:
		return ""
	}
}

func matchesMagicAndSafe(mimeType string, b []byte) bool {
	switch mimeType {
	case "image/png":
		return bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n"))
	case "image/jpeg":
		return bytes.HasPrefix(b, []byte{0xFF, 0xD8, 0xFF})
	case "image/gif":
		return bytes.HasPrefix(b, []byte("GIF87a")) || bytes.HasPrefix(b, []byte("GIF89a"))
	case "image/webp":
		return len(b) >= 12 && bytes.Equal(b[:4], []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP"))
	case "application/pdf":
		return bytes.HasPrefix(b, []byte("%PDF-"))
	case "audio/wav", "audio/x-wav":
		return len(b) >= 12 && bytes.Equal(b[:4], []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WAVE"))
	case "audio/ogg":
		return bytes.HasPrefix(b, []byte("OggS"))
	case "audio/flac":
		return bytes.HasPrefix(b, []byte("fLaC"))
	case "audio/mpeg", "audio/mp3":
		if bytes.HasPrefix(b, []byte("ID3")) {
			return true
		}
		// Require valid MPEG frame header: sync 11 bits, non-reserved version/layer, non-bad bitrate.
		return len(b) >= 4 && b[0] == 0xFF && (b[1]&0xE0) == 0xE0 &&
			(b[1]&0x18) != 0x08 && (b[1]&0x06) != 0x00 && (b[2]&0xF0) != 0xF0
	case "audio/aac":
		if bytes.HasPrefix(b, []byte("ADIF")) {
			return true
		}
		// Require valid ADTS header: 12-bit sync + layer == 00.
		return len(b) >= 7 && b[0] == 0xFF && (b[1]&0xF6) == 0xF0
	case "video/mp4", "audio/mp4":
		return len(b) >= 8 && binary.BigEndian.Uint32(b[:4]) >= 8 && bytes.Equal(b[4:8], []byte("ftyp"))
	case "video/quicktime":
		if len(b) < 8 {
			return false
		}
		atomSize := binary.BigEndian.Uint32(b[:4])
		if atomSize != 1 && atomSize < 8 {
			return false
		}
		// Reject ASCII text prefixes masquerading as QuickTime box sizes.
		if atomSize > 256*1024*1024 {
			return false
		}
		box := string(b[4:8])
		return box == "ftyp" || box == "moov" || box == "mdat" || box == "wide" || box == "free"
	case "video/webm":
		return bytes.HasPrefix(b, []byte{0x1A, 0x45, 0xDF, 0xA3})
	case "text/plain", "text/markdown", "application/json":
		return isSafeTextPayload(mimeType, b)
	default:
		return false
	}
}

func isSafeTextPayload(mimeType string, b []byte) bool {
	if bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	// Block executables and binary archives disguised as text.
	if bytes.HasPrefix(b, []byte{0x7F, 'E', 'L', 'F'}) ||
		bytes.HasPrefix(b, []byte("PK\x03\x04")) ||
		bytes.HasPrefix(b, []byte{0x1F, 0x8B}) ||
		bytes.HasPrefix(b, []byte{0xCA, 0xFE, 0xBA, 0xBE}) ||
		bytes.HasPrefix(b, []byte{0xCF, 0xFA, 0xED, 0xFE}) ||
		bytes.HasPrefix(b, []byte{0xFE, 0xED, 0xFA, 0xCF}) {
		return false
	}
	detected := strings.ToLower(http.DetectContentType(b))
	if strings.Contains(detected, "text/html") || strings.Contains(detected, "image/svg") ||
		strings.Contains(detected, "javascript") || strings.Contains(detected, "application/octet-stream") {
		return false
	}
	if reDangerousMarkup.Match(b) || reDangerousScript.Match(b) {
		return false
	}
	if mimeType == "application/json" {
		trimmed := bytes.TrimSpace(b)
		if len(trimmed) == 0 {
			return false
		}
		if len(b) < sniffWindow && !json.Valid(trimmed) {
			return false
		}
		switch trimmed[0] {
		case '{', '[', '"', '-', 't', 'f', 'n', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		default:
			return false
		}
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
