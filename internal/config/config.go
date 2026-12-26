// Package config manages configuration, token hashing, and atomic persistence for agy-muse-mcp.
package config

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Version is embedded at build time via -ldflags "-X agy-muse-mcp/internal/config.Version=...".
var Version = "dev"

const (
	RoleMuse        = "muse"
	RoleAntigravity = "antigravity"
	RoleAdmin       = "admin"
)

// ValidRole reports whether role is one of the three supported bridge roles.
func ValidRole(role string) bool {
	return role == RoleMuse || role == RoleAntigravity || role == RoleAdmin
}

// ProjectTarget maps an allowlisted project key to a concrete Antigravity project/environment.
type ProjectTarget struct {
	ProjectID     string `json:"project_id"`
	EnvironmentID string `json:"environment_id,omitempty"`
}

// TokenRecord stores a hashed Bearer token and its role scope.
type TokenRecord struct {
	ID         string `json:"id"`
	Role       string `json:"role"`
	Label      string `json:"label"`
	SHA256Hash string `json:"sha256_hash"`
	Revoked    bool   `json:"revoked,omitempty"`
	CreatedAt  string `json:"created_at"`
}

// Config defines runtime settings for the MCP bridge server.
type Config struct {
	ListenAddr                 string                   `json:"listen_addr"`
	PublicURL                  string                   `json:"public_url"`
	DBPath                     string                   `json:"db_path"`
	ArtifactDir                string                   `json:"artifact_dir"`
	SigningSecret              string                   `json:"signing_secret"`
	SigningKeyID               string                   `json:"signing_key_id,omitempty"`          // Deprecated: kept for upgrade compat with DisallowUnknownFields
	PreviousSigningSecret      string                   `json:"previous_signing_secret,omitempty"` //nolint
	PreviousSigningKeyID       string                   `json:"previous_signing_key_id,omitempty"` // Deprecated: kept for upgrade compat with DisallowUnknownFields
	Tokens                     []TokenRecord            `json:"tokens"`
	AllowedProjects            map[string]ProjectTarget `json:"allowed_projects"`
	DefaultProjectKey          string                   `json:"default_project_key"`
	AllowUnscopedWorkspace     bool                     `json:"allow_unscoped_workspace,omitempty"`
	RequireEphemeralTaskTokens bool                     `json:"require_ephemeral_task_tokens,omitempty"`
	AllowedModels              []string                 `json:"allowed_models,omitempty"`
	TrustedProxyHeader         string                   `json:"trusted_proxy_header,omitempty"`
	MaxConcurrentAgy           int                      `json:"max_concurrent_agy"`
	TaskTimeoutMin             int                      `json:"task_timeout_min"`
	MaxTaskTotalMin            int                      `json:"max_task_total_min,omitempty"`
	TaskRetentionDays          int                      `json:"task_retention_days,omitempty"`
	MaxHops                    int                      `json:"max_hops"`
	MaxArtifactBytes           int64                    `json:"max_artifact_bytes"`
	ArtifactRetentionDays      int                      `json:"artifact_retention_days"`
	MaxArtifactDiskBytes       int64                    `json:"max_artifact_disk_bytes"`
	MinFreeDiskBytes           int64                    `json:"min_free_disk_bytes,omitempty"`
	DaemonURL                  string                   `json:"daemon_url"`
	DaemonCAFile               string                   `json:"daemon_ca_file"`
	LanguageServerCAFile       string                   `json:"language_server_ca_file,omitempty"`
	DaemonMediaDir             string                   `json:"daemon_media_dir,omitempty"`
	AntigravityHome            string                   `json:"antigravity_home"`
	AllowedUploadDirs          []string                 `json:"allowed_upload_dirs,omitempty"`
	AutoArchiveDone            bool                     `json:"auto_archive_done"`
	AutoArchiveAfterHours      *int                     `json:"auto_archive_after_hours,omitempty"`
	NotifyModel                string                   `json:"notify_model,omitempty"`
}

func intPtr(v int) *int { return &v }

// EffectiveAutoArchiveHours returns the configured task auto-archive timeout in hours (0 disables time-based archiving).
func (c *Config) EffectiveAutoArchiveHours() int {
	if c == nil || c.AutoArchiveAfterHours == nil || *c.AutoArchiveAfterHours <= 0 {
		return 0
	}
	return *c.AutoArchiveAfterHours
}

// DefaultConfig returns secure defaults for local/VPS deployment.
func DefaultConfig() Config {
	return Config{
		ListenAddr:            "127.0.0.1:43100",
		PublicURL:             "https://mcp.example.com",
		DBPath:                "/var/lib/agy-muse-mcp/bridge.db",
		ArtifactDir:           "/var/lib/agy-muse-mcp/artifacts",
		AllowedProjects:       map[string]ProjectTarget{},
		DefaultProjectKey:     "default",
		TrustedProxyHeader:    "x-forwarded-for",
		MaxConcurrentAgy:      2,
		TaskTimeoutMin:        10,
		MaxTaskTotalMin:       30,
		TaskRetentionDays:     90,
		MaxHops:               3,
		MaxArtifactBytes:      500 * 1024 * 1024, // 500 MiB
		ArtifactRetentionDays: 7,
		MaxArtifactDiskBytes:  5 * 1024 * 1024 * 1024, // 5 GiB
		MinFreeDiskBytes:      512 * 1024 * 1024,      // 512 MiB safety floor on artifact filesystem
		DaemonURL:             "https://127.0.0.1:41999",
		DaemonCAFile:          "/root/.config/antigravity/local_ca_bundle.pem",
		AntigravityHome:       "/root/.gemini/antigravity",
		AutoArchiveDone:       true,
		AutoArchiveAfterHours: intPtr(24),
	}
}

// LoadRaw reads and normalizes config.json WITHOUT overlaying systemd CREDENTIALS_DIRECTORY.
// CLI mutation commands (token create/revoke) must use LoadRaw so credentials are never written back to config.json.
func LoadRaw(path string) (*Config, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- explicit CLI config path
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg := DefaultConfig()
	// Clear default TrustedProxyHeader before unmarshal so ApplyDefaults can detect omitted field on loopback URLs.
	cfg.TrustedProxyHeader = ""
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("parse config %s: unexpected trailing JSON data", path)
	}
	cfg.ApplyDefaults()
	return &cfg, nil
}

func readOptionalCredential(credDir, name string) (string, bool, error) {
	credPath := filepath.Join(credDir, name)
	secretBytes, sErr := os.ReadFile(credPath) // #nosec G304 -- systemd CREDENTIALS_DIRECTORY
	if sErr != nil {
		if errors.Is(sErr, os.ErrNotExist) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("read credential %s: %w", name, sErr)
	}
	s := strings.TrimSpace(string(secretBytes))
	if s == "" {
		return "", false, fmt.Errorf("credential %s is empty", name)
	}
	return s, true, nil
}

// Load reads and normalizes a JSON config file, applying systemd LoadCredential overrides when present.
func Load(path string) (*Config, error) {
	cfg, err := LoadRaw(path)
	if err != nil {
		return nil, err
	}
	if credDir := strings.TrimSpace(os.Getenv("CREDENTIALS_DIRECTORY")); credDir != "" {
		if s, ok, err := readOptionalCredential(credDir, "signing_secret"); err != nil {
			return nil, err
		} else if ok {
			cfg.SigningSecret = s
		}
		if s, ok, err := readOptionalCredential(credDir, "previous_signing_secret"); err != nil {
			return nil, err
		} else if ok {
			cfg.PreviousSigningSecret = s
		}
	}
	return cfg, nil
}

// ApplyDefaults fills missing zero values safely.
func (c *Config) ApplyDefaults() {
	def := DefaultConfig()
	if strings.TrimSpace(c.ListenAddr) == "" {
		c.ListenAddr = def.ListenAddr
	}
	c.PublicURL = strings.TrimRight(strings.TrimSpace(c.PublicURL), "/")
	if c.PublicURL == "" {
		c.PublicURL = def.PublicURL
	}
	if strings.TrimSpace(c.DBPath) == "" {
		c.DBPath = def.DBPath
	}
	if strings.TrimSpace(c.ArtifactDir) == "" {
		c.ArtifactDir = def.ArtifactDir
	}
	if c.AllowedProjects == nil {
		c.AllowedProjects = map[string]ProjectTarget{}
	}
	if strings.TrimSpace(c.DefaultProjectKey) == "" {
		c.DefaultProjectKey = def.DefaultProjectKey
	}
	c.TrustedProxyHeader = strings.ToLower(strings.TrimSpace(c.TrustedProxyHeader))
	if c.TrustedProxyHeader == "" {
		// On loopback-only PublicURL deployments (no reverse proxy), never trust X-Forwarded-For by default.
		if u, err := url.Parse(c.PublicURL); err == nil {
			h := strings.ToLower(u.Hostname())
			if h == "127.0.0.1" || h == "localhost" || h == "::1" {
				c.TrustedProxyHeader = "none"
			}
		}
		if c.TrustedProxyHeader == "" {
			c.TrustedProxyHeader = def.TrustedProxyHeader
		}
	}
	if c.MaxConcurrentAgy <= 0 {
		c.MaxConcurrentAgy = def.MaxConcurrentAgy
	}
	if c.TaskTimeoutMin <= 0 {
		c.TaskTimeoutMin = def.TaskTimeoutMin
	}
	if c.MaxTaskTotalMin <= 0 {
		c.MaxTaskTotalMin = max(c.TaskTimeoutMin*3, def.MaxTaskTotalMin)
	}
	if c.MaxTaskTotalMin < c.TaskTimeoutMin {
		c.MaxTaskTotalMin = c.TaskTimeoutMin
	}
	if c.TaskRetentionDays <= 0 {
		c.TaskRetentionDays = def.TaskRetentionDays
	}
	if c.MaxHops <= 0 {
		c.MaxHops = def.MaxHops
	}
	if c.MaxArtifactBytes <= 0 {
		c.MaxArtifactBytes = def.MaxArtifactBytes
	}
	if c.ArtifactRetentionDays <= 0 {
		c.ArtifactRetentionDays = def.ArtifactRetentionDays
	}
	if c.MaxArtifactDiskBytes <= 0 {
		c.MaxArtifactDiskBytes = def.MaxArtifactDiskBytes
	}
	if c.MinFreeDiskBytes <= 0 {
		c.MinFreeDiskBytes = def.MinFreeDiskBytes
	}
	if strings.TrimSpace(c.DaemonURL) == "" {
		c.DaemonURL = def.DaemonURL
	}
	if strings.TrimSpace(c.AntigravityHome) == "" {
		c.AntigravityHome = def.AntigravityHome
	}
	if c.AutoArchiveAfterHours == nil {
		c.AutoArchiveAfterHours = intPtr(24)
	} else if *c.AutoArchiveAfterHours < 0 {
		c.AutoArchiveAfterHours = intPtr(0)
	}
}

// ValidateSigningSecret rejects empty, short, low-entropy, or placeholder signing secrets.
func ValidateSigningSecret(secret string) error {
	s := strings.TrimSpace(secret)
	if len(s) < 32 {
		return fmt.Errorf("signing_secret must be at least 64 hex chars (32 random bytes); run 'agy-muse-mcp init' first")
	}
	upper := strings.ToUpper(s)
	for _, bad := range []string{"REPLACE", "CHANGEME", "CHANGE_ME", "YOUR_SECRET", "EXAMPLE", "PLACEHOLDER", "DEFAULT_SECRET"} {
		if strings.Contains(upper, bad) {
			return fmt.Errorf("signing_secret contains placeholder text; generate a random 64-char hex secret via 'agy-muse-mcp init'")
		}
	}
	uniq := make(map[byte]struct{}, len(s))
	allHex := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		uniq[c] = struct{}{}
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			allHex = false
		}
	}
	if allHex {
		if len(s) < 64 || len(uniq) < 8 {
			return fmt.Errorf("hex signing_secret must be at least 64 high-entropy hex characters (32 bytes)")
		}
		return nil
	}
	if len(uniq) < 12 {
		return fmt.Errorf("signing_secret has insufficient entropy")
	}
	return nil
}

// CheckFilePermissions ensures config.json is not world-accessible on Unix systems.
func CheckFilePermissions(path string) (string, error) {
	if runtime.GOOS == "windows" {
		return "", nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	perm := info.Mode().Perm()
	if perm&0o007 != 0 {
		return "", fmt.Errorf("config %s has insecure world permissions (%04o); run 'chmod 600 %s'", path, perm, path)
	}
	if perm&0o070 != 0 {
		return fmt.Sprintf("config %s is group-accessible (%04o); prefer 0600 if not shared via service group", path, perm), nil
	}
	return "", nil
}

// Save writes the config atomically with 0600 permissions and fsync durability.
func Save(path string, cfg *Config) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir config dir: %w", err)
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp." + RandomHex(6)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600) // #nosec G304 -- atomic temp file alongside config path
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename config: %w", err)
	}
	if df, err := os.Open(dir); err == nil { // #nosec G304 -- config parent directory fsync
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

// HashToken returns lowercase hex SHA-256 of a raw Bearer token.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

// RandomHex generates n random bytes encoded as lowercase hex.
func RandomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return hex.EncodeToString(b)
}

// GenerateToken creates a prefixed high-entropy token and its hashed record.
func GenerateToken(role, label string) (string, TokenRecord, error) {
	role = strings.ToLower(strings.TrimSpace(role))
	if !ValidRole(role) {
		return "", TokenRecord{}, fmt.Errorf("invalid role %q", role)
	}
	prefix := "am_" + role[:3] + "_"
	raw := prefix + RandomHex(24)
	rec := TokenRecord{
		ID:         "tok_" + RandomHex(6),
		Role:       role,
		Label:      strings.TrimSpace(label),
		SHA256Hash: HashToken(raw),
		CreatedAt:  time.Now().UTC().Format(time.RFC3339),
	}
	return raw, rec, nil
}
