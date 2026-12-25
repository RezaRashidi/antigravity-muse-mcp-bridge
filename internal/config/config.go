// Package config manages configuration, token hashing, and atomic persistence for agy-muse-mcp.
package config

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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
	ListenAddr            string                   `json:"listen_addr"`
	PublicURL             string                   `json:"public_url"`
	DBPath                string                   `json:"db_path"`
	ArtifactDir           string                   `json:"artifact_dir"`
	SigningSecret         string                   `json:"signing_secret"`
	Tokens                []TokenRecord            `json:"tokens"`
	AllowedProjects       map[string]ProjectTarget `json:"allowed_projects"`
	DefaultProjectKey     string                   `json:"default_project_key"`
	MaxConcurrentAgy      int                      `json:"max_concurrent_agy"`
	TaskTimeoutMin        int                      `json:"task_timeout_min"`
	MaxHops               int                      `json:"max_hops"`
	MaxArtifactBytes      int64                    `json:"max_artifact_bytes"`
	ArtifactRetentionDays int                      `json:"artifact_retention_days"`
	MaxArtifactDiskBytes  int64                    `json:"max_artifact_disk_bytes"`
	DaemonURL             string                   `json:"daemon_url"`
	DaemonCAFile          string                   `json:"daemon_ca_file"`
	AntigravityHome       string                   `json:"antigravity_home"`
	AllowedUploadDirs     []string                 `json:"allowed_upload_dirs,omitempty"`
	AutoArchiveDone       bool                     `json:"auto_archive_done"`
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
		MaxConcurrentAgy:      2,
		TaskTimeoutMin:        10,
		MaxHops:               3,
		MaxArtifactBytes:      500 * 1024 * 1024, // 500 MiB
		ArtifactRetentionDays: 7,
		MaxArtifactDiskBytes:  5 * 1024 * 1024 * 1024, // 5 GiB
		DaemonURL:             "https://127.0.0.1:41999",
		DaemonCAFile:          "/root/.config/antigravity/local_ca_bundle.pem",
		AntigravityHome:       "/root/.gemini/antigravity",
		AutoArchiveDone:       true,
	}
}

// Load reads and normalizes a JSON config file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	cfg := DefaultConfig()
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.ApplyDefaults()
	return &cfg, nil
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
	if c.MaxConcurrentAgy <= 0 {
		c.MaxConcurrentAgy = def.MaxConcurrentAgy
	}
	if c.TaskTimeoutMin <= 0 {
		c.TaskTimeoutMin = def.TaskTimeoutMin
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
	if strings.TrimSpace(c.DaemonURL) == "" {
		c.DaemonURL = def.DaemonURL
	}
	if strings.TrimSpace(c.AntigravityHome) == "" {
		c.AntigravityHome = def.AntigravityHome
	}
}

// Save writes the config atomically with 0600 permissions.
func Save(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("mkdir config dir: %w", err)
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp." + RandomHex(6)
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename config: %w", err)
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
	if role != RoleMuse && role != RoleAntigravity && role != RoleAdmin {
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
