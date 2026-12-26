package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadCredentialFailClosedAndDefaults(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := DefaultConfig()
	cfg.SigningSecret = RandomHex(32)
	if err := Save(cfgPath, &cfg); err != nil {
		t.Fatal(err)
	}

	// Default MinFreeDiskBytes should be applied.
	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.MinFreeDiskBytes != 512*1024*1024 {
		t.Fatalf("expected 512 MiB default MinFreeDiskBytes, got %d", loaded.MinFreeDiskBytes)
	}

	// Empty CREDENTIALS_DIRECTORY/signing_secret must fail closed instead of falling back.
	credDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(credDir, "signing_secret"), []byte("   \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", credDir)
	if _, err := Load(cfgPath); err == nil {
		t.Fatal("Load must fail closed when credential signing_secret is empty")
	}

	// Valid credential file overrides config.json.
	want := RandomHex(32)
	if err := os.WriteFile(filepath.Join(credDir, "signing_secret"), []byte(want+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded2, err := Load(cfgPath)
	if err != nil || loaded2.SigningSecret != want {
		t.Fatalf("expected credential override, err=%v", err)
	}
}
