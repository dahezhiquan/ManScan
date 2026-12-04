package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadNotificationAndAIConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := "mysql:\n  username: test\n  host: localhost\n  port: 3306\n  database: test\nauth:\n  jwt_secret: " + strings.Repeat("a", 32) + "\n  api_key_encryption_key: " + strings.Repeat("b", 32) + "\nai:\n  platform_host: ai.example.test\nnotification:\n  public_url: https://app.example.test/\n"
	content += "eip:\n  platform_url: http://eip.example.test:8080/\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MANSCAN_CONFIG_FILE", path)
	t.Setenv("MANSCAN_PUBLIC_URL", "")
	cfg, err := Load()
	if err != nil || cfg.AI.PlatformHost != "ai.example.test" || cfg.Notification.PublicURL != "https://app.example.test" {
		t.Fatalf("Load() = %+v, error = %v", cfg, err)
	}
	if cfg.EIP.PlatformURL != "http://eip.example.test:8080/" {
		t.Fatal("EIP platform URL was not loaded from configuration")
	}
	t.Setenv("MANSCAN_PUBLIC_URL", "https://override.example.test")
	cfg, err = Load()
	if err != nil || cfg.Notification.PublicURL != "https://override.example.test" {
		t.Fatalf("environment override failed: %v", err)
	}
	t.Setenv("MANSCAN_PUBLIC_URL", "https://user@example.test/path")
	if _, err := Load(); err == nil {
		t.Fatal("invalid public URL accepted")
	}
}

func TestAPIKeyEncryptionConfiguration(t *testing.T) {
	for _, key := range []string{"", "short", strings.Repeat(" ", 32), strings.Repeat("x", 31)} {
		if err := (AuthConfig{APIKeyEncryptionKey: key}).ValidateAPIKeyEncryptionKey(); err == nil {
			t.Fatal("accepted an empty or short API Key encryption secret")
		}
	}
	fileKey := strings.Repeat("a", 32)
	cfg := AuthConfig{APIKeyEncryptionKey: fileKey}
	if err := cfg.ValidateAPIKeyEncryptionKey(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MANSCAN_API_KEY_ENCRYPTION_KEY", "")
	cfg.ApplyEnv()
	if cfg.APIKeyEncryptionKey != fileKey {
		t.Fatal("empty environment variable must preserve file configuration")
	}
	envKey := strings.Repeat("b", 32)
	t.Setenv("MANSCAN_API_KEY_ENCRYPTION_KEY", envKey)
	cfg.ApplyEnv()
	if cfg.APIKeyEncryptionKey != envKey {
		t.Fatal("environment variable must override file configuration")
	}
}
