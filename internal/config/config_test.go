package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func envMap(m map[string]string) Lookup {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestDefaults(t *testing.T) {
	dir := t.TempDir()
	c, err := LoadFrom(envMap(map[string]string{"PASSLATCH_DATA_DIR": dir}))
	if err != nil {
		t.Fatal(err)
	}
	if c.DBDriver != DriverSQLite || c.Listen != ":8080" || c.MaxItemSize != 65536 {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	if c.PublicURL != nil || c.Mode != "" {
		t.Fatal("public URL and mode must be unset by default")
	}
	if c.SQLitePath() != filepath.Join(dir, "passlatch.db") {
		t.Fatal(c.SQLitePath())
	}
}

func TestEnvWinsOverFile(t *testing.T) {
	dir := t.TempDir()
	yaml := "listen: \":9000\"\nlog_level: debug\nmode: single\ntrusted_proxies:\n  - 10.0.0.0/8\n  - 192.168.1.1\n"
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadFrom(envMap(map[string]string{
		"PASSLATCH_DATA_DIR": dir,
		"PASSLATCH_LISTEN":   ":7000",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != ":7000" {
		t.Fatalf("env should win, got %s", c.Listen)
	}
	if c.Mode != ModeSingle || c.LogLevel.String() != "DEBUG" {
		t.Fatalf("file values not applied: %+v", c)
	}
	if len(c.TrustedProxies) != 2 || c.TrustedProxies[1].Bits() != 32 {
		t.Fatalf("trusted proxies: %v", c.TrustedProxies)
	}
}

func TestSecretFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "db-url")
	if err := os.WriteFile(p, []byte("postgres://u:p@db/passlatch\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadFrom(envMap(map[string]string{
		"PASSLATCH_DATA_DIR":          dir,
		"PASSLATCH_DB_DRIVER":         "postgres",
		"PASSLATCH_DATABASE_URL_FILE": p,
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.DatabaseURL != "postgres://u:p@db/passlatch" {
		t.Fatal("secret file not read")
	}
}

func TestValidationErrors(t *testing.T) {
	dir := t.TempDir()
	_, err := LoadFrom(envMap(map[string]string{
		"PASSLATCH_DATA_DIR":             dir,
		"PASSLATCH_MODE":                 "solo",
		"PASSLATCH_DB_DRIVER":            "postgres",
		"PASSLATCH_PUBLIC_URL":           "http://vault.example.com",
		"PASSLATCH_TRUSTED_PROXIES":      "nope",
		"PASSLATCH_SESSION_IDLE_TIMEOUT": "abc",
		"PASSLATCH_TLS_CERT":             "/x.pem",
		"PASSLATCH_COOKIE_KEY":           "c2hvcnQ=",
	}))
	if err == nil {
		t.Fatal("expected errors")
	}
	for _, want := range []string{"MODE", "DATABASE_URL", "PUBLIC_URL", "TRUSTED_PROXIES", "SESSION_IDLE_TIMEOUT", "TLS_CERT", "COOKIE_KEY"} {
		if !strings.Contains(err.Error(), "PASSLATCH_"+want) {
			t.Errorf("missing error for %s in %v", want, err)
		}
	}
}

func TestPublicURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://vault.example.com":  true,
		"https://vault.example.com/": true,
		"http://localhost:8080":      true,
		"http://example.com":         false,
		"https://example.com/vault":  false,
		"ftp://example.com":          false,
		"vault.example.com":          false,
	} {
		_, err := ParsePublicURL(raw)
		if (err == nil) != ok {
			t.Errorf("%s: err=%v want ok=%v", raw, err, ok)
		}
	}
}

func TestDurations(t *testing.T) {
	c, err := LoadFrom(envMap(map[string]string{
		"PASSLATCH_DATA_DIR":             t.TempDir(),
		"PASSLATCH_SESSION_IDLE_TIMEOUT": "10m",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.SessionIdleTimeout != 10*time.Minute {
		t.Fatal(c.SessionIdleTimeout)
	}
}
