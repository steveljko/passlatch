// Package config loads and validates the server configuration from
// environment variables and an optional config.yaml in the data directory.
// Environment variables always win over the file.
package config

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

const envPrefix = "PASSLATCH_"

// Mode values.
const (
	ModeSingle = "single"
	ModeMulti  = "multi"
)

// Sign-up policies (multi user only).
const (
	SignupOpen   = "open"
	SignupInvite = "invite"
	SignupClosed = "closed"
)

// Database drivers.
const (
	DriverSQLite   = "sqlite"
	DriverPostgres = "postgres"
)

// Config is the validated server configuration.
type Config struct {
	Mode           string // empty until chosen by env or setup wizard
	DBDriver       string
	DatabaseURL    string
	DataDir        string
	Listen         string
	PublicURL      *url.URL // nil until chosen by env or setup wizard
	WebDir         string
	TLSCert        string
	TLSKey         string
	TrustedProxies []netip.Prefix
	LogLevel       slog.Level
	LogFormat      string // json or text
	CORSOrigins    []string

	// Server secrets, optionally provided as Docker/Podman secrets.
	OPAQUEServerKey []byte // encoded opaque.ServerKeyMaterial
	CookieKey       []byte // 32+ bytes
	SetupToken      string // optional preset setup token

	SessionIdleTimeout time.Duration
	SessionMaxLifetime time.Duration
	// ExtensionSessionMaxLifetime is the absolute lifetime of a browser
	// extension's session. Its token lives only in the browser's memory,
	// so closing the browser ends it sooner.
	ExtensionSessionMaxLifetime time.Duration
	FreshAuthWindow             time.Duration

	MaxItemSize      int
	MaxItemsPerUser  int
	MaxBatchItems    int
	MaxBodyBytes     int64
	DeletedRetention time.Duration
	InviteTTL        time.Duration

	// Rate limiting of sign-in, sign-up, setup and invite endpoints, per
	// client IP and per account: a burst, refilled one request per interval.
	RateLimitBurst    int
	RateLimitInterval time.Duration

	// Icons enables the website icon proxy. Browsers never contact the
	// sites in a vault; the server fetches icons for the host names the
	// front end asks for, so it learns those names.
	Icons bool
}

// Lookup returns the value of an environment variable.
type Lookup func(key string) (string, bool)

// Load reads configuration from the process environment.
func Load() (*Config, error) { return LoadFrom(os.LookupEnv) }

// LoadFrom reads configuration using lookup for environment variables. It also
// reads $PASSLATCH_DATA_DIR/config.yaml when present.
func LoadFrom(lookup Lookup) (*Config, error) {
	l := &loader{env: lookup}

	dataDir := l.raw("DATA_DIR")
	if dataDir == "" {
		dataDir = "./data"
	}
	if err := l.readFile(filepath.Join(dataDir, "config.yaml")); err != nil {
		return nil, err
	}

	c := &Config{DataDir: dataDir}
	c.Mode = strings.ToLower(l.str("MODE", ""))
	c.DBDriver = strings.ToLower(l.str("DB_DRIVER", DriverSQLite))
	c.DatabaseURL = l.secret("DATABASE_URL")
	c.Listen = l.str("LISTEN", ":8080")
	c.WebDir = l.str("WEB_DIR", "")
	c.TLSCert = l.str("TLS_CERT", "")
	c.TLSKey = l.str("TLS_KEY", "")
	c.LogFormat = strings.ToLower(l.str("LOG_FORMAT", "json"))
	c.SetupToken = l.secret("SETUP_TOKEN")

	if v := l.secret("OPAQUE_SERVER_KEY"); v != "" {
		c.OPAQUEServerKey = l.decodeKey("OPAQUE_SERVER_KEY", v)
	}
	if v := l.secret("COOKIE_KEY"); v != "" {
		c.CookieKey = l.decodeKey("COOKIE_KEY", v)
		if c.CookieKey != nil && len(c.CookieKey) < 32 {
			l.fail("COOKIE_KEY", "must be at least 32 bytes")
		}
	}

	if raw := l.str("PUBLIC_URL", ""); raw != "" {
		u, err := ParsePublicURL(raw)
		if err != nil {
			l.fail("PUBLIC_URL", err.Error())
		}
		c.PublicURL = u
	}

	for _, p := range splitList(l.str("TRUSTED_PROXIES", "")) {
		prefix, err := parsePrefix(p)
		if err != nil {
			l.fail("TRUSTED_PROXIES", fmt.Sprintf("invalid CIDR or IP %q", p))
			continue
		}
		c.TrustedProxies = append(c.TrustedProxies, prefix)
	}
	c.CORSOrigins = splitList(l.str("CORS_ORIGINS", ""))
	for _, o := range c.CORSOrigins {
		u, err := url.Parse(o)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Path != "" {
			l.fail("CORS_ORIGINS", fmt.Sprintf("invalid origin %q", o))
		}
	}

	if err := c.LogLevel.UnmarshalText([]byte(l.str("LOG_LEVEL", "info"))); err != nil {
		l.fail("LOG_LEVEL", "must be debug, info, warn or error")
	}

	c.SessionIdleTimeout = l.duration("SESSION_IDLE_TIMEOUT", 30*time.Minute)
	c.SessionMaxLifetime = l.duration("SESSION_MAX_LIFETIME", 12*time.Hour)
	c.ExtensionSessionMaxLifetime = l.duration("EXTENSION_SESSION_MAX_LIFETIME", 30*24*time.Hour)
	c.FreshAuthWindow = l.duration("FRESH_AUTH_WINDOW", 5*time.Minute)
	c.DeletedRetention = l.duration("DELETED_RETENTION", 30*24*time.Hour)
	c.InviteTTL = l.duration("INVITE_TTL", 7*24*time.Hour)
	c.MaxItemSize = l.integer("MAX_ITEM_SIZE", 64*1024)
	c.MaxItemsPerUser = l.integer("MAX_ITEMS_PER_USER", 10000)
	c.MaxBatchItems = l.integer("MAX_BATCH_ITEMS", 500)
	c.MaxBodyBytes = int64(l.integer("MAX_BODY_BYTES", 1<<20))
	c.RateLimitBurst = l.integer("RATE_LIMIT_BURST", 30)
	c.RateLimitInterval = l.duration("RATE_LIMIT_INTERVAL", 2*time.Second)
	c.Icons = l.boolean("ICONS", true)

	c.validate(l)
	if len(l.errs) > 0 {
		return nil, errors.Join(l.errs...)
	}
	return c, nil
}

func (c *Config) validate(l *loader) {
	switch c.Mode {
	case "", ModeSingle, ModeMulti:
	default:
		l.fail("MODE", "must be single or multi")
	}
	switch c.DBDriver {
	case DriverSQLite:
	case DriverPostgres:
		if c.DatabaseURL == "" {
			l.fail("DATABASE_URL", "is required when DB_DRIVER is postgres (or set DATABASE_URL_FILE)")
		} else if u, err := url.Parse(c.DatabaseURL); err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
			l.fail("DATABASE_URL", "must be a postgres:// URL")
		}
	default:
		l.fail("DB_DRIVER", "must be sqlite or postgres")
	}
	if c.DataDir == "" {
		l.fail("DATA_DIR", "must not be empty")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		l.fail("TLS_CERT", "TLS_CERT and TLS_KEY must be set together")
	}
	switch c.LogFormat {
	case "json", "text":
	default:
		l.fail("LOG_FORMAT", "must be json or text")
	}
	if c.SessionIdleTimeout < time.Minute {
		l.fail("SESSION_IDLE_TIMEOUT", "must be at least 1m")
	}
	if c.SessionMaxLifetime < c.SessionIdleTimeout {
		l.fail("SESSION_MAX_LIFETIME", "must be at least SESSION_IDLE_TIMEOUT")
	}
	if c.ExtensionSessionMaxLifetime < c.SessionIdleTimeout {
		l.fail("EXTENSION_SESSION_MAX_LIFETIME", "must be at least SESSION_IDLE_TIMEOUT")
	}
	if c.FreshAuthWindow < 30*time.Second {
		l.fail("FRESH_AUTH_WINDOW", "must be at least 30s")
	}
	if c.MaxItemSize < 1024 || c.MaxItemSize > 16<<20 {
		l.fail("MAX_ITEM_SIZE", "must be between 1024 and 16777216 bytes")
	}
	if c.MaxItemsPerUser < 1 {
		l.fail("MAX_ITEMS_PER_USER", "must be positive")
	}
	if c.MaxBatchItems < 1 || c.MaxBatchItems > 5000 {
		l.fail("MAX_BATCH_ITEMS", "must be between 1 and 5000")
	}
	if c.MaxBodyBytes < 64*1024 {
		l.fail("MAX_BODY_BYTES", "must be at least 65536")
	}
	if c.DeletedRetention < time.Hour {
		l.fail("DELETED_RETENTION", "must be at least 1h")
	}
	if c.RateLimitBurst < 1 {
		l.fail("RATE_LIMIT_BURST", "must be positive")
	}
	if c.RateLimitInterval <= 0 {
		l.fail("RATE_LIMIT_INTERVAL", "must be positive")
	}
	if c.InviteTTL < time.Minute {
		l.fail("INVITE_TTL", "must be at least 1m")
	}
}

// SQLitePath is the path of the SQLite database file.
func (c *Config) SQLitePath() string { return filepath.Join(c.DataDir, "passlatch.db") }

// ParsePublicURL validates a public URL: https, or http only for localhost.
func ParsePublicURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || u.Host == "" {
		return nil, errors.New("must be an absolute URL such as https://vault.example.com")
	}
	if u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return nil, errors.New("must not contain a path, query, fragment or credentials")
	}
	switch u.Scheme {
	case "https":
	case "http":
		h := u.Hostname()
		if h != "localhost" && h != "127.0.0.1" && h != "::1" {
			return nil, errors.New("must use https (http is only allowed for localhost)")
		}
	default:
		return nil, errors.New("must use https")
	}
	return u, nil
}

// ValidSignupPolicy reports whether p is a known sign-up policy.
func ValidSignupPolicy(p string) bool {
	return p == SignupOpen || p == SignupInvite || p == SignupClosed
}

type loader struct {
	env  Lookup
	file map[string]string
	errs []error
}

func (l *loader) fail(key, msg string) {
	l.errs = append(l.errs, fmt.Errorf("%s%s %s", envPrefix, key, msg))
}

func (l *loader) readFile(path string) error {
	b, err := os.ReadFile(path) // #nosec G304 -- path is derived from the configured data directory
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	l.file = make(map[string]string, len(m))
	for k, v := range m {
		key := strings.ToUpper(strings.ReplaceAll(k, "-", "_"))
		switch t := v.(type) {
		case []any:
			parts := make([]string, 0, len(t))
			for _, p := range t {
				parts = append(parts, fmt.Sprint(p))
			}
			l.file[key] = strings.Join(parts, ",")
		default:
			l.file[key] = fmt.Sprint(t)
		}
	}
	return nil
}

// raw returns the environment value, or the file value, for key.
func (l *loader) raw(key string) string {
	if v, ok := l.env(envPrefix + key); ok {
		return strings.TrimSpace(v)
	}
	return strings.TrimSpace(l.file[key])
}

func (l *loader) str(key, def string) string {
	if v := l.raw(key); v != "" {
		return v
	}
	return def
}

// secret reads KEY, or the file named by KEY_FILE. Setting both is an error.
func (l *loader) secret(key string) string {
	direct := l.raw(key)
	path := l.raw(key + "_FILE")
	if direct != "" && path != "" {
		l.fail(key, "and "+envPrefix+key+"_FILE must not both be set")
		return ""
	}
	if path == "" {
		return direct
	}
	b, err := os.ReadFile(path) // #nosec G304 -- operator-provided secret file
	if err != nil {
		l.fail(key+"_FILE", "cannot be read: "+err.Error())
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (l *loader) decodeKey(key, v string) []byte {
	b, err := decodeBase64(v)
	if err != nil {
		l.fail(key, "must be base64 encoded")
		return nil
	}
	return b
}

func (l *loader) duration(key string, def time.Duration) time.Duration {
	v := l.raw(key)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		l.fail(key, "must be a duration such as 30m or 12h")
		return def
	}
	return d
}

func (l *loader) boolean(key string, def bool) bool {
	switch strings.ToLower(l.raw(key)) {
	case "":
		return def
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	l.fail(key, "must be true or false")
	return def
}

func (l *loader) integer(key string, def int) int {
	v := l.raw(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		l.fail(key, "must be an integer")
		return def
	}
	return n
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}
