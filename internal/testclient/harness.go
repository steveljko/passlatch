package testclient

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib" // pgx database/sql driver for test databases

	"github.com/steveljko/passlatch/internal/app"
	"github.com/steveljko/passlatch/internal/config"
)

// PublicURL is the origin test servers pretend to live at. The httptest
// certificate is valid for example.com, so TLS and WebAuthn origins work.
const PublicURL = "https://example.com"

// Env is a running server for tests.
type Env struct {
	T         testing.TB
	App       *app.App
	Config    *config.Config
	Logs      *SyncBuffer
	Server    *httptest.Server
	Transport http.RoundTripper
	DBURL     string // postgres only
}

// SyncBuffer is a goroutine-safe log sink.
type SyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *SyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *SyncBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

// Drivers lists the databases available to tests: SQLite always, Postgres
// when PASSLATCH_TEST_DATABASE_URL is set.
func Drivers() []string {
	d := []string{config.DriverSQLite}
	if os.Getenv("PASSLATCH_TEST_DATABASE_URL") != "" {
		d = append(d, config.DriverPostgres)
	}
	return d
}

// Start boots a server with the given driver and extra PASSLATCH_* settings.
func Start(t testing.TB, driver string, extra map[string]string) *Env {
	t.Helper()
	env := map[string]string{
		"PASSLATCH_DATA_DIR":  t.TempDir(),
		"PASSLATCH_DB_DRIVER": driver,
		"PASSLATCH_LOG_LEVEL": "debug",
		// One test client makes many requests from one IP; failures still
		// lock out after the free attempts.
		"PASSLATCH_RATE_LIMIT_BURST": "1000",
	}
	e := &Env{T: t, Logs: &SyncBuffer{}}
	if driver == config.DriverPostgres {
		e.DBURL = NewPostgresDB(t)
		env["PASSLATCH_DATABASE_URL"] = e.DBURL
	}
	for k, v := range extra {
		env[k] = v
	}
	cfg, err := config.LoadFrom(func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	if err != nil {
		t.Fatal(err)
	}
	e.Config = cfg
	log := slog.New(slog.NewJSONHandler(e.Logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	a, err := app.Build(context.Background(), cfg, log, "test")
	if err != nil {
		t.Fatal(err)
	}
	e.App = a
	e.Server = httptest.NewUnstartedServer(a.Handler)
	e.Server.Config.ErrorLog = slog.NewLogLogger(log.Handler(), slog.LevelDebug)
	e.Server.StartTLS()
	tr := e.Server.Client().Transport.(*http.Transport).Clone()
	addr := e.Server.Listener.Addr().String()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
	}
	e.Transport = tr
	t.Cleanup(func() {
		e.Server.Close()
		a.Close()
	})
	return e
}

// Client returns a new client for this server.
func (e *Env) Client(email, password string) *Client {
	return New(e.T, PublicURL, e.Transport, email, password)
}

// SetupToken reads the current setup token.
func (e *Env) SetupToken() string {
	e.T.Helper()
	tok, err := e.App.Setup.Token(context.Background())
	if err != nil {
		e.T.Fatal(err)
	}
	return tok
}

var dbN atomic.Int64

// NewPostgresDB creates an empty database for one test and returns its URL.
func NewPostgresDB(t testing.TB) string {
	t.Helper()
	base := os.Getenv("PASSLATCH_TEST_DATABASE_URL")
	if base == "" {
		t.Skip("PASSLATCH_TEST_DATABASE_URL not set")
	}
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	name := fmt.Sprintf("passlatch_t_%d_%d", time.Now().UnixNano(), dbN.Add(1))
	if _, err := admin.ExecContext(context.Background(), "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a, err := sql.Open("pgx", base)
		if err != nil {
			return
		}
		defer a.Close()
		_, _ = a.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}
