// Command passlatch is the passlatch server: a zero-knowledge password
// manager backend that stores only client-encrypted data.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/steveljko/passlatch/internal/app"
	"github.com/steveljko/passlatch/internal/config"
	"github.com/steveljko/passlatch/internal/setup"
	"github.com/steveljko/passlatch/internal/store/postgres"
	"github.com/steveljko/passlatch/internal/store/sqlite"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `passlatch - zero-knowledge password manager server

Usage:
  passlatch [command]

Commands:
  serve         run the server (default)
  migrate       apply database migrations and exit
  setup-token   print the one-time setup token (--rotate to replace it)
  upgrade-to-multi
                turn a single-user server into a multi-user one (one-way)
  healthcheck   exit 0 if the local server answers /healthz
  version       print the version

Configuration comes from PASSLATCH_* environment variables and an optional
config.yaml in PASSLATCH_DATA_DIR. See README.md.
`

func main() {
	cmd := "serve"
	args := os.Args[1:]
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve()
	case "migrate":
		err = migrate()
	case "setup-token":
		err = setupToken(args)
	case "upgrade-to-multi":
		err = upgradeToMulti(args)
	case "healthcheck":
		err = healthcheck()
	case "version", "--version", "-v":
		fmt.Printf("passlatch %s (%s, %s/%s)\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "passlatch:", err)
		os.Exit(1)
	}
}

func newLogger(cfg *config.Config, w io.Writer) *slog.Logger {
	opts := &slog.HandlerOptions{Level: cfg.LogLevel}
	if cfg.LogFormat == "text" {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}

func serve() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("invalid configuration:\n%w", err)
	}
	log := newLogger(cfg, os.Stdout)
	slog.SetDefault(log)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	a, err := app.Build(ctx, cfg, log, version)
	if err != nil {
		return err
	}
	defer a.Close()

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           a.Handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	go a.Server.Maintain(ctx, 15*time.Minute)

	errc := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", cfg.Listen, "tls", cfg.TLSCert != "")
		if cfg.TLSCert != "" {
			errc <- srv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		log.Info("shutting down")
		sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			return err
		}
	}
	log.Info("stopped")
	return nil
}

func migrate() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("invalid configuration:\n%w", err)
	}
	ctx := context.Background()
	var n int
	if cfg.DBDriver == config.DriverPostgres {
		n, err = postgres.Migrate(ctx, cfg.DatabaseURL)
	} else {
		if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
			return err
		}
		n, err = sqlite.Migrate(ctx, cfg.SQLitePath())
	}
	if err != nil {
		return err
	}
	fmt.Printf("applied %d migration(s)\n", n)
	return nil
}

func setupToken(args []string) error {
	fs := flag.NewFlagSet("setup-token", flag.ContinueOnError)
	rotate := fs.Bool("rotate", false, "replace the token with a new one")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("invalid configuration:\n%w", err)
	}
	ctx := context.Background()
	st, err := app.OpenStore(ctx, cfg, true)
	if err != nil {
		return err
	}
	defer st.Close()
	sm := setup.New(st, cfg.DataDir, slog.New(slog.DiscardHandler))
	var tok string
	if *rotate {
		tok, err = sm.Rotate(ctx)
	} else {
		tok, err = sm.Token(ctx)
	}
	if errors.Is(err, setup.ErrComplete) {
		return errors.New("setup is already complete; there is no setup token")
	}
	if err != nil {
		return err
	}
	fmt.Println(tok)
	return nil
}

const upgradeNotice = `This turns this single-user server into a multi-user one, so you can
invite people and share items with them. It cannot be undone.

  - Your account stays as it is and becomes the admin.
  - Sign-up starts as invite-only; change it under Settings, Admin.
  - Your vault, keys and Secret Key do not change.

Run it again with --yes to go ahead, then restart the server.
`

func upgradeToMulti(args []string) error {
	fs := flag.NewFlagSet("upgrade-to-multi", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "confirm the one-way upgrade")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("invalid configuration:\n%w", err)
	}
	if cfg.Mode == config.ModeSingle {
		return errors.New("PASSLATCH_MODE=single is set: remove it (or set it to multi) first, or the server will refuse to start after the upgrade")
	}
	if !*yes {
		fmt.Print(upgradeNotice)
		return errors.New("not upgraded (no --yes)")
	}
	ctx := context.Background()
	st, err := app.OpenStore(ctx, cfg, true)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := setup.UpgradeToMulti(ctx, st); err != nil {
		return err
	}
	fmt.Println("Upgraded to multi-user mode. Restart the server to apply it.")
	return nil
}

// healthcheck is used by the container HEALTHCHECK; the image has no shell
// or curl, so the binary checks itself.
func healthcheck() error {
	listen := os.Getenv("PASSLATCH_LISTEN")
	if listen == "" {
		listen = ":8080"
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	scheme := "http"
	client := &http.Client{Timeout: 3 * time.Second}
	if os.Getenv("PASSLATCH_TLS_CERT") != "" {
		scheme = "https"
		client.Transport = &http.Transport{
			// Loopback check of our own listener; the certificate names the
			// public host, not 127.0.0.1.
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, // #nosec G402
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// The target is this container's own listener from PASSLATCH_LISTEN.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+net.JoinHostPort(host, port)+"/healthz", nil) // #nosec G704
	if err != nil {
		return err
	}
	resp, err := client.Do(req) // #nosec G704
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz returned %d", resp.StatusCode)
	}
	return nil
}
