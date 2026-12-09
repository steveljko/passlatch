// Package app wires configuration, storage, keys and the HTTP server
// together. The command and the end-to-end tests share it.
package app

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"

	"github.com/steveljko/passlatch/internal/audit"
	"github.com/steveljko/passlatch/internal/auth"
	"github.com/steveljko/passlatch/internal/config"
	"github.com/steveljko/passlatch/internal/httpapi"
	"github.com/steveljko/passlatch/internal/icons"
	"github.com/steveljko/passlatch/internal/setup"
	"github.com/steveljko/passlatch/internal/store/postgres"
	"github.com/steveljko/passlatch/internal/store/sqlite"
	"github.com/steveljko/passlatch/internal/store/sqlstore"
	"github.com/steveljko/passlatch/internal/web"
)

// OpenStore opens the configured database, creating the data directory.
func OpenStore(ctx context.Context, cfg *config.Config, migrate bool) (*sqlstore.Store, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("data directory: %w", err)
	}
	if cfg.DBDriver == config.DriverPostgres {
		return postgres.Open(ctx, cfg.DatabaseURL, migrate)
	}
	return sqlite.Open(ctx, cfg.SQLitePath(), migrate)
}

// App is a fully wired server, used by serve and by end-to-end tests.
type App struct {
	Server  *httpapi.Server
	Handler http.Handler
	Store   *sqlstore.Store
	Setup   *setup.Manager
}

func (a *App) Close() { _ = a.Store.Close() }

// Build opens the database, loads or creates keys and wires the server.
func Build(ctx context.Context, cfg *config.Config, log *slog.Logger, version string) (*App, error) {
	st, err := OpenStore(ctx, cfg, true)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*App, error) {
		_ = st.Close()
		return nil, err
	}
	keys, err := auth.LoadOrCreateKeys(cfg.DataDir, cfg.OPAQUEServerKey, cfg.CookieKey)
	if err != nil {
		return fail(fmt.Errorf("server keys: %w", err))
	}
	op, err := auth.NewOPAQUE(keys)
	if err != nil {
		return fail(err)
	}
	sm := setup.New(st, cfg.DataDir, log)
	if err := sm.Init(ctx, cfg.SetupToken); err != nil {
		return fail(fmt.Errorf("setup state: %w", err))
	}
	webHandler, present, err := web.Handler(cfg.WebDir)
	if err != nil {
		return fail(fmt.Errorf("front end: %w", err))
	}
	sessions := auth.NewSessions(st, keys, cfg.SessionIdleTimeout, cfg.SessionMaxLifetime)
	sessions.ExtMaxLifetime = cfg.ExtensionSessionMaxLifetime
	srv := httpapi.New(httpapi.Deps{
		Config:   cfg,
		Store:    st,
		Log:      log,
		Setup:    sm,
		OPAQUE:   op,
		Sessions: sessions,
		Audit:    audit.New(st, log),
		Web:      webHandler,
		Version:  version,
		Icons:    iconSource(cfg),
		TOTP:     auth.NewTOTP(keys),
	})
	if err := srv.LoadState(ctx); err != nil {
		return fail(err)
	}
	need, _ := sm.NeedsSetup(ctx)
	log.Info("passlatch started", "version", version, "db_driver", cfg.DBDriver, "needs_setup", need,
		"mode", cfg.Mode, "front_end", present)
	return &App{Server: srv, Handler: srv.Handler(), Store: st, Setup: sm}, nil
}

// iconSource returns the website icon proxy, or nil when it is disabled.
func iconSource(cfg *config.Config) httpapi.IconSource {
	if !cfg.Icons {
		return nil
	}
	return icons.New(icons.Options{})
}
