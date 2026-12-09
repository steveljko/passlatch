// Package httpapi implements the JSON API under /api/v1, the health
// endpoints and the middleware around everything the server serves.
package httpapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/steveljko/passlatch/internal/audit"
	"github.com/steveljko/passlatch/internal/auth"
	"github.com/steveljko/passlatch/internal/config"
	"github.com/steveljko/passlatch/internal/icons"
	"github.com/steveljko/passlatch/internal/setup"
	"github.com/steveljko/passlatch/internal/store"
)

// MinClientVersion is the oldest front end this server supports.
const MinClientVersion = "0.1.0"

// Deps are the server's collaborators.
type Deps struct {
	Config   *config.Config
	Store    store.Store
	Log      *slog.Logger
	Setup    *setup.Manager
	OPAQUE   *auth.OPAQUE
	Sessions *auth.Sessions
	Audit    *audit.Recorder
	Limiter  Limiter // nil means in-memory with the default policy
	Web      http.Handler
	Version  string
	Icons    IconSource // nil disables the website icon proxy
	TOTP     *auth.TOTP // nil disables authenticator apps
}

// IconSource fetches website icons; *icons.Service in production.
type IconSource interface {
	Get(ctx context.Context, host string) (*icons.Icon, error)
	Cached(host string) bool
}

type Server struct {
	cfg      *config.Config
	store    store.Store
	log      *slog.Logger
	setup    *setup.Manager
	opaque   *auth.OPAQUE
	sessions *auth.Sessions
	audit    *audit.Recorder
	limiter  Limiter
	web      http.Handler
	version  string
	state    *runtimeState
	icons    IconSource
	totp     *auth.TOTP
	// iconFetches limits icon requests that reach the network, per user.
	iconFetches Limiter
	// accounts counts failed sign-ins per account from every network
	// together. Its threshold is high: per-network failures lock out
	// early (see loginKeys), so one attacker cannot lock someone out.
	accounts Limiter
	// proxyHint warns once when requests look proxied but no proxy is trusted.
	proxyHint sync.Once

	logins   *auth.Ephemeral[pendingLogin]
	regs     *auth.Ephemeral[pendingRegistration]
	ceremony *auth.Ephemeral[pendingCeremony]
}

func New(d Deps) *Server {
	lim := d.Limiter
	if lim == nil {
		p := DefaultLimitPolicy()
		if d.Config.RateLimitBurst > 0 {
			p.Burst = float64(d.Config.RateLimitBurst)
		}
		if d.Config.RateLimitInterval > 0 {
			p.Per = d.Config.RateLimitInterval
		}
		lim = NewMemoryLimiter(p)
	}
	return &Server{
		cfg: d.Config, store: d.Store, log: d.Log, setup: d.Setup, opaque: d.OPAQUE,
		sessions: d.Sessions, audit: d.Audit, limiter: lim, web: d.Web, version: d.Version,
		state: &runtimeState{},
		icons: d.Icons,
		totp:  d.TOTP,
		iconFetches: NewMemoryLimiter(LimitPolicy{
			Burst: 120, Per: 500 * time.Millisecond, FreeFailures: 1 << 30,
			BaseLockout: time.Second, MaxLockout: time.Second,
			ForgetAfter: time.Hour, MaxKeys: 100000, CleanEveryKeys: 1000,
		}),
		accounts: NewMemoryLimiter(AccountLimitPolicy()),
		logins:   auth.NewEphemeral[pendingLogin](50000),
		regs:     auth.NewEphemeral[pendingRegistration](10000),
		ceremony: auth.NewEphemeral[pendingCeremony](50000),
	}
}

// runtimeState holds settings chosen at setup time.
type runtimeState struct {
	mu        sync.RWMutex
	mode      string
	policy    string
	publicURL *url.URL
	webauthn  *webauthn.WebAuthn
}

func (st *runtimeState) Mode() string {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.mode
}

func (st *runtimeState) Policy() string {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.policy
}

func (st *runtimeState) WebAuthn() *webauthn.WebAuthn {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.webauthn
}

func (st *runtimeState) PublicURL() *url.URL {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.publicURL
}

func (st *runtimeState) setPolicy(p string) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.policy = p
}

func (st *runtimeState) apply(mode, policy string, u *url.URL) error {
	var wa *webauthn.WebAuthn
	if u != nil {
		var err error
		wa, err = newWebAuthn(u)
		if err != nil {
			return err
		}
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	st.mode, st.policy, st.publicURL, st.webauthn = mode, policy, u, wa
	return nil
}

// ErrModeMismatch means PASSLATCH_MODE disagrees with the stored mode.
var ErrModeMismatch = errors.New("PASSLATCH_MODE does not match the mode chosen at setup; the mode cannot change after setup")

// LoadState reads the mode, sign-up policy and public URL chosen at setup.
// The environment wins for the public URL; the mode can never change.
func (s *Server) LoadState(ctx context.Context) error {
	need, err := s.setup.NeedsSetup(ctx)
	if err != nil {
		return err
	}
	if need {
		return s.state.apply(s.cfg.Mode, "", s.cfg.PublicURL)
	}
	get := func(k string) (string, error) {
		v, err := s.store.GetSetting(ctx, k)
		if errors.Is(err, store.ErrNotFound) {
			return "", nil
		}
		return v, err
	}
	mode, err := get(store.SettingMode)
	if err != nil {
		return err
	}
	if s.cfg.Mode != "" && s.cfg.Mode != mode {
		return ErrModeMismatch
	}
	policy, err := get(store.SettingSignupPolicy)
	if err != nil {
		return err
	}
	if mode == config.ModeSingle {
		policy = config.SignupClosed
	}
	u := s.cfg.PublicURL
	if u == nil {
		raw, err := get(store.SettingPublicURL)
		if err != nil {
			return err
		}
		if raw != "" {
			if u, err = config.ParsePublicURL(raw); err != nil {
				return err
			}
		}
	}
	return s.state.apply(mode, policy, u)
}

// Handler returns the root handler with all middleware applied.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.routes(mux)
	var h http.Handler = mux
	h = s.setupGate(h)
	h = s.cors(h)
	h = s.securityHeaders(h)
	h = s.logRequests(h)
	return h
}

// route registers a handler with a body limit and records the pattern for
// the request log.
func (s *Server) route(mux *http.ServeMux, pattern string, h http.HandlerFunc, maxBody int64) {
	if maxBody == 0 {
		maxBody = s.cfg.MaxBodyBytes
	}
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		info(r).route = pattern
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		h(w, r)
	})
}

func (s *Server) routes(mux *http.ServeMux) {
	const p = "/api/v1/"
	small := int64(64 << 10)
	batchBody := int64(s.cfg.MaxBatchItems)*int64(s.cfg.MaxItemSize)*2 + (1 << 20)

	s.route(mux, "GET /healthz", s.handleHealthz, small)
	s.route(mux, "GET /readyz", s.handleReadyz, small)

	s.route(mux, "GET "+p+"server-info", s.handleServerInfo, small)
	s.route(mux, "GET "+p+"setup/status", s.handleSetupStatus, small)
	s.route(mux, "POST "+p+"setup/start", s.limited("setup", s.handleSetupStart), small)
	s.route(mux, "POST "+p+"setup", s.limited("setup", s.handleSetupFinish), small)

	s.route(mux, "POST "+p+"auth/register/start", s.limited("register", s.handleRegisterStart), small)
	s.route(mux, "POST "+p+"auth/register/finish", s.limited("register", s.handleRegisterFinish), small)
	s.route(mux, "POST "+p+"auth/login/start", s.limited("login", s.handleLoginStart), small)
	s.route(mux, "POST "+p+"auth/login/finish", s.limited("login", s.handleLoginFinish), small)
	s.route(mux, "POST "+p+"auth/passkey/options", s.limited("login", s.handlePasskeySignInOptions), small)
	s.route(mux, "POST "+p+"auth/passkey/finish", s.limited("login", s.handlePasskeySignInFinish), small)
	s.route(mux, "POST "+p+"auth/logout", s.authed(authOpts{allowPending: true}, s.handleLogout), small)

	s.route(mux, "GET "+p+"session", s.authed(authOpts{allowPending: true}, s.handleSession), small)
	s.route(mux, "GET "+p+"sessions", s.authed(authOpts{}, s.handleListSessions), small)
	s.route(mux, "DELETE "+p+"sessions/{id}", s.authed(authOpts{}, s.handleRevokeSession), small)
	s.route(mux, "POST "+p+"sessions/revoke-others", s.authed(authOpts{}, s.handleRevokeOtherSessions), small)
	s.route(mux, "GET "+p+"devices", s.authed(authOpts{}, s.handleListDevices), small)
	s.route(mux, "DELETE "+p+"devices/{id}", s.authed(authOpts{}, s.handleDeleteDevice), small)

	s.route(mux, "GET "+p+"account", s.authed(authOpts{}, s.handleAccount), small)
	s.route(mux, "GET "+p+"account/keys", s.authed(authOpts{}, s.handleAccountKeys), small)
	s.route(mux, "GET "+p+"account/audit", s.authed(authOpts{}, s.handleAccountAudit), small)
	s.route(mux, "POST "+p+"account/password/start", s.authed(authOpts{fresh: true}, s.handlePasswordStart), small)
	s.route(mux, "POST "+p+"account/password/finish", s.authed(authOpts{fresh: true}, s.handlePasswordFinish), small)
	s.route(mux, "DELETE "+p+"account", s.authed(authOpts{fresh: true}, s.handleDeleteAccount), small)

	s.route(mux, "POST "+p+"webauthn/register/options", s.authed(authOpts{fresh: true}, s.handleWebAuthnRegisterOptions), small)
	s.route(mux, "POST "+p+"webauthn/register/finish", s.authed(authOpts{fresh: true}, s.handleWebAuthnRegisterFinish), small)
	s.route(mux, "POST "+p+"webauthn/login/options", s.authed(authOpts{allowPending: true}, s.handleWebAuthnLoginOptions), small)
	s.route(mux, "POST "+p+"webauthn/login/finish", s.authed(authOpts{allowPending: true}, s.handleWebAuthnLoginFinish), small)
	s.route(mux, "GET "+p+"webauthn/credentials", s.authed(authOpts{}, s.handleListWebAuthn), small)
	s.route(mux, "DELETE "+p+"webauthn/credentials/{id}", s.authed(authOpts{fresh: true}, s.handleDeleteWebAuthn), small)

	itemBody := int64(s.cfg.MaxItemSize)*2 + (64 << 10)
	s.route(mux, "GET "+p+"items", s.authed(authOpts{}, s.handleSyncItems), small)
	s.route(mux, "POST "+p+"items", s.authed(authOpts{}, s.handleCreateItem), itemBody)
	s.route(mux, "POST "+p+"items/batch", s.authed(authOpts{}, s.handleBatchItems), batchBody)
	s.route(mux, "GET "+p+"items/{id}", s.authed(authOpts{}, s.handleGetItem), small)
	s.route(mux, "PUT "+p+"items/{id}", s.authed(authOpts{}, s.handleUpdateItem), itemBody)
	s.route(mux, "DELETE "+p+"items/{id}", s.authed(authOpts{}, s.handleDeleteItem), small)

	multi := authOpts{multi: true}
	s.route(mux, "POST "+p+"users/lookup", s.authed(multi, s.handleUserLookup), small)
	s.route(mux, "GET "+p+"items/{id}/access", s.authed(multi, s.handleListAccess), small)
	s.route(mux, "POST "+p+"items/{id}/access", s.authed(multi, s.handleGrantAccess), small)
	s.route(mux, "PATCH "+p+"items/{id}/access/{userId}", s.authed(multi, s.handleSetPermission), small)
	s.route(mux, "DELETE "+p+"items/{id}/access/{userId}", s.authed(multi, s.handleRevokeAccess), small)
	s.route(mux, "POST "+p+"items/{id}/rotate", s.authed(multi, s.handleRotateKey), itemBody+(1<<20))

	admin := authOpts{multi: true, admin: true}
	// Changes need a recent sign-in, so a stolen admin session alone
	// cannot take over or delete accounts.
	adminChange := authOpts{multi: true, admin: true, fresh: true}
	s.route(mux, "GET "+p+"admin/users", s.authed(admin, s.handleAdminListUsers), small)
	s.route(mux, "PATCH "+p+"admin/users/{id}", s.authed(adminChange, s.handleAdminUpdateUser), small)
	s.route(mux, "DELETE "+p+"admin/users/{id}", s.authed(adminChange, s.handleAdminDeleteUser), small)
	s.route(mux, "POST "+p+"admin/users/{id}/reset-mfa", s.authed(adminChange, s.handleAdminResetMFA), small)
	s.route(mux, "GET "+p+"admin/invites", s.authed(admin, s.handleAdminListInvites), small)
	s.route(mux, "POST "+p+"admin/invites", s.authed(adminChange, s.handleAdminCreateInvite), small)
	s.route(mux, "DELETE "+p+"admin/invites/{id}", s.authed(adminChange, s.handleAdminDeleteInvite), small)
	s.route(mux, "GET "+p+"admin/settings", s.authed(admin, s.handleAdminGetSettings), small)
	s.route(mux, "PUT "+p+"admin/settings", s.authed(adminChange, s.handleAdminPutSettings), small)
	s.route(mux, "GET "+p+"admin/audit", s.authed(admin, s.handleAdminAudit), small)

	s.route(mux, "POST "+p+"auth/totp", s.authed(authOpts{allowPending: true}, s.handleTOTPLogin), small)
	s.route(mux, "POST "+p+"account/totp/setup", s.authed(authOpts{fresh: true}, s.handleTOTPSetup), small)
	s.route(mux, "PUT "+p+"account/totp", s.authed(authOpts{fresh: true}, s.handleTOTPEnable), small)
	s.route(mux, "DELETE "+p+"account/totp", s.authed(authOpts{fresh: true}, s.handleTOTPDisable), small)

	s.route(mux, "GET "+p+"icons/{host}", s.authed(authOpts{}, s.handleIcon), small)

	s.route(mux, "/api/", func(w http.ResponseWriter, _ *http.Request) { errNotFound(w) }, small)
	if s.web != nil {
		mux.Handle("/", s.web)
	} else {
		mux.HandleFunc("/", http.NotFound)
	}
}

// Maintain runs periodic cleanup until ctx ends.
func (s *Server) Maintain(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		s.maintainOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) maintainOnce(ctx context.Context) {
	s.logins.Sweep()
	s.regs.Sweep()
	s.ceremony.Sweep()
	if need, err := s.setup.NeedsSetup(ctx); err != nil || need {
		return
	}
	now := time.Now().UTC()
	if n, err := s.store.DeleteExpiredSessions(ctx, now, s.cfg.SessionIdleTimeout); err != nil {
		s.log.Error("session cleanup failed", "error", err)
	} else if n > 0 {
		s.log.Info("expired sessions removed", "count", n)
	}
	if n, err := s.store.PurgeDeletedItems(ctx, now.Add(-s.cfg.DeletedRetention)); err != nil {
		s.log.Error("item purge failed", "error", err)
	} else if n > 0 {
		s.log.Info("deleted items purged", "count", n)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
