package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/steveljko/passlatch/internal/auth"
	"github.com/steveljko/passlatch/internal/store"
)

type ctxKey int

const (
	ctxReqInfo ctxKey = iota
)

// reqInfo is filled in by inner handlers so the outer logger can report
// the matched route and user without reading request content.
type reqInfo struct {
	id     string
	route  string
	userID string
	ip     string
}

func info(r *http.Request) *reqInfo {
	if ri, ok := r.Context().Value(ctxReqInfo).(*reqInfo); ok {
		return ri
	}
	return &reqInfo{}
}

type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += n
	return n, err
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// logRequests logs one line per request with IDs and outcome only: no
// bodies, query strings, cookies or headers.
func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		ri := &reqInfo{id: hex.EncodeToString(b), ip: s.clientIP(r)}
		s.checkProxySetup(r)
		w.Header().Set("X-Request-Id", ri.id)
		sw := &statusWriter{ResponseWriter: w}
		defer func() {
			if p := recover(); p != nil {
				s.log.Error("panic", "request_id", ri.id, "route", ri.route, "panic", p, "stack", string(debug.Stack()))
				if sw.status == 0 {
					writeError(sw, http.StatusInternalServerError, "internal", "internal server error")
				}
			}
			route := ri.route
			if route == "" {
				route = r.Method + " (unmatched)"
				if !strings.HasPrefix(r.URL.Path, "/api/") {
					route = r.Method + " (static)"
				}
			}
			attrs := []any{"request_id", ri.id, "route", route, "status", sw.status,
				"duration_ms", time.Since(start).Milliseconds(), "bytes", sw.bytes, "ip", ri.ip}
			if ri.userID != "" {
				attrs = append(attrs, "user_id", ri.userID)
			}
			s.log.Info("request", attrs...)
		}()
		next.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), ctxReqInfo, ri)))
	})
}

// securityHeaders applies to everything the server serves, API and app.
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	csp := strings.Join([]string{
		"default-src 'self'",
		// wasm-unsafe-eval lets the front end compile WebAssembly (OPAQUE
		// and libsodium); it does not allow eval or new Function.
		"script-src 'self' 'wasm-unsafe-eval'",
		"style-src 'self'",
		"img-src 'self' data:",
		"font-src 'self'",
		"connect-src 'self'",
		"object-src 'none'",
		"base-uri 'none'",
		"form-action 'self'",
		"frame-ancestors 'none'",
		"require-trusted-types-for 'script'",
	}, "; ")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "accelerometer=(), camera=(self), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=(), interest-cohort=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		next.ServeHTTP(w, r)
	})
}

// cors is off unless origins are configured explicitly.
func (s *Server) cors(next http.Handler) http.Handler {
	if len(s.cfg.CORSOrigins) == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && slices.Contains(s.cfg.CORSOrigins, origin) && strings.HasPrefix(r.URL.Path, "/api/") {
			h := w.Header()
			h.Set("Access-Control-Allow-Origin", origin)
			h.Set("Access-Control-Allow-Credentials", "true")
			h.Add("Vary", "Origin")
			if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
				h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE")
				h.Set("Access-Control-Allow-Headers", "Content-Type, "+auth.CSRFHeader)
				h.Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// setupGate returns 423 for every API route except the setup endpoints
// while the server has not been set up.
func (s *Server) setupGate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/api/v1/setup") {
			need, err := s.setup.NeedsSetup(r.Context())
			if err != nil {
				s.internalError(w, r, err)
				return
			}
			if need {
				writeError(w, http.StatusLocked, "setup_required", "the server has not been set up yet")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// clientIP returns the peer address, or the X-Forwarded-For client when
// the peer is a trusted proxy.
func (s *Server) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	peer = peer.Unmap()
	if !s.trusted(peer) {
		return peer.String()
	}
	xff := r.Header.Values("X-Forwarded-For")
	var hops []string
	for _, v := range xff {
		for _, p := range strings.Split(v, ",") {
			if p = strings.TrimSpace(p); p != "" {
				hops = append(hops, p)
			}
		}
	}
	// Walk from the nearest hop and stop at the first untrusted address.
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(hops[i])
		if err != nil {
			break
		}
		a = a.Unmap()
		if !s.trusted(a) {
			return a.String()
		}
		peer = a
	}
	return peer.String()
}

// checkProxySetup warns once when a request carries X-Forwarded-For from
// a peer that is not a trusted proxy. Behind a reverse proxy that means
// every client looks like the proxy: rate limits and lockouts then hit all
// users at once, and the audit log shows one address for everyone.
func (s *Server) checkProxySetup(r *http.Request) {
	if r.Header.Get("X-Forwarded-For") == "" {
		return
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || s.trusted(peer.Unmap()) {
		return
	}
	s.proxyHint.Do(func() {
		s.log.Warn("a request came through a proxy that is not trusted, so its client address is ignored; "+
			"if passlatch runs behind a reverse proxy, set PASSLATCH_TRUSTED_PROXIES to the proxy's address, "+
			"or all clients share one rate limit and one address in the audit log",
			"peer", peer.Unmap().String())
	})
}

func (s *Server) trusted(a netip.Addr) bool {
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// principal is the authenticated caller.
type principal struct {
	Session *store.Session
	User    *store.User
}

type authOpts struct {
	allowPending bool // MFA not yet completed is acceptable
	fresh        bool // must have authenticated within the fresh window
	admin        bool
	multi        bool // only in multi-user mode (404 otherwise)
}

// authed wraps a handler that needs a session. State-changing methods also
// need the CSRF header bound to that session.
func (s *Server) authed(o authOpts, h func(http.ResponseWriter, *http.Request, *principal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if o.multi && s.state.Mode() != "multi" {
			errNotFound(w)
			return
		}
		token, bearer := bearerToken(r)
		if !bearer {
			c, err := r.Cookie(auth.CookieName)
			if err != nil {
				errUnauthorized(w)
				return
			}
			token = c.Value
		}
		x, err := s.sessions.Lookup(r.Context(), token)
		if err != nil {
			if err != auth.ErrNoSession { //nolint:errorlint // sentinel returned directly
				s.internalError(w, r, err)
				return
			}
			if !bearer {
				http.SetCookie(w, auth.ClearCookie())
			}
			errUnauthorized(w)
			return
		}
		u, err := s.store.GetUserByID(r.Context(), x.UserID)
		if err != nil || u.Status != store.StatusActive {
			errUnauthorized(w)
			return
		}
		info(r).userID = u.ID
		// A bearer token is never sent by the browser on its own, so it
		// needs no CSRF token; a cookie is, so it does.
		if !bearer && r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !s.sessions.VerifyCSRF(x.ID, r.Header.Get(auth.CSRFHeader)) {
				writeError(w, http.StatusForbidden, "csrf", "missing or invalid "+auth.CSRFHeader+" header")
				return
			}
		}
		if x.MFAPending && !o.allowPending {
			writeError(w, http.StatusUnauthorized, "mfa_required", "second factor required")
			return
		}
		if o.fresh && !s.sessions.Fresh(x, s.cfg.FreshAuthWindow) {
			writeError(w, http.StatusUnauthorized, "reauth_required", "sign in again to continue")
			return
		}
		if o.admin && u.Role != store.RoleAdmin {
			errForbidden(w, "admin only")
			return
		}
		h(w, r, &principal{Session: x, User: u})
	}
}

// limited applies the rate limiter by client IP under scope.
func (s *Server) limited(scope string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.allow(w, scope+":ip:"+s.clientIP(r)) {
			return
		}
		h(w, r)
	}
}

// loginKeys are the limiter keys for sign-in attempts on an account: one
// for the account from the caller's network (an IPv4 address, an IPv6
// /56), which locks out after a few failures, and one for the account
// from everywhere, checked against s.accounts. Locking out by account
// alone would let anyone keep a known address from signing in.
func (s *Server) loginKeys(r *http.Request, email string) (acctNet, acct string) {
	return "login:acct:" + email + "|" + network(s.clientIP(r)), "login:acct:" + email
}

// network is the address block one client usually has: the IPv4 address
// itself, or the IPv6 /56 (a typical home allocation).
func network(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Is4() {
		return ip
	}
	p, err := a.Prefix(56)
	if err != nil {
		return ip
	}
	return p.String()
}

// allow checks one limiter key and writes 429 when refused.
func (s *Server) allow(w http.ResponseWriter, key string) bool {
	return s.allowLimiter(w, s.limiter, key)
}

func (s *Server) allowLimiter(w http.ResponseWriter, l Limiter, key string) bool {
	ok, wait := l.Allow(key)
	if ok {
		return true
	}
	secs := int(wait.Seconds()) + 1
	w.Header().Set("Retry-After", itoa(secs))
	writeError(w, http.StatusTooManyRequests, "rate_limited", "too many attempts, try again later")
	return false
}

// bearerToken returns the session token from an Authorization: Bearer
// header. The browser extension uses it instead of the cookie.
func bearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return "", false
	}
	return strings.TrimSpace(h[len(prefix):]), true
}

// ExtensionClientHeader marks requests from the passlatch browser extension.
const ExtensionClientHeader = "X-Passlatch-Client"

// extensionClient reports whether the request comes from the browser
// extension, which then gets its session token in the response body rather
// than in a cookie. Both the header and an extension Origin are required:
// browsers do not let web pages set the Origin header, so script on the
// server's own pages cannot obtain a token this way.
func extensionClient(r *http.Request) bool {
	if r.Header.Get(ExtensionClientHeader) != "extension" {
		return false
	}
	o := r.Header.Get("Origin")
	return strings.HasPrefix(o, "chrome-extension://") || strings.HasPrefix(o, "moz-extension://")
}
