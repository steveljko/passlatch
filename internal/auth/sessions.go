package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/steveljko/passlatch/internal/store"
)

// CookieName uses the __Host- prefix: Secure, Path=/ and no Domain.
const CookieName = "__Host-passlatch_session"

// CSRFHeader must carry the session's CSRF token on state-changing requests.
const CSRFHeader = "X-Passlatch-CSRF"

// ErrNoSession means the token is missing, unknown or expired.
var ErrNoSession = errors.New("no valid session")

// Sessions issues and validates session tokens. Tokens are 256-bit random
// values; only their SHA-256 hashes are stored.
type Sessions struct {
	store       store.Store
	csrfKey     []byte
	Idle        time.Duration
	MaxLifetime time.Duration
	// ExtMaxLifetime is the lifetime of browser extension sessions.
	ExtMaxLifetime time.Duration
	MFATimeout     time.Duration
	now            func() time.Time
}

func NewSessions(s store.Store, keys *Keys, idle, maxLifetime time.Duration) *Sessions {
	return &Sessions{
		store:       s,
		csrfKey:     subkey(keys.CookieKey, "csrf"),
		Idle:        idle,
		MaxLifetime: maxLifetime,
		// Until set otherwise, extension sessions last as long as others.
		ExtMaxLifetime: maxLifetime,
		MFATimeout:     5 * time.Minute,
		now:            func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) },
	}
}

// NewToken returns a fresh token and its hash.
func NewToken() (string, []byte) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	t := base64.RawURLEncoding.EncodeToString(b)
	return t, HashToken(t)
}

// HashToken hashes a bearer token for storage or lookup.
func HashToken(t string) []byte {
	h := sha256.Sum256([]byte(t))
	return h[:]
}

// CSRFToken returns the CSRF token bound to a session.
func (s *Sessions) CSRFToken(sessionID string) string {
	m := hmac.New(sha256.New, s.csrfKey)
	m.Write([]byte(sessionID))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// VerifyCSRF compares in constant time.
func (s *Sessions) VerifyCSRF(sessionID, token string) bool {
	if token == "" {
		return false
	}
	return hmac.Equal([]byte(s.CSRFToken(sessionID)), []byte(token))
}

// lifetime is the absolute lifetime of a session for the browser extension
// (ext) or anyone else.
func (s *Sessions) lifetime(ext bool) time.Duration {
	if ext {
		return s.ExtMaxLifetime
	}
	return s.MaxLifetime
}

// Create stores a new session and returns its token. ext marks a session
// for the browser extension, which gets ExtMaxLifetime.
func (s *Sessions) Create(ctx context.Context, userID, deviceID string, mfaPending, ext bool, ip, ua string) (*store.Session, string, error) {
	now := s.now()
	token, hash := NewToken()
	exp := now.Add(s.lifetime(ext))
	if mfaPending {
		exp = now.Add(s.MFATimeout)
	}
	x := &store.Session{
		UserID: userID, TokenHash: hash, DeviceID: deviceID, MFAPending: mfaPending,
		AuthenticatedAt: now, CreatedAt: now, LastSeenAt: now, ExpiresAt: exp,
		IP: ip, UserAgent: truncate(ua, 256),
	}
	if err := s.store.CreateSession(ctx, x); err != nil {
		return nil, "", err
	}
	return x, token, nil
}

// Promote completes MFA: the session gets a new token (so a token seen
// before the second factor is useless) and its full lifetime.
func (s *Sessions) Promote(ctx context.Context, x *store.Session, ext bool) (string, error) {
	token, hash := NewToken()
	now := s.now()
	exp := x.CreatedAt.Add(s.lifetime(ext))
	if err := s.store.PromoteSession(ctx, x.ID, hash, now, exp); err != nil {
		return "", err
	}
	x.TokenHash, x.MFAPending, x.AuthenticatedAt, x.LastSeenAt, x.ExpiresAt = hash, false, now, now, exp
	return token, nil
}

// Lookup validates a token against expiry and idle timeout.
func (s *Sessions) Lookup(ctx context.Context, token string) (*store.Session, error) {
	if token == "" || len(token) > 128 {
		return nil, ErrNoSession
	}
	x, err := s.store.GetSessionByTokenHash(ctx, HashToken(token))
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	now := s.now()
	if now.After(x.ExpiresAt) || now.Sub(x.LastSeenAt) > s.Idle {
		_ = s.store.DeleteSession(ctx, x.UserID, x.ID)
		return nil, ErrNoSession
	}
	// Avoid a write on every request.
	if now.Sub(x.LastSeenAt) > time.Minute {
		if err := s.store.TouchSession(ctx, x.ID, now); err != nil {
			return nil, err
		}
		x.LastSeenAt = now
	}
	return x, nil
}

// Fresh reports whether the session authenticated recently enough for a
// sensitive operation.
func (s *Sessions) Fresh(x *store.Session, window time.Duration) bool {
	return s.now().Sub(x.AuthenticatedAt) <= window
}

// Cookie builds the session cookie.
func (s *Sessions) Cookie(token string, x *store.Session) *http.Cookie {
	maxAge := int(time.Until(x.ExpiresAt).Seconds())
	return &http.Cookie{
		Name: CookieName, Value: token, Path: "/", MaxAge: maxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	}
}

// ClearCookie expires the session cookie.
func ClearCookie() *http.Cookie {
	return &http.Cookie{
		Name: CookieName, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode,
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
