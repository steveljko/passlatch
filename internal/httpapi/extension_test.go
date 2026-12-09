package httpapi_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/steveljko/passlatch/internal/testclient"
)

// extension returns a client that behaves like the browser extension: no
// cookies, its own Origin, and the bearer token once it has one.
func extension(env *testclient.Env, email, password, origin string) *testclient.Client {
	c := env.Client(email, password)
	c.HTTP.Jar = nil
	c.Header = http.Header{"X-Passlatch-Client": {"extension"}, "Origin": {origin}}
	return c
}

func useToken(c *testclient.Client, token string) {
	c.Header.Set("Authorization", "Bearer "+token)
	c.CSRF = "" // a bearer token needs none
}

func TestExtensionBearerSessions(t *testing.T) {
	forEachDriver(t, func(t *testing.T, driver string) {
		env, admin := setupServer(t, driver, "single", nil)
		ct, nonce, wrapped, _ := admin.EncryptItem("for the extension")
		admin.Must(201, "POST", "/api/v1/items", map[string]any{"ciphertext": ct, "nonce": nonce, "wrappedItemKey": wrapped}, nil)

		for _, origin := range []string{"chrome-extension://abcdefghijklmnop", "moz-extension://1b2c3d4e-0000-4000-8000-000000000000"} {
			ext := extension(env, admin.Email, admin.Password, origin)
			r, si := ext.Login(admin.Password)
			if r.Status != 200 || si.Token == "" || si.Keys == nil {
				t.Fatalf("%s: login %d token=%q", origin, r.Status, si.Token)
			}
			if r.Header.Get("Set-Cookie") != "" {
				t.Fatalf("%s: the extension got a cookie too", origin)
			}
			useToken(ext, si.Token)
			var items struct {
				Items []testclient.Item `json:"items"`
			}
			ext.Must(200, "GET", "/api/v1/items", nil, &items)
			if len(items.Items) == 0 || ext.DecryptItem(&items.Items[0]) != "for the extension" {
				t.Fatalf("%s: %+v", origin, items)
			}
			// Writes work without a CSRF token.
			ct2, n2, w2, _ := ext.EncryptItem("added from the extension")
			ext.Must(201, "POST", "/api/v1/items", map[string]any{"ciphertext": ct2, "nonce": n2, "wrappedItemKey": w2}, nil)
			ext.Must(204, "POST", "/api/v1/auth/logout", nil, nil)
			ext.Must(401, "GET", "/api/v1/items", nil, nil)
		}

		// Script on the server's own pages cannot get a token: the browser
		// sets Origin to the page's origin and does not let it be changed.
		page := extension(env, admin.Email, admin.Password, testclient.PublicURL)
		if r, si := page.Login(admin.Password); r.Status != 200 || si.Token != "" || r.Header.Get("Set-Cookie") == "" {
			t.Fatalf("same-origin request got a token: %d %q", r.Status, si.Token)
		}
		// Neither can a client that only sets the header.
		noOrigin := extension(env, admin.Email, admin.Password, "")
		noOrigin.Header.Del("Origin")
		if _, si := noOrigin.Login(admin.Password); si.Token != "" {
			t.Fatal("token without an extension origin")
		}
		// A wrong bearer token is refused, and does not fall back to a cookie.
		bogus := extension(env, admin.Email, admin.Password, "chrome-extension://x")
		useToken(bogus, "not-a-session")
		bogus.Must(401, "GET", "/api/v1/items", nil, nil)
	})
}

func TestExtensionSecondFactor(t *testing.T) {
	env, admin := setupServer(t, "sqlite", "single", nil)
	secret := enableTOTP(t, admin)
	ext := extension(env, admin.Email, admin.Password, "chrome-extension://abcdefghijklmnop")
	_, si := ext.Login(admin.Password)
	if !si.MFARequired || si.Token == "" || si.Keys != nil {
		t.Fatalf("%+v", si)
	}
	useToken(ext, si.Token)
	ext.Must(401, "GET", "/api/v1/items", nil, nil) // second factor first
	var done testclient.SessionInfo
	ext.Must(200, "POST", "/api/v1/auth/totp", map[string]any{"code": nowCode(t, secret, 1)}, &done)
	if done.Token == "" || done.Token == si.Token || done.Keys == nil {
		t.Fatalf("promotion must hand over a new token: %+v", done)
	}
	ext.Must(401, "GET", "/api/v1/items", nil, nil) // the pending token is gone
	useToken(ext, done.Token)
	ext.Must(200, "GET", "/api/v1/items", nil, nil)
}

func TestExtensionSessionLifetime(t *testing.T) {
	env, admin := setupServer(t, "sqlite", "single", map[string]string{"PASSLATCH_EXTENSION_SESSION_MAX_LIFETIME": "72h"})
	near := func(got time.Time, want time.Duration) bool {
		d := time.Until(got) - want
		return d > -time.Minute && d < time.Minute
	}
	ext := extension(env, admin.Email, admin.Password, "chrome-extension://abcdefghijklmnop")
	if _, si := ext.Login(admin.Password); !near(si.ExpiresAt, 72*time.Hour) {
		t.Fatalf("extension session expires at %v", si.ExpiresAt)
	}
	// The web keeps the normal lifetime.
	web := env.Client(admin.Email, admin.Password)
	if _, si := web.Login(admin.Password); !near(si.ExpiresAt, 12*time.Hour) {
		t.Fatalf("web session expires at %v", si.ExpiresAt)
	}
	// And after a second factor too.
	secret := enableTOTP(t, admin)
	ext2 := extension(env, admin.Email, admin.Password, "chrome-extension://abcdefghijklmnop")
	_, si := ext2.Login(admin.Password)
	useToken(ext2, si.Token)
	var done testclient.SessionInfo
	ext2.Must(200, "POST", "/api/v1/auth/totp", map[string]any{"code": nowCode(t, secret, 1)}, &done)
	if !near(done.ExpiresAt, 72*time.Hour) {
		t.Fatalf("promoted extension session expires at %v", done.ExpiresAt)
	}
}
