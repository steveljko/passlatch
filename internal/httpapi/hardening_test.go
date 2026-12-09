package httpapi_test

import (
	"bytes"
	"context"
	"net/http"
	"testing"
	"time"
)

// Failed sign-ins lock out the account from that network only: someone
// else's guesses must not keep the owner out.
func TestLoginLockoutIsPerNetwork(t *testing.T) {
	env, _ := setupServer(t, "sqlite", "multi", map[string]string{"PASSLATCH_TRUSTED_PROXIES": "127.0.0.1/32,::1/128"})
	attacker := env.Client("admin@example.com", "admin password")
	attacker.Header = http.Header{"X-Forwarded-For": {"203.0.113.5"}}
	locked := false
	for range 12 {
		if r, _ := attacker.Login("bad guess"); r.Status == 429 {
			locked = true
			break
		}
	}
	if !locked {
		t.Fatal("repeated failures never locked out the attacker's network")
	}
	owner := env.Client("admin@example.com", "admin password")
	owner.Header = http.Header{"X-Forwarded-For": {"198.51.100.7"}}
	if r, si := owner.Login("admin password"); r.Status != 200 || si == nil {
		t.Fatalf("owner from another network: %d %s", r.Status, r.Body)
	}
	// One IPv6 /56 counts as one network.
	v6 := env.Client("admin@example.com", "admin password")
	v6.Header = http.Header{"X-Forwarded-For": {"2001:db8:1:100::1"}}
	for range 12 {
		v6.Login("bad guess")
	}
	v6.Header = http.Header{"X-Forwarded-For": {"2001:db8:1:1ff::2"}}
	if r, _ := v6.Login("admin password"); r.Status != 429 {
		t.Fatalf("another address in the same /56: %d", r.Status)
	}
}

func TestAdminChangesNeedFreshLogin(t *testing.T) {
	env, admin := setupServer(t, "sqlite", "multi", nil)
	si := admin.MustLogin()
	if err := env.App.Store.MarkSessionAuthenticated(context.Background(), si.SessionID, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	admin.Must(200, "GET", "/api/v1/admin/users", nil, nil) // reading is fine
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"PUT", "/api/v1/admin/settings", map[string]any{"signupPolicy": "open"}},
		{"POST", "/api/v1/admin/invites", map[string]any{"email": "x@example.com"}},
		{"PATCH", "/api/v1/admin/users/00000000-0000-7000-8000-000000000000", map[string]any{"status": "disabled"}},
		{"DELETE", "/api/v1/admin/users/00000000-0000-7000-8000-000000000000", nil},
		{"POST", "/api/v1/admin/users/00000000-0000-7000-8000-000000000000/reset-mfa", nil},
		{"DELETE", "/api/v1/admin/invites/00000000-0000-7000-8000-000000000000", nil},
	} {
		if r := admin.Do(c.method, c.path, c.body); r.Status != 401 || r.ErrorCode() != "reauth_required" {
			t.Fatalf("%s %s: %d %s", c.method, c.path, r.Status, r.Body)
		}
	}
	admin.MustLogin()
	admin.Must(200, "PUT", "/api/v1/admin/settings", map[string]any{"signupPolicy": "open"}, nil)
}

// A passkey refreshes the sign-in time only with user verification (Touch
// ID, a PIN), not with a touch alone.
func TestPasskeyUnlockNeedsUserVerification(t *testing.T) {
	_, admin := setupServer(t, "sqlite", "single", nil)
	if r := admin.AddPasskey("Key", vaultWrap, secretWrap); r.Status != 201 {
		t.Fatalf("add passkey: %d %s", r.Status, r.Body)
	}
	admin.Authn.Options.UserNotVerified = true
	if r := admin.PasskeyLogin(); r.Status != 401 {
		t.Fatalf("without user verification: %d %s", r.Status, r.Body)
	}
	admin.Authn.Options.UserNotVerified = false
	if r := admin.PasskeyLogin(); r.Status != 200 {
		t.Fatalf("with user verification: %d %s", r.Status, r.Body)
	}
}

func TestUntrustedProxyWarnsOnce(t *testing.T) {
	env, admin := setupServer(t, "sqlite", "single", nil)
	admin.Header = http.Header{"X-Forwarded-For": {"203.0.113.9"}}
	admin.Must(200, "GET", "/api/v1/session", nil, nil)
	admin.Must(200, "GET", "/api/v1/session", nil, nil)
	if n := bytes.Count(env.Logs.Bytes(), []byte("PASSLATCH_TRUSTED_PROXIES")); n != 1 {
		t.Fatalf("want one warning, got %d", n)
	}
}
