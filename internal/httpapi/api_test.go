package httpapi_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/steveljko/passlatch/internal/testclient"
)

func forEachDriver(t *testing.T, f func(t *testing.T, driver string)) {
	for _, d := range testclient.Drivers() {
		t.Run(d, func(t *testing.T) { f(t, d) })
	}
}

// setupServer claims a fresh server and returns the env and its admin.
func setupServer(t *testing.T, driver, mode string, extra map[string]string) (*testclient.Env, *testclient.Client) {
	t.Helper()
	env := testclient.Start(t, driver, extra)
	admin := env.Client("admin@example.com", "admin password")
	r := admin.Setup(env.SetupToken(), mode, testclient.PublicURL, "invite")
	if r.Status != 201 {
		t.Fatalf("setup: %d %s", r.Status, r.Body)
	}
	admin.MustLogin()
	return env, admin
}

func TestSetupFlow(t *testing.T) {
	forEachDriver(t, func(t *testing.T, driver string) {
		env := testclient.Start(t, driver, nil)
		c := env.Client("owner@example.com", "pw")

		var st map[string]any
		c.Must(200, "GET", "/api/v1/setup/status", nil, &st)
		if st["needsSetup"] != true {
			t.Fatal(st)
		}
		for _, path := range []string{"/api/v1/server-info", "/api/v1/items", "/api/v1/session"} {
			if r := c.Do("GET", path, nil); r.Status != http.StatusLocked || r.ErrorCode() != "setup_required" {
				t.Fatalf("%s: %d %s", path, r.Status, r.Body)
			}
		}
		// Health endpoints stay up.
		c.Must(200, "GET", "/healthz", nil, nil)
		c.Must(200, "GET", "/readyz", nil, nil)

		// A wrong token is refused.
		if r := c.Do("POST", "/api/v1/setup/start", map[string]any{"setupToken": "nope", "email": "a@b.co", "registrationRequest": []byte{1}}); r.Status != 403 || r.ErrorCode() != "invalid_setup_token" {
			t.Fatalf("%d %s", r.Status, r.Body)
		}

		token := env.SetupToken()
		if r := c.Setup(token, "solo", testclient.PublicURL, ""); r.Status != 400 {
			t.Fatalf("bad mode: %d %s", r.Status, r.Body)
		}
		if r := c.Setup(token, "single", "http://vault.example.com", ""); r.Status != 400 {
			t.Fatalf("bad url: %d %s", r.Status, r.Body)
		}
		if r := c.Setup(token, "single", testclient.PublicURL, ""); r.Status != 201 {
			t.Fatalf("setup: %d %s", r.Status, r.Body)
		}
		// Setup is closed forever.
		if r := c.Do("POST", "/api/v1/setup/start", map[string]any{"setupToken": token, "email": "a@b.co", "registrationRequest": []byte{1}}); r.Status != 404 {
			t.Fatalf("setup/start after completion: %d", r.Status)
		}
		if r := c.Do("POST", "/api/v1/setup", map[string]any{"setupToken": token}); r.Status != 404 {
			t.Fatalf("setup after completion: %d", r.Status)
		}
		c.Must(200, "GET", "/api/v1/setup/status", nil, &st)
		if st["needsSetup"] != false {
			t.Fatal(st)
		}
		if _, err := env.App.Setup.Token(context.Background()); err == nil {
			t.Fatal("setup token must be destroyed")
		}
		var info map[string]any
		c.Must(200, "GET", "/api/v1/server-info", nil, &info)
		if info["mode"] != "single" || info["signupPolicy"] != "closed" || info["minClientVersion"] == "" {
			t.Fatal(info)
		}
		feats := info["features"].(map[string]any)
		if feats["sharing"] != false || feats["webauthn"] != true {
			t.Fatal(feats)
		}
		si := c.MustLogin()
		if si.User.Role != "admin" || si.Keys == nil || si.MFARequired {
			t.Fatalf("%+v", si)
		}
	})
}

func TestSingleUserRestrictions(t *testing.T) {
	_, admin := setupServer(t, "sqlite", "single", nil)
	other := testclient.New(t, testclient.PublicURL, admin.HTTP.Transport, "x@example.com", "pw")
	if r := other.SignUp(""); r.Status != 403 || r.ErrorCode() != "signup_closed" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/v1/users/lookup"},
		{"GET", "/api/v1/admin/users"},
		{"GET", "/api/v1/admin/invites"},
		{"GET", "/api/v1/items/00000000-0000-7000-8000-000000000000/access"},
	} {
		if r := admin.Do(c.method, c.path, map[string]any{"email": "a@b.co"}); r.Status != 404 {
			t.Errorf("%s %s: %d", c.method, c.path, r.Status)
		}
	}
	if r := admin.Do("DELETE", "/api/v1/account", nil); r.Status != 409 {
		t.Fatalf("delete only account: %d %s", r.Status, r.Body)
	}
}

func TestLoginFailuresLookAlike(t *testing.T) {
	env, _ := setupServer(t, "sqlite", "multi", nil)
	known := env.Client("admin@example.com", "wrong password")
	unknown := env.Client("nobody@example.com", "whatever")
	rk, _ := known.Login("wrong password")
	ru, _ := unknown.Login("whatever")
	if rk.Status != 401 || ru.Status != 401 || !bytes.Equal(rk.Body, ru.Body) {
		t.Fatalf("known %d %s vs unknown %d %s", rk.Status, rk.Body, ru.Status, ru.Body)
	}
}

func TestLoginLockout(t *testing.T) {
	env, _ := setupServer(t, "sqlite", "multi", nil)
	c := env.Client("admin@example.com", "admin password")
	locked := false
	for range 12 {
		r, _ := c.Login("bad guess")
		if r.Status == 429 {
			if r.Header.Get("Retry-After") == "" {
				t.Fatal("missing Retry-After")
			}
			locked = true
			break
		}
	}
	if !locked {
		t.Fatal("repeated failures never locked out")
	}
}

func TestCSRFAndContentType(t *testing.T) {
	_, admin := setupServer(t, "sqlite", "single", nil)
	csrf := admin.CSRF
	admin.CSRF = ""
	if r := admin.Do("POST", "/api/v1/items", map[string]any{}); r.Status != 403 || r.ErrorCode() != "csrf" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	admin.CSRF = "forged"
	if r := admin.Do("POST", "/api/v1/sessions/revoke-others", nil); r.Status != 403 {
		t.Fatalf("%d", r.Status)
	}
	admin.CSRF = csrf
	req, _ := http.NewRequest("POST", testclient.PublicURL+"/api/v1/auth/login/start", strings.NewReader(`{"email":"a@b.co"}`))
	req.Header.Set("Content-Type", "text/plain")
	resp, err := admin.HTTP.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatal(resp.StatusCode)
	}
	if r := admin.Do("POST", "/api/v1/auth/login/start", map[string]any{"email": "a@b.co", "unknownField": 1}); r.Status != 400 {
		t.Fatalf("unknown fields must be rejected: %d", r.Status)
	}
}

func TestSecurityHeadersAndCookie(t *testing.T) {
	env := testclient.Start(t, "sqlite", nil)
	c := env.Client("a@example.com", "pw")
	for _, path := range []string{"/api/v1/setup/status", "/", "/healthz", "/api/v1/nope"} {
		r := c.Do("GET", path, nil)
		for _, h := range []string{"Content-Security-Policy", "Strict-Transport-Security", "X-Content-Type-Options",
			"Referrer-Policy", "Permissions-Policy", "Cross-Origin-Opener-Policy", "Cross-Origin-Resource-Policy"} {
			if r.Header.Get(h) == "" {
				t.Errorf("%s: missing %s", path, h)
			}
		}
		csp := r.Header.Get("Content-Security-Policy")
		for _, want := range []string{"default-src 'self'", "script-src 'self' 'wasm-unsafe-eval';", "frame-ancestors 'none'", "require-trusted-types-for 'script'"} {
			if !strings.Contains(csp, want) {
				t.Errorf("CSP missing %q", want)
			}
		}
		if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "'unsafe-eval'") {
			t.Errorf("CSP must not allow inline code or eval: %s", csp)
		}
		if r.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Error("CORS must be off by default")
		}
	}
	if r := c.Do("GET", "/api/v1/nope", nil); r.Status != 404 && r.Status != 423 {
		t.Fatal(r.Status)
	}

	admin := env.Client("admin@example.com", "admin password")
	if r := admin.Setup(env.SetupToken(), "single", testclient.PublicURL, ""); r.Status != 201 {
		t.Fatal(r.Status)
	}
	r, _ := admin.Login(admin.Password)
	setCookie := strings.Join(r.Header.Values("Set-Cookie"), "\n")
	for _, want := range []string{"__Host-passlatch_session=", "Path=/", "HttpOnly", "Secure", "SameSite=Strict"} {
		if !strings.Contains(setCookie, want) {
			t.Errorf("cookie missing %q: %s", want, setCookie)
		}
	}
	if strings.Contains(strings.ToLower(setCookie), "domain=") {
		t.Error("__Host- cookies must not set Domain")
	}
}

func TestSessionsAndDevices(t *testing.T) {
	env, admin := setupServer(t, "sqlite", "single", nil)
	second := env.Client(admin.Email, admin.Password)
	second.MustLogin()
	var list struct {
		Sessions []struct {
			ID      string `json:"id"`
			Current bool   `json:"current"`
		} `json:"sessions"`
	}
	admin.Must(200, "GET", "/api/v1/sessions", nil, &list)
	if len(list.Sessions) != 2 {
		t.Fatal(len(list.Sessions))
	}
	var devs struct {
		Devices []struct{ ID string } `json:"devices"`
	}
	admin.Must(200, "GET", "/api/v1/devices", nil, &devs)
	if len(devs.Devices) != 2 {
		t.Fatal("each login without a device ID registers a device", len(devs.Devices))
	}
	// Logging in again from a known device reuses it.
	admin.MustLogin()
	admin.Must(200, "GET", "/api/v1/devices", nil, &devs)
	if len(devs.Devices) != 2 {
		t.Fatal("known device must be reused", len(devs.Devices))
	}
	var rev map[string]int
	admin.Must(200, "POST", "/api/v1/sessions/revoke-others", nil, &rev)
	if rev["revoked"] < 1 {
		t.Fatal(rev)
	}
	if r := second.Do("GET", "/api/v1/session", nil); r.Status != 401 {
		t.Fatalf("revoked session still works: %d", r.Status)
	}
	admin.Must(204, "POST", "/api/v1/auth/logout", nil, nil)
	if r := admin.Do("GET", "/api/v1/session", nil); r.Status != 401 {
		t.Fatal(r.Status)
	}
	// The audit log records the sign-ins.
	admin.MustLogin()
	var ev struct {
		Events []struct{ Action string } `json:"events"`
	}
	admin.Must(200, "GET", "/api/v1/account/audit?limit=50", nil, &ev)
	seen := map[string]bool{}
	for _, e := range ev.Events {
		seen[e.Action] = true
	}
	for _, want := range []string{"setup_completed", "login_succeeded", "new_device", "other_sessions_revoked", "logout"} {
		if !seen[want] {
			t.Errorf("audit missing %s", want)
		}
	}
}

func TestItemLimitsAndValidation(t *testing.T) {
	_, admin := setupServer(t, "sqlite", "single", map[string]string{
		"PASSLATCH_MAX_ITEM_SIZE": "2048", "PASSLATCH_MAX_ITEMS_PER_USER": "3", "PASSLATCH_MAX_BATCH_ITEMS": "2",
	})
	key := bytes.Repeat([]byte{1}, 32)
	nonce := bytes.Repeat([]byte{2}, 12)
	if r := admin.Do("POST", "/api/v1/items", map[string]any{"ciphertext": make([]byte, 4096), "nonce": nonce, "wrappedItemKey": key}); r.Status != 413 {
		t.Fatalf("oversize: %d %s", r.Status, r.Body)
	}
	if r := admin.Do("POST", "/api/v1/items", map[string]any{"ciphertext": []byte("x"), "nonce": []byte{1}, "wrappedItemKey": key}); r.Status != 400 {
		t.Fatalf("short nonce: %d", r.Status)
	}
	items := []map[string]any{}
	for range 3 {
		items = append(items, map[string]any{"ciphertext": []byte("ct"), "nonce": nonce, "wrappedItemKey": key})
	}
	if r := admin.Do("POST", "/api/v1/items/batch", map[string]any{"items": items}); r.Status != 400 {
		t.Fatalf("batch over limit: %d", r.Status)
	}
	admin.Must(201, "POST", "/api/v1/items/batch", map[string]any{"items": items[:2]}, nil)
	admin.Must(201, "POST", "/api/v1/items", items[0], nil)
	if r := admin.Do("POST", "/api/v1/items", items[0]); r.Status != 422 || r.ErrorCode() != "limit_reached" {
		t.Fatalf("per-user limit: %d %s", r.Status, r.Body)
	}
	if r := admin.Do("GET", "/api/v1/items?since=abc", nil); r.Status != 400 {
		t.Fatal(r.Status)
	}
	if r := admin.Do("GET", "/api/v1/items/not-a-uuid", nil); r.Status != 404 {
		t.Fatal(r.Status)
	}
	if r := admin.Do("DELETE", "/api/v1/items/00000000-0000-7000-8000-000000000000", nil); r.Status != 400 {
		t.Fatalf("delete without version: %d", r.Status)
	}
}

func TestFreshAuthRequired(t *testing.T) {
	env, admin := setupServer(t, "sqlite", "multi", nil)
	si := admin.MustLogin()
	old := time.Now().Add(-time.Hour)
	if err := env.App.Store.MarkSessionAuthenticated(context.Background(), si.SessionID, old); err != nil {
		t.Fatal(err)
	}
	if r := admin.Do("DELETE", "/api/v1/account", nil); r.Status != 401 || r.ErrorCode() != "reauth_required" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	if r := admin.Do("POST", "/api/v1/account/password/start", map[string]any{"registrationRequest": []byte{1}}); r.ErrorCode() != "reauth_required" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	// Signing in again from the same session refreshes it in place.
	si2 := admin.MustLogin()
	if si2.SessionID != si.SessionID {
		t.Fatal("re-authentication should keep the session")
	}
}

func TestMultiUserAdmin(t *testing.T) {
	forEachDriver(t, func(t *testing.T, driver string) {
		env, admin := setupServer(t, driver, "multi", nil)
		// Invite-only by default: sign-up without an invite fails.
		bob := env.Client("bob@example.com", "bob pw")
		if r := bob.SignUp(""); r.Status != 403 || r.ErrorCode() != "invite_invalid" {
			t.Fatalf("%d %s", r.Status, r.Body)
		}
		var inv struct {
			Invite struct{ ID string } `json:"invite"`
			Token  string              `json:"token"`
		}
		admin.Must(201, "POST", "/api/v1/admin/invites", map[string]any{"email": "Bob@Example.com"}, &inv)
		// An invite is bound to its address and works once.
		eve := env.Client("eve@example.com", "eve pw")
		if r := eve.SignUp(inv.Token); r.Status != 403 {
			t.Fatalf("invite for another address: %d", r.Status)
		}
		if r := bob.SignUp(inv.Token); r.Status != 201 {
			t.Fatalf("invited sign-up: %d %s", r.Status, r.Body)
		}
		bob2 := env.Client("bob@example.com", "other")
		if r := bob2.SignUp(inv.Token); r.Status != 403 {
			t.Fatalf("invite reuse: %d", r.Status)
		}
		bob.MustLogin()

		// Regular users cannot use the admin area.
		if r := bob.Do("GET", "/api/v1/admin/users", nil); r.Status != 403 {
			t.Fatal(r.Status)
		}
		var users struct {
			Users []struct {
				ID, Email, Role, Status string
			} `json:"users"`
		}
		admin.Must(200, "GET", "/api/v1/admin/users", nil, &users)
		if len(users.Users) != 2 {
			t.Fatal(len(users.Users))
		}
		bobID := bob.UserID

		// Open sign-up.
		admin.Must(200, "PUT", "/api/v1/admin/settings", map[string]any{"signupPolicy": "open"}, nil)
		carol := env.Client("carol@example.com", "carol pw")
		if r := carol.SignUp(""); r.Status != 201 {
			t.Fatalf("open sign-up: %d %s", r.Status, r.Body)
		}
		// A duplicate address fails only at finish, with a generic error.
		dup := env.Client("carol@example.com", "x")
		if r := dup.SignUp(""); r.Status != 409 || r.ErrorCode() != "registration_failed" {
			t.Fatalf("duplicate: %d %s", r.Status, r.Body)
		}
		admin.Must(200, "PUT", "/api/v1/admin/settings", map[string]any{"signupPolicy": "closed"}, nil)
		dave := env.Client("dave@example.com", "x")
		if r := dave.SignUp(""); r.Status != 403 || r.ErrorCode() != "signup_closed" {
			t.Fatalf("closed: %d", r.Status)
		}
		var info map[string]any
		admin.Must(200, "GET", "/api/v1/server-info", nil, &info)
		if info["signupPolicy"] != "closed" {
			t.Fatal(info)
		}

		// Disabling signs the user out and blocks sign-in.
		admin.Must(200, "PATCH", "/api/v1/admin/users/"+bobID, map[string]any{"status": "disabled"}, nil)
		if r := bob.Do("GET", "/api/v1/session", nil); r.Status != 401 {
			t.Fatal("disabled user still signed in")
		}
		if r, _ := bob.Login(bob.Password); r.Status != 401 {
			t.Fatal("disabled user signed in")
		}
		admin.Must(200, "PATCH", "/api/v1/admin/users/"+bobID, map[string]any{"status": "active", "role": "admin"}, nil)
		bob.MustLogin()
		bob.Must(200, "GET", "/api/v1/admin/users", nil, nil)
		if r := admin.Do("PATCH", "/api/v1/admin/users/"+admin.UserID, map[string]any{"status": "disabled"}); r.Status != 400 {
			t.Fatal("admins must not disable themselves")
		}

		// Invites can be listed and revoked.
		admin.Must(201, "POST", "/api/v1/admin/invites", map[string]any{"email": "frank@example.com", "expiresInHours": 1}, &inv)
		var invites struct {
			Invites []struct{ ID string } `json:"invites"`
		}
		admin.Must(200, "GET", "/api/v1/admin/invites", nil, &invites)
		if len(invites.Invites) != 2 {
			t.Fatal(len(invites.Invites))
		}
		admin.Must(204, "DELETE", "/api/v1/admin/invites/"+inv.Invite.ID, nil, nil)

		admin.Must(204, "DELETE", "/api/v1/admin/users/"+bobID, nil, nil)
		if r := bob.Do("GET", "/api/v1/session", nil); r.Status != 401 {
			t.Fatal("deleted user still signed in")
		}
		var ev struct {
			Events []struct{ Action string } `json:"events"`
		}
		admin.Must(200, "GET", "/api/v1/admin/audit?limit=100", nil, &ev)
		seen := map[string]bool{}
		for _, e := range ev.Events {
			seen[e.Action] = true
		}
		for _, want := range []string{"admin_invite_created", "admin_user_disabled", "admin_user_enabled",
			"admin_user_role_changed", "admin_user_deleted", "admin_signup_policy_changed", "user_registered"} {
			if !seen[want] {
				t.Errorf("admin audit missing %s", want)
			}
		}
		_ = fmt.Sprint()
	})
}
