package httpapi_test

import (
	"encoding/base32"
	"slices"
	"testing"
	"time"

	"github.com/steveljko/passlatch/internal/auth"
	"github.com/steveljko/passlatch/internal/testclient"
)

type totpSetup struct {
	SetupToken string `json:"setupToken"`
	Secret     string `json:"secret"`
	URI        string `json:"uri"`
}

func nowCode(t *testing.T, secret string, offset int64) string {
	t.Helper()
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	return auth.Code(raw, time.Now().Unix()/30+offset)
}

func enableTOTP(t *testing.T, c *testclient.Client) string {
	t.Helper()
	var st totpSetup
	c.Must(200, "POST", "/api/v1/account/totp/setup", nil, &st)
	if st.SetupToken == "" || len(st.Secret) != 32 || st.URI == "" {
		t.Fatalf("%+v", st)
	}
	if r := c.Do("PUT", "/api/v1/account/totp", map[string]any{"setupToken": st.SetupToken, "code": "000000"}); r.Status != 401 && nowCode(t, st.Secret, 0) != "000000" {
		t.Fatalf("wrong code accepted: %d", r.Status)
	}
	c.Must(204, "PUT", "/api/v1/account/totp", map[string]any{"setupToken": st.SetupToken, "code": nowCode(t, st.Secret, 0)}, nil)
	return st.Secret
}

func TestTOTPSecondFactor(t *testing.T) {
	forEachDriver(t, func(t *testing.T, driver string) {
		env, admin := setupServer(t, driver, "multi", nil)
		var info struct {
			Features map[string]bool `json:"features"`
		}
		admin.Must(200, "GET", "/api/v1/server-info", nil, &info)
		if !info.Features["totp"] {
			t.Fatal("totp feature off")
		}

		// A setup token from another session is refused.
		var st totpSetup
		admin.Must(200, "POST", "/api/v1/account/totp/setup", nil, &st)
		other := env.Client(admin.Email, admin.Password)
		other.MustLogin()
		if r := other.Do("PUT", "/api/v1/account/totp", map[string]any{"setupToken": st.SetupToken, "code": nowCode(t, st.Secret, 0)}); r.Status != 400 {
			t.Fatalf("foreign setup token: %d %s", r.Status, r.Body)
		}

		secret := enableTOTP(t, admin)
		var acct struct {
			MFAEnabled bool     `json:"mfaEnabled"`
			MFAMethods []string `json:"mfaMethods"`
		}
		admin.Must(200, "GET", "/api/v1/account", nil, &acct)
		if !acct.MFAEnabled || !slices.Equal(acct.MFAMethods, []string{"totp"}) {
			t.Fatalf("%+v", acct)
		}

		// A new sign-in now stops at the second factor.
		c := env.Client(admin.Email, admin.Password)
		si := c.MustLogin()
		if !si.MFARequired || si.Keys != nil || !slices.Equal(si.MFAMethods, []string{"totp"}) {
			t.Fatalf("%+v", si)
		}
		if r := c.Do("GET", "/api/v1/items", nil); r.Status != 401 && r.Status != 403 {
			t.Fatalf("pending session used: %d", r.Status)
		}
		if r := c.Do("POST", "/api/v1/auth/totp", map[string]any{"code": nowCode(t, secret, 5)}); r.Status != 401 || r.ErrorCode() != "mfa_failed" {
			t.Fatalf("wrong code: %d %s", r.Status, r.Body)
		}
		code := nowCode(t, secret, 1) // the enrolment code counts as used
		var done testclient.SessionInfo
		c.Must(200, "POST", "/api/v1/auth/totp", map[string]any{"code": code[:3] + " " + code[3:]}, &done)
		if done.MFARequired || done.Keys == nil {
			t.Fatalf("%+v", done)
		}
		c.Must(200, "GET", "/api/v1/items", nil, nil)

		// The same code cannot be used twice.
		c2 := env.Client(admin.Email, admin.Password)
		c2.MustLogin()
		if r := c2.Do("POST", "/api/v1/auth/totp", map[string]any{"code": code}); r.Status != 401 {
			t.Fatalf("replayed code: %d", r.Status)
		}

		// Disabling it signs in without a second factor again.
		admin.Must(204, "DELETE", "/api/v1/account/totp", nil, nil)
		admin.Must(404, "DELETE", "/api/v1/account/totp", nil, nil)
		if si := env.Client(admin.Email, admin.Password).MustLogin(); si.MFARequired {
			t.Fatal("still asks for a code")
		}

		// An admin reset removes a member's authenticator app.
		inv := struct {
			Token string `json:"token"`
		}{}
		admin.Must(201, "POST", "/api/v1/admin/invites", map[string]any{"email": "m@example.com"}, &inv)
		m := env.Client("m@example.com", "member pw")
		if r := m.SignUp(inv.Token); r.Status != 201 {
			t.Fatalf("signup %d %s", r.Status, r.Body)
		}
		m.MustLogin()
		enableTOTP(t, m)
		if si := env.Client(m.Email, m.Password).MustLogin(); !si.MFARequired {
			t.Fatal("member without second factor")
		}
		admin.Must(204, "POST", "/api/v1/admin/users/"+m.UserID+"/reset-mfa", nil, nil)
		if si := env.Client(m.Email, m.Password).MustLogin(); si.MFARequired {
			t.Fatal("reset did not remove the authenticator app")
		}
	})
}
