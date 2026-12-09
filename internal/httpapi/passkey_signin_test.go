package httpapi_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/steveljko/passlatch/internal/testclient"
)

type passkeyList struct {
	Credentials []struct {
		ID           string `json:"id"`
		CredentialID string `json:"credentialId"`
		PRFUnlock    bool   `json:"prfUnlock"`
		SignIn       bool   `json:"signIn"`
	} `json:"credentials"`
}

// device returns a new browser that holds the admin's passkey and nothing else.
func device(env *testclient.Env, admin *testclient.Client) *testclient.Client {
	c := env.Client(admin.Email, "")
	c.Authn, c.Cred = admin.Authn, admin.Cred
	return c
}

var (
	vaultWrap  = bytes.Repeat([]byte{7}, 72)
	secretWrap = bytes.Repeat([]byte{9}, 56)
)

func TestPasskeySignIn(t *testing.T) {
	forEachDriver(t, func(t *testing.T, driver string) {
		env, admin := setupServer(t, driver, "single", nil)
		ct, nonce, wrapped, _ := admin.EncryptItem("opened with a passkey")
		admin.Must(201, "POST", "/api/v1/items", map[string]any{"ciphertext": ct, "nonce": nonce, "wrappedItemKey": wrapped}, nil)

		// A passkey must come with both wrapped keys: one that cannot unlock
		// the vault is refused.
		if r := admin.AddPasskey("no PRF", nil, nil); r.Status != 400 {
			t.Fatalf("passkey without wrapped keys: %d %s", r.Status, r.Body)
		}
		if r := admin.AddPasskey("half", vaultWrap, nil); r.Status != 400 {
			t.Fatalf("passkey without the Secret Key: %d %s", r.Status, r.Body)
		}
		if r := admin.AddPasskey("Touch ID", vaultWrap, secretWrap); r.Status != 201 {
			t.Fatalf("add passkey: %d %s", r.Status, r.Body)
		}
		var list passkeyList
		admin.Must(200, "GET", "/api/v1/webauthn/credentials", nil, &list)
		pk := list.Credentials[0]
		if len(list.Credentials) != 1 || !pk.PRFUnlock || !pk.SignIn {
			t.Fatalf("%+v", list.Credentials)
		}
		if raw, _ := base64.RawURLEncoding.DecodeString(pk.CredentialID); !bytes.Equal(raw, admin.Cred.ID) {
			t.Fatalf("credentialId %q", pk.CredentialID)
		}

		// Either one is enough: the master password is not followed by the passkey.
		if _, si := env.Client(admin.Email, admin.Password).Login(admin.Password); si.MFARequired || si.Keys == nil {
			t.Fatalf("password sign-in asked for the passkey: %+v", si)
		}
		var acct struct {
			MFAMethods []string `json:"mfaMethods"`
		}
		admin.Must(200, "GET", "/api/v1/account", nil, &acct)
		if len(acct.MFAMethods) != 0 {
			t.Fatalf("mfaMethods %v", acct.MFAMethods)
		}

		// Or the passkey alone.
		dev := device(env, admin)
		r, got := dev.PasskeySignIn()
		if r.Status != 200 {
			t.Fatalf("passkey sign-in: %d %s", r.Status, r.Body)
		}
		if got.Session.MFARequired || got.Session.Keys == nil || got.Session.User.Email != admin.Email {
			t.Fatalf("%+v", got.Session)
		}
		if !bytes.Equal(got.PRFWrappedKey, vaultWrap) || !bytes.Equal(got.PRFWrappedSecretKey, secretWrap) {
			t.Fatal("wrapped keys not handed back")
		}
		if r.Header.Get("Set-Cookie") == "" || got.Session.Token != "" {
			t.Fatal("the web gets a cookie, not a token")
		}
		dev.Must(200, "GET", "/api/v1/items", nil, nil)

		// An authenticator app is a second step after the password, but the
		// passkey still signs in alone: it is both factors.
		enableTOTP(t, admin)
		if _, si := env.Client(admin.Email, admin.Password).Login(admin.Password); !si.MFARequired {
			t.Fatal("the authenticator app must be asked for after the password")
		}
		if r, _ := device(env, admin).PasskeySignIn(); r.Status != 200 {
			t.Fatalf("passkey sign-in with an authenticator app: %d", r.Status)
		}

		// The extension gets a bearer token instead of a cookie.
		ext := device(env, admin)
		ext.HTTP.Jar = nil
		ext.Header = map[string][]string{"X-Passlatch-Client": {"extension"}, "Origin": {"chrome-extension://abcdefghijklmnop"}}
		if r, got := ext.PasskeySignIn(); r.Status != 200 || got.Session.Token == "" || r.Header.Get("Set-Cookie") != "" {
			t.Fatalf("extension: %d %+v", r.Status, got.Session)
		}

		// Without user verification (no Touch ID or PIN) it is refused.
		nouv := device(env, admin)
		nouv.Authn.Options.UserNotVerified = true
		if r, _ := nouv.PasskeySignIn(); r.Status != 401 {
			t.Fatalf("no user verification: %d %s", r.Status, r.Body)
		}
		nouv.Authn.Options.UserNotVerified = false

		// A removed passkey gets nothing.
		admin.Must(204, "DELETE", "/api/v1/webauthn/credentials/"+pk.ID, nil, nil)
		if r, _ := device(env, admin).PasskeySignIn(); r.Status != 401 || !bytes.Contains(r.Body, []byte("login_failed")) {
			t.Fatalf("removed passkey: %d %s", r.Status, r.Body)
		}
	})
}

func TestAddingAPasskeyNeedsFreshAuth(t *testing.T) {
	env, admin := setupServer(t, "sqlite", "single", nil)
	si := admin.MustLogin()
	if err := env.App.Store.MarkSessionAuthenticated(context.Background(), si.SessionID, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	// A stolen session alone must not be able to add a way in.
	if r := admin.Do("POST", "/api/v1/webauthn/register/options", map[string]any{}); r.ErrorCode() != "reauth_required" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	admin.MustLogin()
	if r := admin.AddPasskey("Touch ID", vaultWrap, secretWrap); r.Status != 201 {
		t.Fatalf("after a fresh sign-in: %d %s", r.Status, r.Body)
	}
}
