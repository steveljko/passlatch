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

func TestPasskeySignIn(t *testing.T) {
	forEachDriver(t, func(t *testing.T, driver string) {
		env, admin := setupServer(t, driver, "single", nil)
		ct, nonce, wrapped, _ := admin.EncryptItem("opened with a passkey")
		admin.Must(201, "POST", "/api/v1/items", map[string]any{"ciphertext": ct, "nonce": nonce, "wrappedItemKey": wrapped}, nil)
		vaultWrap := bytes.Repeat([]byte{7}, 72)
		secretWrap := bytes.Repeat([]byte{9}, 56)
		if r := admin.AddPasskey("Touch ID", vaultWrap); r.Status != 201 {
			t.Fatalf("add passkey: %d %s", r.Status, r.Body)
		}
		var list passkeyList
		admin.Must(200, "GET", "/api/v1/webauthn/credentials", nil, &list)
		pk := list.Credentials[0]
		if !pk.PRFUnlock || pk.SignIn {
			t.Fatalf("%+v", pk)
		}
		if raw, _ := base64.RawURLEncoding.DecodeString(pk.CredentialID); !bytes.Equal(raw, admin.Cred.ID) {
			t.Fatalf("credentialId %q", pk.CredentialID)
		}

		// As a second factor it is asked for after the master password.
		if _, si := env.Client(admin.Email, admin.Password).Login(admin.Password); !si.MFARequired {
			t.Fatal("a second-factor passkey must be asked for")
		}

		// A second-factor passkey cannot sign in on its own.
		if r, _ := device(env, admin).PasskeySignIn(); r.Status != 401 || !bytes.Contains(r.Body, []byte("passkey_not_for_sign_in")) {
			t.Fatalf("second-factor passkey: %d %s", r.Status, r.Body)
		}

		// Allowing sign-in: both wrapped keys, sized; another user's id is not found.
		admin.Must(400, "PUT", "/api/v1/webauthn/credentials/"+pk.ID+"/sign-in", map[string]any{"prfWrappedKey": vaultWrap}, nil)
		admin.Must(404, "PUT", "/api/v1/webauthn/credentials/nope/sign-in", map[string]any{"prfWrappedKey": vaultWrap, "prfWrappedSecretKey": secretWrap}, nil)
		admin.Must(204, "PUT", "/api/v1/webauthn/credentials/"+pk.ID+"/sign-in", map[string]any{"prfWrappedKey": vaultWrap, "prfWrappedSecretKey": secretWrap}, nil)
		admin.Must(200, "GET", "/api/v1/webauthn/credentials", nil, &list)
		if !list.Credentials[0].SignIn {
			t.Fatalf("%+v", list.Credentials[0])
		}
		// Now it is an alternative to the master password, not a step after it.
		if _, si := env.Client(admin.Email, admin.Password).Login(admin.Password); si.MFARequired || si.Keys == nil {
			t.Fatalf("password sign-in still asks for the sign-in passkey: %+v", si)
		}
		var acct struct {
			MFAMethods []string `json:"mfaMethods"`
		}
		admin.Must(200, "GET", "/api/v1/account", nil, &acct)
		if len(acct.MFAMethods) != 0 {
			t.Fatalf("mfaMethods %v", acct.MFAMethods)
		}

		// An authenticator app does not get in the way: the passkey is both factors.
		enableTOTP(t, admin)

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

		// The extension gets a bearer token instead.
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

		// Turning it off keeps vault unlock and ends passkey sign-in.
		admin.Must(204, "DELETE", "/api/v1/webauthn/credentials/"+pk.ID+"/sign-in", nil, nil)
		admin.Must(200, "GET", "/api/v1/webauthn/credentials", nil, &list)
		if !list.Credentials[0].PRFUnlock || list.Credentials[0].SignIn {
			t.Fatalf("%+v", list.Credentials[0])
		}
		var acct2 struct {
			MFAMethods []string `json:"mfaMethods"`
		}
		admin.Must(200, "GET", "/api/v1/account", nil, &acct2)
		if len(acct2.MFAMethods) != 2 { // a second factor again, next to the app
			t.Fatalf("mfaMethods %v", acct2.MFAMethods)
		}
		if r, _ := device(env, admin).PasskeySignIn(); r.Status != 401 {
			t.Fatalf("after turning it off: %d", r.Status)
		}

		// A passkey that is not this server's, or was removed, gets nothing.
		admin.Must(204, "PUT", "/api/v1/webauthn/credentials/"+pk.ID+"/sign-in", map[string]any{"prfWrappedKey": vaultWrap, "prfWrappedSecretKey": secretWrap}, nil)
		admin.Must(204, "DELETE", "/api/v1/webauthn/credentials/"+pk.ID, nil, nil)
		if r, _ := device(env, admin).PasskeySignIn(); r.Status != 401 || !bytes.Contains(r.Body, []byte("login_failed")) {
			t.Fatalf("removed passkey: %d %s", r.Status, r.Body)
		}
	})
}

func TestPasskeySignInNeedsFreshAuth(t *testing.T) {
	env, admin := setupServer(t, "sqlite", "single", nil)
	si := admin.MustLogin()
	admin.AddPasskey("Touch ID", bytes.Repeat([]byte{7}, 72))
	var list passkeyList
	admin.Must(200, "GET", "/api/v1/webauthn/credentials", nil, &list)
	if err := env.App.Store.MarkSessionAuthenticated(context.Background(), si.SessionID, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	r := admin.Do("PUT", "/api/v1/webauthn/credentials/"+list.Credentials[0].ID+"/sign-in",
		map[string]any{"prfWrappedKey": bytes.Repeat([]byte{7}, 72), "prfWrappedSecretKey": bytes.Repeat([]byte{9}, 56)})
	if r.ErrorCode() != "reauth_required" {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	// Turning it off needs no fresh sign-in: it only takes access away.
	admin.Must(204, "DELETE", "/api/v1/webauthn/credentials/"+list.Credentials[0].ID+"/sign-in", nil, nil)
}
