// Package testclient is a small passlatch client for tests. It does what the
// real front end does on the client side: OPAQUE, key wrapping, item
// encryption and WebAuthn (with a virtual authenticator), so tests can
// drive the server end to end. Only test code imports it.
//
// The key derivation here uses HKDF instead of Argon2id to keep tests
// fast; the server never runs the KDF either way.
package testclient

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"testing"
	"time"

	"github.com/bytemare/opaque"
	"github.com/descope/virtualwebauthn"
)

// Client is one user on one device.
type Client struct {
	T        testing.TB
	Base     string
	HTTP     *http.Client
	CSRF     string
	Email    string
	Password string
	UserID   string
	DeviceID string

	VaultKey []byte
	Priv     *ecdh.PrivateKey

	// Header is added to every request (the extension tests use it).
	Header http.Header

	RP    virtualwebauthn.RelyingParty
	Authn virtualwebauthn.Authenticator
	Cred  *virtualwebauthn.Credential
}

// New returns a client with its own cookie jar.
func New(t testing.TB, base string, transport http.RoundTripper, email, password string) *Client {
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(base)
	return &Client{
		T: t, Base: base, Email: email, Password: password,
		HTTP:  &http.Client{Transport: transport, Jar: jar},
		RP:    virtualwebauthn.RelyingParty{Name: "passlatch", ID: u.Hostname(), Origin: base},
		Authn: virtualwebauthn.NewAuthenticator(),
	}
}

// Response is a decoded API response.
type Response struct {
	Status int
	Body   []byte
	Header http.Header
}

// JSON decodes the body into v.
func (r *Response) JSON(t testing.TB, v any) {
	t.Helper()
	if err := json.Unmarshal(r.Body, v); err != nil {
		t.Fatalf("decode %s: %v", r.Body, err)
	}
}

// ErrorCode returns error.code from an error body.
func (r *Response) ErrorCode() string {
	var e struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(r.Body, &e)
	return e.Error.Code
}

// Do sends a JSON request with the CSRF header.
func (c *Client) Do(method, path string, body any) *Response {
	c.T.Helper()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			c.T.Fatal(err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, c.Base+path, rd)
	if err != nil {
		c.T.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.CSRF != "" {
		req.Header.Set("X-Passlatch-CSRF", c.CSRF)
	}
	for k, v := range c.Header {
		req.Header[k] = v
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		c.T.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return &Response{Status: resp.StatusCode, Body: b, Header: resp.Header}
}

// Must sends a request and fails the test unless the status matches. It
// decodes the body into out when out is not nil.
func (c *Client) Must(status int, method, path string, body, out any) *Response {
	c.T.Helper()
	r := c.Do(method, path, body)
	if r.Status != status {
		c.T.Fatalf("%s %s: want %d, got %d: %s", method, path, status, r.Status, r.Body)
	}
	if out != nil {
		r.JSON(c.T, out)
	}
	return r
}

// --- client-side crypto -------------------------------------------------

func seal(key, plaintext []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	return gcm.Seal(nonce, nonce, plaintext, nil)
}

func open(key, sealed []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, _ := cipher.NewGCM(block)
	if len(sealed) < gcm.NonceSize() {
		return nil, fmt.Errorf("short ciphertext")
	}
	return gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], nil)
}

func randKey() []byte {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	return k
}

// unlockKey stands in for Argon2id(master password, Secret Key).
func (c *Client) unlockKey(password string) []byte {
	k, err := hkdf.Key(sha256.New, []byte(password), []byte(c.Email), "passlatch test unlock", 32)
	if err != nil {
		panic(err)
	}
	return k
}

// KDFParams are what a real client would send.
func KDFParams() map[string]any {
	return map[string]any{"algorithm": "argon2id", "memory": 65536, "iterations": 3, "parallelism": 4,
		"salt": bytes.Repeat([]byte{7}, 16)}
}

// NewKeys creates a vault key and key pair and returns the wrapped bundle.
func (c *Client) NewKeys() map[string]any {
	c.VaultKey = randKey()
	var err error
	c.Priv, err = ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		c.T.Fatal(err)
	}
	return map[string]any{
		"kdfParams":         KDFParams(),
		"wrappedVaultKey":   seal(c.unlockKey(c.Password), c.VaultKey),
		"publicKey":         c.Priv.PublicKey().Bytes(),
		"wrappedPrivateKey": seal(c.VaultKey, c.Priv.Bytes()),
	}
}

// Keys is the key bundle returned by the server.
type Keys struct {
	KDFParams         map[string]any `json:"kdfParams"`
	WrappedVaultKey   []byte         `json:"wrappedVaultKey"`
	PublicKey         []byte         `json:"publicKey"`
	WrappedPrivateKey []byte         `json:"wrappedPrivateKey"`
}

// Unlock decrypts the vault key and private key locally.
func (c *Client) Unlock(k *Keys) {
	c.T.Helper()
	vk, err := open(c.unlockKey(c.Password), k.WrappedVaultKey)
	if err != nil {
		c.T.Fatalf("unlock vault key: %v", err)
	}
	c.VaultKey = vk
	pk, err := open(vk, k.WrappedPrivateKey)
	if err != nil {
		c.T.Fatalf("unlock private key: %v", err)
	}
	c.Priv, err = ecdh.X25519().NewPrivateKey(pk)
	if err != nil {
		c.T.Fatal(err)
	}
}

// EncryptItem encrypts plaintext under a fresh item key wrapped by the
// vault key.
func (c *Client) EncryptItem(plaintext string) (ciphertext, nonce, wrapped, itemKey []byte) {
	itemKey = randKey()
	sealed := seal(itemKey, []byte(plaintext))
	return sealed[12:], sealed[:12], seal(c.VaultKey, itemKey), itemKey
}

// Item is an item as returned by the server.
type Item struct {
	ID             string  `json:"id"`
	OwnerID        string  `json:"ownerId"`
	Version        int64   `json:"version"`
	Ciphertext     []byte  `json:"ciphertext"`
	Nonce          []byte  `json:"nonce"`
	Size           int     `json:"size"`
	WrappedItemKey []byte  `json:"wrappedItemKey"`
	Permission     string  `json:"permission"`
	DeletedAt      *string `json:"deletedAt"`
}

// ItemKey unwraps an item key: with the vault key for own items, with the
// private key for items shared with us.
func (c *Client) ItemKey(it *Item) []byte {
	c.T.Helper()
	if it.OwnerID == c.UserID {
		k, err := open(c.VaultKey, it.WrappedItemKey)
		if err != nil {
			c.T.Fatalf("unwrap own item key: %v", err)
		}
		return k
	}
	return c.unwrapShared(it.WrappedItemKey)
}

// DecryptItem returns the plaintext of an item.
func (c *Client) DecryptItem(it *Item) string {
	c.T.Helper()
	pt, err := open(c.ItemKey(it), append(append([]byte{}, it.Nonce...), it.Ciphertext...))
	if err != nil {
		c.T.Fatalf("decrypt item: %v", err)
	}
	return string(pt)
}

// EncryptWithKey re-encrypts plaintext under an existing item key.
func EncryptWithKey(itemKey []byte, plaintext string) (ciphertext, nonce []byte) {
	sealed := seal(itemKey, []byte(plaintext))
	return sealed[12:], sealed[:12]
}

// WrapFor wraps an item key for a recipient's X25519 public key.
func (c *Client) WrapFor(recipientPub, itemKey []byte) []byte {
	c.T.Helper()
	pub, err := ecdh.X25519().NewPublicKey(recipientPub)
	if err != nil {
		c.T.Fatal(err)
	}
	eph, _ := ecdh.X25519().GenerateKey(rand.Reader)
	shared, err := eph.ECDH(pub)
	if err != nil {
		c.T.Fatal(err)
	}
	k, _ := hkdf.Key(sha256.New, shared, nil, "passlatch test share", 32)
	return append(eph.PublicKey().Bytes(), seal(k, itemKey)...)
}

func (c *Client) unwrapShared(w []byte) []byte {
	c.T.Helper()
	pub, err := ecdh.X25519().NewPublicKey(w[:32])
	if err != nil {
		c.T.Fatal(err)
	}
	shared, err := c.Priv.ECDH(pub)
	if err != nil {
		c.T.Fatal(err)
	}
	k, _ := hkdf.Key(sha256.New, shared, nil, "passlatch test share", 32)
	ik, err := open(k, w[32:])
	if err != nil {
		c.T.Fatalf("unwrap shared item key: %v", err)
	}
	return ik
}

// --- OPAQUE -------------------------------------------------------------

// registration runs OPAQUE registration through start/finish callbacks.
func (c *Client) registration(password string, start func(req []byte) (id string, resp []byte)) (id string, record []byte) {
	c.T.Helper()
	oc, _ := opaque.DefaultConfiguration().Client()
	req, err := oc.RegistrationInit([]byte(password))
	if err != nil {
		c.T.Fatal(err)
	}
	id, respBytes := start(req.Serialize())
	if respBytes == nil {
		return "", nil // start was refused; the caller reports why
	}
	resp, err := oc.Deserialize.RegistrationResponse(respBytes)
	if err != nil {
		c.T.Fatal(err)
	}
	rec, _, err := oc.RegistrationFinalize(resp, []byte(c.Email), nil)
	if err != nil {
		c.T.Fatal(err)
	}
	return id, rec.Serialize()
}

type regStart struct {
	RegistrationID       string `json:"registrationId"`
	RegistrationResponse []byte `json:"registrationResponse"`
}

func merge(a, b map[string]any) map[string]any {
	for k, v := range b {
		a[k] = v
	}
	return a
}

// Setup claims a fresh server and creates the first account.
func (c *Client) Setup(token, mode, publicURL, policy string) *Response {
	c.T.Helper()
	id, rec := c.registration(c.Password, func(req []byte) (string, []byte) {
		var out regStart
		c.Must(200, "POST", "/api/v1/setup/start", map[string]any{
			"setupToken": token, "email": c.Email, "registrationRequest": req}, &out)
		return out.RegistrationID, out.RegistrationResponse
	})
	body := merge(map[string]any{
		"setupToken": token, "registrationId": id, "mode": mode, "publicUrl": publicURL,
		"signupPolicy": policy, "registrationRecord": rec,
	}, c.NewKeys())
	return c.Do("POST", "/api/v1/setup", body)
}

// SignUp registers an account, optionally with an invite token.
func (c *Client) SignUp(inviteToken string) *Response {
	c.T.Helper()
	var startResp *Response
	id, rec := c.registration(c.Password, func(req []byte) (string, []byte) {
		body := map[string]any{"email": c.Email, "registrationRequest": req}
		if inviteToken != "" {
			body["inviteToken"] = inviteToken
		}
		startResp = c.Do("POST", "/api/v1/auth/register/start", body)
		if startResp.Status != 200 {
			return "", nil
		}
		var out regStart
		startResp.JSON(c.T, &out)
		return out.RegistrationID, out.RegistrationResponse
	})
	if startResp.Status != 200 {
		return startResp
	}
	return c.Do("POST", "/api/v1/auth/register/finish",
		merge(map[string]any{"registrationId": id, "registrationRecord": rec}, c.NewKeys()))
}

// SessionInfo is a login or session response.
type SessionInfo struct {
	User struct {
		ID    string `json:"id"`
		Email string `json:"email"`
		Role  string `json:"role"`
	} `json:"user"`
	SessionID   string    `json:"sessionId"`
	DeviceID    string    `json:"deviceId"`
	CSRFToken   string    `json:"csrfToken"`
	MFARequired bool      `json:"mfaRequired"`
	MFAMethods  []string  `json:"mfaMethods"`
	Token       string    `json:"token"`
	Keys        *Keys     `json:"keys"`
	ExpiresAt   time.Time `json:"expiresAt"`
}

// Login runs OPAQUE login with password. It returns the response, and on
// success stores the CSRF token and unlocks the vault when keys came back.
func (c *Client) Login(password string) (*Response, *SessionInfo) {
	c.T.Helper()
	oc, _ := opaque.DefaultConfiguration().Client()
	ke1, err := oc.GenerateKE1([]byte(password))
	if err != nil {
		c.T.Fatal(err)
	}
	r := c.Do("POST", "/api/v1/auth/login/start", map[string]any{"email": c.Email, "ke1": ke1.Serialize()})
	if r.Status != 200 {
		return r, nil
	}
	var start struct {
		LoginID string `json:"loginId"`
		KE2     []byte `json:"ke2"`
	}
	r.JSON(c.T, &start)
	ke2, err := oc.Deserialize.KE2(start.KE2)
	if err != nil {
		c.T.Fatal(err)
	}
	ke3bytes := make([]byte, 64) // a wrong password cannot produce a valid KE3
	if ke3, _, _, err := oc.GenerateKE3(ke2, []byte(c.Email), nil); err == nil {
		ke3bytes = ke3.Serialize()
	}
	body := map[string]any{"loginId": start.LoginID, "ke3": ke3bytes, "deviceName": "test device"}
	if c.DeviceID != "" {
		body["deviceId"] = c.DeviceID
	}
	r = c.Do("POST", "/api/v1/auth/login/finish", body)
	if r.Status != 200 {
		return r, nil
	}
	var si SessionInfo
	r.JSON(c.T, &si)
	c.CSRF, c.UserID, c.DeviceID = si.CSRFToken, si.User.ID, si.DeviceID
	if si.Keys != nil {
		c.Unlock(si.Keys)
	}
	return r, &si
}

// MustLogin logs in and fails the test on error.
func (c *Client) MustLogin() *SessionInfo {
	c.T.Helper()
	r, si := c.Login(c.Password)
	if r.Status != 200 {
		c.T.Fatalf("login: %d %s", r.Status, r.Body)
	}
	return si
}

// ChangePassword re-registers with a new password and re-wraps the vault
// key. The session must be fresh.
func (c *Client) ChangePassword(newPassword string) *Response {
	c.T.Helper()
	id, rec := c.registration(newPassword, func(req []byte) (string, []byte) {
		var out regStart
		c.Must(200, "POST", "/api/v1/account/password/start", map[string]any{"registrationRequest": req}, &out)
		return out.RegistrationID, out.RegistrationResponse
	})
	r := c.Do("POST", "/api/v1/account/password/finish", map[string]any{
		"registrationId": id, "registrationRecord": rec, "kdfParams": KDFParams(),
		"wrappedVaultKey": seal(c.unlockKey(newPassword), c.VaultKey),
	})
	if r.Status == 204 {
		c.Password = newPassword
	}
	return r
}

// --- WebAuthn -----------------------------------------------------------

// AddPasskey registers a virtual passkey with the keys it wraps (any bytes:
// the server cannot tell).
func (c *Client) AddPasskey(name string, prfWrapped, secretWrapped []byte) *Response {
	c.T.Helper()
	var opts struct {
		CeremonyID string          `json:"ceremonyId"`
		Options    json.RawMessage `json:"options"`
	}
	c.Must(200, "POST", "/api/v1/webauthn/register/options", map[string]any{}, &opts)
	parsed, err := virtualwebauthn.ParseAttestationOptions(string(opts.Options))
	if err != nil {
		c.T.Fatal(err)
	}
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	att := virtualwebauthn.CreateAttestationResponse(c.RP, c.Authn, cred, *parsed)
	body := map[string]any{"ceremonyId": opts.CeremonyID, "name": name, "credential": json.RawMessage(att)}
	if prfWrapped != nil {
		body["prfWrappedKey"] = prfWrapped
	}
	if secretWrapped != nil {
		body["prfWrappedSecretKey"] = secretWrapped
	}
	r := c.Do("POST", "/api/v1/webauthn/register/finish", body)
	if r.Status == 201 {
		c.Authn.Options.UserHandle = []byte(c.UserID)
		c.Authn.AddCredential(cred)
		c.Cred = &cred
	}
	return r
}

// PasskeySignInResult is what a passkey sign-in hands back.
type PasskeySignInResult struct {
	Session             SessionInfo `json:"session"`
	PRFWrappedKey       []byte      `json:"prfWrappedKey"`
	PRFWrappedSecretKey []byte      `json:"prfWrappedSecretKey"`
}

// PasskeySignIn signs in with the virtual passkey alone, no password.
func (c *Client) PasskeySignIn() (*Response, PasskeySignInResult) {
	c.T.Helper()
	var opts struct {
		CeremonyID string          `json:"ceremonyId"`
		Options    json.RawMessage `json:"options"`
	}
	var out PasskeySignInResult
	c.Must(200, "POST", "/api/v1/auth/passkey/options", map[string]any{}, &opts)
	parsed, err := virtualwebauthn.ParseAssertionOptions(string(opts.Options))
	if err != nil {
		c.T.Fatal(err)
	}
	if len(parsed.AllowCredentials) != 0 || c.Cred == nil {
		c.T.Fatalf("want a discoverable request and a passkey: %+v", parsed)
	}
	asr := virtualwebauthn.CreateAssertionResponse(c.RP, c.Authn, *c.Cred, *parsed)
	r := c.Do("POST", "/api/v1/auth/passkey/finish", map[string]any{"ceremonyId": opts.CeremonyID, "credential": json.RawMessage(asr)})
	if r.Status == 200 {
		r.JSON(c.T, &out)
		c.CSRF = out.Session.CSRFToken
	}
	return r, out
}

// PasskeyLogin completes the second factor (or a passkey unlock).
func (c *Client) PasskeyLogin() *Response {
	c.T.Helper()
	var opts struct {
		CeremonyID string          `json:"ceremonyId"`
		Options    json.RawMessage `json:"options"`
	}
	c.Must(200, "POST", "/api/v1/webauthn/login/options", map[string]any{}, &opts)
	parsed, err := virtualwebauthn.ParseAssertionOptions(string(opts.Options))
	if err != nil {
		c.T.Fatal(err)
	}
	cred := c.Authn.FindAllowedCredential(*parsed)
	if cred == nil {
		c.T.Fatal("no allowed credential")
	}
	asr := virtualwebauthn.CreateAssertionResponse(c.RP, c.Authn, *cred, *parsed)
	r := c.Do("POST", "/api/v1/webauthn/login/finish", map[string]any{"ceremonyId": opts.CeremonyID, "credential": json.RawMessage(asr)})
	if r.Status == 200 {
		var out struct {
			Session SessionInfo `json:"session"`
		}
		r.JSON(c.T, &out)
		c.CSRF = out.Session.CSRFToken
		if out.Session.Keys != nil {
			c.Unlock(out.Session.Keys)
		}
	}
	return r
}

// SessionCookie returns the current session cookie value, for leak checks.
func (c *Client) SessionCookie() string {
	u, _ := url.Parse(c.Base)
	for _, ck := range c.HTTP.Jar.Cookies(u) {
		if ck.Name == "__Host-passlatch_session" {
			return ck.Value
		}
	}
	return ""
}
