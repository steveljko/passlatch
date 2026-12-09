package auth

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bytemare/opaque"

	"github.com/steveljko/passlatch/internal/store"
	"github.com/steveljko/passlatch/internal/store/sqlite"
)

func testKeys(t *testing.T) *Keys {
	k, err := LoadOrCreateKeys(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestKeysPersist(t *testing.T) {
	dir := t.TempDir()
	k1, err := LoadOrCreateKeys(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	k2, err := LoadOrCreateKeys(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k1.OPAQUE, k2.OPAQUE) || !bytes.Equal(k1.CookieKey, k2.CookieKey) {
		t.Fatal("keys must survive restarts")
	}
	for _, f := range []string{opaqueKeyFile, cookieKeyFile} {
		fi, err := os.Stat(filepath.Join(dir, "keys", f))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v", f, fi.Mode().Perm())
		}
	}
	if _, err := LoadOrCreateKeys(dir, []byte("garbage"), nil); err == nil {
		t.Fatal("invalid provided key must fail")
	}
}

// clientRegister runs the client side of OPAQUE registration.
func clientRegister(t *testing.T, o *OPAQUE, password, email, credID string) []byte {
	c, _ := opaque.DefaultConfiguration().Client()
	req, err := c.RegistrationInit([]byte(password))
	if err != nil {
		t.Fatal(err)
	}
	respBytes, err := o.RegistrationResponse(req.Serialize(), credID)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Deserialize.RegistrationResponse(respBytes)
	if err != nil {
		t.Fatal(err)
	}
	rec, _, err := c.RegistrationFinalize(resp, []byte(email), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.ValidateRecord(rec.Serialize()); err != nil {
		t.Fatal(err)
	}
	return rec.Serialize()
}

func clientLogin(t *testing.T, o *OPAQUE, password, email string, record []byte, credID string) error {
	c, _ := opaque.DefaultConfiguration().Client()
	ke1, err := c.GenerateKE1([]byte(password))
	if err != nil {
		t.Fatal(err)
	}
	ke2b, st, err := o.LoginStart(ke1.Serialize(), record, credID, email)
	if err != nil {
		t.Fatal(err)
	}
	ke2, err := c.Deserialize.KE2(ke2b)
	if err != nil {
		t.Fatal(err)
	}
	ke3, _, _, err := c.GenerateKE3(ke2, []byte(email), nil)
	if err != nil {
		return err // wrong password: the client detects it first
	}
	return o.LoginFinish(ke3.Serialize(), st)
}

func TestOPAQUE(t *testing.T) {
	o, err := NewOPAQUE(testKeys(t))
	if err != nil {
		t.Fatal(err)
	}
	rec := clientRegister(t, o, "correct horse", "a@example.com", "user-1")
	if err := clientLogin(t, o, "correct horse", "a@example.com", rec, "user-1"); err != nil {
		t.Fatalf("login: %v", err)
	}
	if err := clientLogin(t, o, "wrong", "a@example.com", rec, "user-1"); err == nil {
		t.Fatal("wrong password accepted")
	}
	if err := clientLogin(t, o, "correct horse", "a@example.com", nil, ""); err == nil {
		t.Fatal("fake record accepted")
	}
	// A forged KE3 is rejected by the server.
	_, st, err := o.LoginStart(mustKE1(t), rec, "user-1", "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if err := o.LoginFinish(make([]byte, 64), st); err == nil {
		t.Fatal("forged KE3 accepted")
	}
	if _, err := o.RegistrationResponse([]byte("junk"), "x"); err == nil {
		t.Fatal("junk accepted")
	}
}

func mustKE1(t *testing.T) []byte {
	c, _ := opaque.DefaultConfiguration().Client()
	ke1, err := c.GenerateKE1([]byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	return ke1.Serialize()
}

func TestFakeRecordSameShape(t *testing.T) {
	o, _ := NewOPAQUE(testKeys(t))
	rec := clientRegister(t, o, "pw", "known@example.com", "user-1")
	real, _, err := o.LoginStart(mustKE1(t), rec, "user-1", "known@example.com")
	if err != nil {
		t.Fatal(err)
	}
	fake, _, err := o.LoginStart(mustKE1(t), nil, "", "unknown@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(real) != len(fake) {
		t.Fatalf("KE2 length differs: %d vs %d", len(real), len(fake))
	}
}

func TestSessions(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "db"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	u := &store.User{Email: "s@example.com", Role: store.RoleUser, Status: store.StatusActive, OpaqueRecord: []byte("r"),
		KDFParams: []byte(`{}`), WrappedVaultKey: []byte("w"), PublicKey: []byte("p"), WrappedPrivateKey: []byte("q")}
	if err := st.CreateUser(ctx, u, ""); err != nil {
		t.Fatal(err)
	}
	d := &store.Device{UserID: u.ID, Name: "d"}
	if _, err := st.UpsertDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	s := NewSessions(st, testKeys(t), 30*time.Minute, 12*time.Hour)
	now := time.Now().UTC()
	s.now = func() time.Time { return now }

	x, tok, err := s.Create(ctx, u.ID, d.ID, true, false, "1.2.3.4", "ua")
	if err != nil {
		t.Fatal(err)
	}
	if len(tok) != 43 {
		t.Fatalf("token length %d", len(tok))
	}
	got, err := s.Lookup(ctx, tok)
	if err != nil || got.ID != x.ID || !got.MFAPending {
		t.Fatal("lookup", err)
	}
	newTok, err := s.Promote(ctx, got, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Lookup(ctx, tok); !errors.Is(err, ErrNoSession) {
		t.Fatal("old token must die on promotion")
	}
	if _, err := s.Lookup(ctx, newTok); err != nil {
		t.Fatal(err)
	}

	csrf := s.CSRFToken(x.ID)
	if !s.VerifyCSRF(x.ID, csrf) || s.VerifyCSRF("other", csrf) || s.VerifyCSRF(x.ID, "") {
		t.Fatal("csrf")
	}

	// Idle timeout.
	now = now.Add(31 * time.Minute)
	if _, err := s.Lookup(ctx, newTok); !errors.Is(err, ErrNoSession) {
		t.Fatal("idle session accepted")
	}

	// Absolute lifetime, even when active.
	now = time.Now().UTC()
	_, tok3, _ := s.Create(ctx, u.ID, d.ID, false, false, "", "")
	for range 30 {
		now = now.Add(29 * time.Minute)
		if _, err := s.Lookup(ctx, tok3); err != nil {
			break
		}
	}
	if _, err := s.Lookup(ctx, tok3); !errors.Is(err, ErrNoSession) {
		t.Fatal("session outlived max lifetime")
	}

	// The browser extension's sessions get their own, longer lifetime, also
	// after the second factor.
	s.ExtMaxLifetime = 7 * 24 * time.Hour
	now = time.Now().UTC()
	x4, tok4, _ := s.Create(ctx, u.ID, d.ID, true, true, "", "")
	if x4.ExpiresAt.Sub(now) != s.MFATimeout {
		t.Fatalf("pending extension session expires in %v", x4.ExpiresAt.Sub(now))
	}
	got4, _ := s.Lookup(ctx, tok4)
	tok4, err = s.Promote(ctx, got4, true)
	if err != nil {
		t.Fatal(err)
	}
	if got4.ExpiresAt.Sub(got4.CreatedAt) != 7*24*time.Hour {
		t.Fatalf("extension session lifetime %v", got4.ExpiresAt.Sub(got4.CreatedAt))
	}
	for range 30 { // 14.5 hours of use: past the 12-hour limit for others
		now = now.Add(29 * time.Minute)
		if _, err := s.Lookup(ctx, tok4); err != nil {
			t.Fatal("extension session ended early:", err)
		}
	}
}

func TestEphemeral(t *testing.T) {
	e := NewEphemeral[int](2)
	now := time.Now()
	e.now = func() time.Time { return now }
	a, _ := e.Put(1, time.Minute)
	if _, err := e.Put(2, time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Put(3, time.Minute); !errors.Is(err, ErrBusy) {
		t.Fatal("expected busy")
	}
	now = now.Add(2 * time.Second)
	if _, err := e.Put(3, time.Minute); err != nil {
		t.Fatal("expired entries should make room")
	}
	if v, ok := e.Take(a); !ok || v != 1 {
		t.Fatal("take")
	}
	if _, ok := e.Take(a); ok {
		t.Fatal("entries are single use")
	}
}
