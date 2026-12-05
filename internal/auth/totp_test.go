package auth

import (
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

func testTOTP(t *testing.T) (*TOTP, *time.Time) {
	t.Helper()
	k := &Keys{CookieKey: make([]byte, 32)}
	tt := NewTOTP(k)
	now := time.Unix(1_700_000_000, 0)
	tt.SetClock(func() time.Time { return now })
	return tt, &now
}

// RFC 6238 appendix B, SHA-1 (8-digit values truncated to 6).
func TestCodeRFC6238Vectors(t *testing.T) {
	secret := []byte("12345678901234567890")
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := Code(secret, unix/30); got != want {
			t.Errorf("t=%d: got %s want %s", unix, got, want)
		}
	}
}

func TestVerifyWindow(t *testing.T) {
	tt, now := testTOTP(t)
	secret := tt.NewSecret()
	step := now.Unix() / 30
	for _, d := range []int64{-1, 0, 1} {
		got, err := tt.Verify(secret, Code(secret, step+d))
		if err != nil || got != step+d {
			t.Errorf("drift %d: %d, %v", d, got, err)
		}
	}
	for _, bad := range []string{Code(secret, step-2), Code(secret, step+2), "", "12345", "1234567", "12a456", " 12345"} {
		if _, err := tt.Verify(secret, bad); !errors.Is(err, ErrTOTPCode) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSealBoundToUser(t *testing.T) {
	tt, _ := testTOTP(t)
	s := tt.NewSecret()
	sealed := tt.Seal("u1", s)
	if got, err := tt.Open("u1", sealed); err != nil || string(got) != string(s) {
		t.Fatal(err)
	}
	if _, err := tt.Open("u2", sealed); err == nil {
		t.Fatal("opened for another user")
	}
	other := NewTOTP(&Keys{CookieKey: []byte(strings.Repeat("x", 32))})
	if _, err := other.Open("u1", sealed); err == nil {
		t.Fatal("opened with another key")
	}
}

func TestSetupToken(t *testing.T) {
	tt, now := testTOTP(t)
	s := tt.NewSecret()
	tok := tt.SetupToken("u1", "sess1", s)
	if got, err := tt.OpenSetupToken("u1", "sess1", tok); err != nil || string(got) != string(s) {
		t.Fatal(err)
	}
	for _, c := range [][3]string{{"u2", "sess1", tok}, {"u1", "sess2", tok}, {"u1", "sess1", tok[:len(tok)-2]}, {"u1", "sess1", "!!"}} {
		if _, err := tt.OpenSetupToken(c[0], c[1], c[2]); !errors.Is(err, ErrTOTPSetup) {
			t.Errorf("%v accepted", c[:2])
		}
	}
	*now = now.Add(11 * time.Minute)
	if _, err := tt.OpenSetupToken("u1", "sess1", tok); !errors.Is(err, ErrTOTPSetup) {
		t.Fatal("expired token accepted")
	}
}

func TestURI(t *testing.T) {
	u, err := url.Parse(URI("passlatch", "a b@example.com", []byte("12345678901234567890")))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if u.Scheme != "otpauth" || u.Host != "totp" || q.Get("secret") != "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" || q.Get("issuer") != "passlatch" || q.Get("digits") != "6" {
		t.Fatal(u.String())
	}
	if !strings.HasPrefix(u.Opaque+u.Path, "/passlatch:a b@example.com") {
		t.Fatal(u.Path)
	}
}
