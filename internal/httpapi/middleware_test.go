package httpapi

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/steveljko/passlatch/internal/config"
)

func TestClientIP(t *testing.T) {
	s := &Server{cfg: &config.Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}
	cases := []struct {
		remote, xff, want string
	}{
		{"203.0.113.9:1234", "", "203.0.113.9"},
		{"203.0.113.9:1234", "1.2.3.4", "203.0.113.9"}, // untrusted peer: header ignored
		{"10.0.0.2:1234", "1.2.3.4", "1.2.3.4"},
		{"10.0.0.2:1234", "6.6.6.6, 1.2.3.4, 10.0.0.5", "1.2.3.4"}, // spoofed leftmost entry ignored
		{"10.0.0.2:1234", "", "10.0.0.2"},
		{"10.0.0.2:1234", "garbage", "10.0.0.2"},
		{"[::ffff:203.0.113.9]:1", "", "203.0.113.9"},
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		if got := s.clientIP(r); got != c.want {
			t.Errorf("%s / %q: got %s want %s", c.remote, c.xff, got, c.want)
		}
	}
}

func TestMemoryLimiter(t *testing.T) {
	p := DefaultLimitPolicy()
	p.Burst, p.Per, p.FreeFailures = 3, time.Second, 2
	l := NewMemoryLimiter(p)
	now := time.Unix(1000, 0)
	l.now = func() time.Time { return now }

	for i := range 3 {
		if ok, _ := l.Allow("k"); !ok {
			t.Fatalf("request %d refused", i)
		}
	}
	ok, wait := l.Allow("k")
	if ok || wait <= 0 {
		t.Fatal("burst exceeded but allowed")
	}
	now = now.Add(time.Second)
	if ok, _ := l.Allow("k"); !ok {
		t.Fatal("token not refilled")
	}
	if ok, _ := l.Allow("other"); !ok {
		t.Fatal("keys must be independent")
	}

	// Failures: two free, then 1s, 2s, 4s lockouts.
	now = now.Add(time.Hour)
	l.Fail("f")
	l.Fail("f")
	if ok, _ := l.Allow("f"); !ok {
		t.Fatal("locked out too early")
	}
	l.Fail("f")
	if ok, wait := l.Allow("f"); ok || wait != time.Second {
		t.Fatalf("want 1s lockout, got ok=%v wait=%v", ok, wait)
	}
	l.Fail("f")
	if _, wait := l.Allow("f"); wait != 2*time.Second {
		t.Fatalf("want 2s lockout, got %v", wait)
	}
	for range 40 {
		l.Fail("f")
	}
	if _, wait := l.Allow("f"); wait != p.MaxLockout {
		t.Fatalf("lockout must cap at %v, got %v", p.MaxLockout, wait)
	}
	l.Succeed("f")
	if ok, _ := l.Allow("f"); !ok {
		t.Fatal("success must clear the lockout")
	}
}

func TestNormalizeEmail(t *testing.T) {
	for in, want := range map[string]string{
		"  Alice@Example.COM ": "alice@example.com",
		"bob@example.com":      "bob@example.com",
		"Bob <bob@x.com>":      "",
		"nope":                 "",
		"":                     "",
	} {
		got, ok := normalizeEmail(in)
		if got != want || ok != (want != "") {
			t.Errorf("%q: got %q %v", in, got, ok)
		}
	}
}

func TestKDFValidation(t *testing.T) {
	good := &kdfParams{Algorithm: "argon2id", Memory: 65536, Iterations: 3, Parallelism: 4}
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*kdfParams{
		nil,
		{Algorithm: "md5", Memory: 65536, Iterations: 3, Parallelism: 4},
		{Algorithm: "argon2id", Memory: 1024, Iterations: 3, Parallelism: 4},
		{Algorithm: "argon2id", Memory: 65536, Iterations: 0, Parallelism: 4},
		{Algorithm: "argon2id", Memory: 65536, Iterations: 3, Parallelism: 4, Salt: []byte{1}},
	} {
		if bad.validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
