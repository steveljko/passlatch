package httpapi_test

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/steveljko/passlatch/internal/icons"
	"github.com/steveljko/passlatch/internal/testclient"
)

type fakeIcons struct {
	mu      sync.Mutex
	fetched []string
	cached  map[string]bool
}

func (f *fakeIcons) Get(_ context.Context, host string) (*icons.Icon, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fetched = append(f.fetched, host)
	if f.cached == nil {
		f.cached = map[string]bool{}
	}
	f.cached[host] = true
	if host == "noicon.example.com" {
		return nil, icons.ErrNotFound
	}
	return &icons.Icon{Data: []byte("\x89PNG\r\n\x1a\nfake"), Type: "image/png"}, nil
}

func (f *fakeIcons) Cached(host string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cached[host]
}

func TestIconProxy(t *testing.T) {
	env, admin := setupServer(t, "sqlite", "single", nil)
	src := &fakeIcons{}
	env.App.Server.SetIcons(src)

	anon := env.Client("nobody@example.com", "x")
	if r := anon.Do("GET", "/api/v1/icons/github.com", nil); r.Status != 401 {
		t.Fatalf("anonymous: %d", r.Status)
	}

	r := admin.Do("GET", "/api/v1/icons/GitHub.com", nil)
	if r.Status != 200 || r.Header.Get("Content-Type") != "image/png" || !strings.HasPrefix(string(r.Body), "\x89PNG") {
		t.Fatalf("icon: %d %q %q", r.Status, r.Header.Get("Content-Type"), r.Body)
	}
	if csp := r.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "sandbox") || !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("icon CSP %q", csp)
	}
	if r.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(r.Header.Get("Cache-Control"), "private") {
		t.Errorf("icon headers %v", r.Header)
	}
	if src.fetched[0] != "github.com" {
		t.Errorf("host not normalised: %v", src.fetched)
	}

	if r := admin.Do("GET", "/api/v1/icons/noicon.example.com", nil); r.Status != 404 {
		t.Errorf("missing icon: %d", r.Status)
	}
	for _, bad := range []string{"localhost", "127.0.0.1", "10.0.0.1", "printer.local", "nas", "a_b.com"} {
		if r := admin.Do("GET", "/api/v1/icons/"+bad, nil); r.Status != 400 {
			t.Errorf("%s: %d", bad, r.Status)
		}
	}
	if strings.Contains(string(env.Logs.Bytes()), "github.com") {
		t.Error("icon host names must not be logged")
	}
}

func TestIconFetchRateLimitSkipsCachedHosts(t *testing.T) {
	env, admin := setupServer(t, "sqlite", "single", nil)
	src := &fakeIcons{}
	env.App.Server.SetIcons(src)
	limited := 0
	for i := range 200 {
		r := admin.Do("GET", "/api/v1/icons/site"+itoa(i)+".example.com", nil)
		if r.Status == 429 {
			limited++
		}
	}
	if limited == 0 {
		t.Fatal("200 uncached hosts at once should hit the fetch limit")
	}
	// Cached hosts are served even while the fetch budget is spent.
	if r := admin.Do("GET", "/api/v1/icons/site0.example.com", nil); r.Status != 200 {
		t.Fatalf("cached host: %d", r.Status)
	}
}

func TestIconsCanBeDisabled(t *testing.T) {
	env := testclient.Start(t, "sqlite", map[string]string{"PASSLATCH_ICONS": "false"})
	c := env.Client("admin@example.com", "admin password")
	if r := c.Setup(env.SetupToken(), "single", testclient.PublicURL, "invite"); r.Status != 201 {
		t.Fatal(r.Status)
	}
	c.MustLogin()
	if r := c.Do("GET", "/api/v1/server-info", nil); !strings.Contains(string(r.Body), `"icons":false`) {
		t.Errorf("server-info: %s", r.Body)
	}
	if r := c.Do("GET", "/api/v1/icons/github.com", nil); r.Status != 404 {
		t.Errorf("disabled proxy: %d", r.Status)
	}
}

func itoa(i int) string {
	const d = "0123456789"
	if i < 10 {
		return d[i : i+1]
	}
	return itoa(i/10) + d[i%10:i%10+1]
}
