package icons

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

var (
	png = append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 40)...)
	ico = append([]byte{0, 0, 1, 0, 1, 0}, make([]byte, 40)...)
)

// site starts a TLS server for every host name and returns a Service
// whose connections all go to it.
func site(t *testing.T, h http.Handler) (*Service, *httptest.Server) {
	t.Helper()
	ts := httptest.NewTLSServer(h)
	t.Cleanup(ts.Close)
	tlsCfg := ts.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsCfg.InsecureSkipVerify = true // the test certificate is for 127.0.0.1, not the fake host names
	d := &net.Dialer{}
	svc := New(Options{
		TLS: tlsCfg,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, ts.Listener.Addr().String())
		},
	})
	return svc, ts
}

func TestPrefersLargestDeclaredRasterIcon(t *testing.T) {
	svc, _ := site(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head>
				<link rel="icon" href="/logo.svg" type="image/svg+xml">
				<link rel="shortcut icon" href="/favicon.ico">
				<link rel='apple-touch-icon' sizes="180x180" href='/touch.png?v=1&amp;x=2'>
				</head><body><link rel="icon" href="/late.png" sizes="512x512"></body></html>`))
		case "/touch.png":
			if r.URL.RawQuery != "v=1&x=2" {
				t.Errorf("query %q", r.URL.RawQuery)
			}
			_, _ = w.Write(png)
		case "/favicon.ico":
			_, _ = w.Write(ico)
		default:
			t.Errorf("unexpected fetch %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	icon, err := svc.Get(context.Background(), "example.org")
	if err != nil || icon.Type != "image/png" {
		t.Fatalf("got %v, %v", icon, err)
	}
}

func TestFallsBackToFaviconAndRefusesNonImages(t *testing.T) {
	svc, _ := site(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`<head><link rel="icon" href="/fake.png"></head>`))
		case "/fake.png":
			_, _ = w.Write([]byte("<script>alert(1)</script>")) // not an image
		case "/favicon.ico":
			_, _ = w.Write(ico)
		}
	}))
	icon, err := svc.Get(context.Background(), "example.org")
	if err != nil || icon.Type != "image/x-icon" {
		t.Fatalf("got %v, %v", icon, err)
	}
}

func TestSVGIsNeverServed(t *testing.T) {
	svc, _ := site(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			_, _ = w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`))
			return
		}
		_, _ = w.Write([]byte(`<head><link rel="icon" href="/i.svg"></head>`))
	}))
	if _, err := svc.Get(context.Background(), "example.org"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestDataURLIcon(t *testing.T) {
	svc, _ := site(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<head><link rel="icon" href="data:image/png;base64,` + base64.StdEncoding.EncodeToString(png) + `"></head>`))
	}))
	icon, err := svc.Get(context.Background(), "example.org")
	if err != nil || icon.Type != "image/png" {
		t.Fatalf("got %v, %v", icon, err)
	}
}

func TestMissesAreCachedAndFetchesShared(t *testing.T) {
	var hits atomic.Int32
	svc, _ := site(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(20 * time.Millisecond)
		http.NotFound(w, r)
	}))
	done := make(chan error, 5)
	for range 5 {
		go func() {
			_, err := svc.Get(context.Background(), "example.org")
			done <- err
		}()
	}
	for range 5 {
		if err := <-done; !errors.Is(err, ErrNotFound) {
			t.Fatalf("want ErrNotFound, got %v", err)
		}
	}
	first := hits.Load() // the page and /favicon.ico
	if first != 2 {
		t.Fatalf("one shared fetch should make 2 requests, made %d", first)
	}
	if !svc.Cached("example.org") {
		t.Fatal("miss not cached")
	}
	_, _ = svc.Get(context.Background(), "example.org")
	if hits.Load() != first {
		t.Fatal("cached miss refetched")
	}
}

func TestOversizedIconRefused(t *testing.T) {
	svc, _ := site(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/favicon.ico" {
			_, _ = w.Write(append(png, make([]byte, maxIconBytes)...))
			return
		}
		http.NotFound(w, r)
	}))
	if _, err := svc.Get(context.Background(), "example.org"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestRedirectToHTTPRefused(t *testing.T) {
	svc, _ := site(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.org/favicon.ico", http.StatusFound)
	}))
	if _, err := svc.Get(context.Background(), "example.org"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestNormalizeHost(t *testing.T) {
	ok := map[string]string{"GitHub.com": "github.com", "mail.google.com.": "mail.google.com", "xn--bcher-kva.example.de": "xn--bcher-kva.example.de"}
	for in, want := range ok {
		if got, err := NormalizeHost(in); err != nil || got != want {
			t.Errorf("%q: got %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "localhost", "intranet", "127.0.0.1", "::1", "[::1]", "10.0.0.1", "printer.local", "nas.lan",
		"router.home", "a..b", "-bad.com", "under_score.com", "host:443", "a/b.com", "evil.com/x", "x.internal", "site.test"} {
		if _, err := NormalizeHost(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestIsPublic(t *testing.T) {
	public := []string{"1.1.1.1", "140.82.112.3", "2606:4700:4700::1111"}
	private := []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
		"224.0.0.1", "255.255.255.255", "::1", "fe80::1", "fc00::1", "fd12::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
		"64:ff9b::a00:1", "2002:a00:1::1", "2001:db8::1", "198.18.0.1", "240.0.0.1"}
	for _, a := range public {
		if !IsPublic(netip.MustParseAddr(a)) {
			t.Errorf("%s should be public", a)
		}
	}
	for _, a := range private {
		if IsPublic(netip.MustParseAddr(a)) {
			t.Errorf("%s should not be public", a)
		}
	}
}

func TestDialerRefusesPrivateAddressesAndOtherPorts(t *testing.T) {
	for _, tc := range []struct{ network, addr string }{
		{"tcp4", "127.0.0.1:443"}, {"tcp4", "169.254.169.254:443"}, {"tcp6", "[::1]:443"}, {"tcp4", "1.1.1.1:80"}, {"udp4", "1.1.1.1:443"},
	} {
		if err := publicOnly(tc.network, tc.addr, nil); err == nil {
			t.Errorf("%s %s allowed", tc.network, tc.addr)
		}
	}
	if err := publicOnly("tcp4", "1.1.1.1:443", nil); err != nil {
		t.Errorf("public address refused: %v", err)
	}
	// The production Service really refuses: a name that resolves to loopback.
	svc := New(Options{TLS: &tls.Config{MinVersion: tls.VersionTLS12}})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, _, err := svc.get(ctx, "https://localhost/", 1024, "*/*"); err == nil {
		t.Fatal("dialled localhost")
	}
}
