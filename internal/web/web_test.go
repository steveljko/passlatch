package web

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSPA(t *testing.T) {
	dir := t.TempDir()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>app</html>"), 0o600))
	must(os.MkdirAll(filepath.Join(dir, "assets"), 0o700))
	must(os.WriteFile(filepath.Join(dir, "assets", "app-abc.js"), []byte("console.log(1)"), 0o600))
	h, present, err := Handler(dir)
	must(err)
	if !present {
		t.Fatal("index.html not detected")
	}
	cases := []struct {
		path, want string
		status     int
		cache      string
	}{
		{"/", "app", 200, "no-cache"},
		{"/vault/items/123", "app", 200, "no-cache"},
		{"/assets/app-abc.js", "console.log", 200, "immutable"},
		{"/assets/missing.js", "404", 404, ""},
		{"/../../etc/passwd", "app", 200, "no-cache"},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, c.path, nil))
		if rec.Code != c.status || !strings.Contains(rec.Body.String(), c.want) {
			t.Errorf("%s: %d %q", c.path, rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Header().Get("Cache-Control"), c.cache) {
			t.Errorf("%s: cache %q", c.path, rec.Header().Get("Cache-Control"))
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatal(rec.Code)
	}
}

func TestMissingFrontEnd(t *testing.T) {
	h, present, err := Handler(t.TempDir())
	if err != nil || present {
		t.Fatal(present, err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != 404 {
		t.Fatal(rec.Code)
	}
}
