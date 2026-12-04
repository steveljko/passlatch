// Package web serves the built front end, either from a directory or from
// the copy embedded in the binary, with a single-page-app fallback.
package web

import (
	"embed"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strings"
)

// The front-end build is copied into dist before `go build` to embed it.
//
//go:embed all:dist
var embedded embed.FS

// Handler returns a handler for the front end. present is false when no
// index.html was found, in which case every request gets a 404.
func Handler(webDir string) (h http.Handler, present bool, err error) {
	var fsys fs.FS
	if webDir != "" {
		fi, err := os.Stat(webDir)
		if err != nil {
			return nil, false, err
		}
		if !fi.IsDir() {
			return nil, false, errors.New(webDir + " is not a directory")
		}
		fsys = os.DirFS(webDir)
	} else {
		fsys, err = fs.Sub(embedded, "dist")
		if err != nil {
			return nil, false, err
		}
	}
	if _, err := fs.Stat(fsys, "index.html"); err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "front end not installed", http.StatusNotFound)
		}), false, nil
	}
	return &spa{fsys: fsys, files: http.FileServerFS(fsys)}, true, nil
}

type spa struct {
	fsys  fs.FS
	files http.Handler
}

func (s *spa) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" || name == "index.html" {
		s.index(w, r)
		return
	}
	fi, err := fs.Stat(s.fsys, name)
	switch {
	case err == nil && !fi.IsDir():
		if isImmutable(name) {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		s.files.ServeHTTP(w, r)
	case path.Ext(name) != "":
		// A missing asset is a real 404, not the app shell.
		http.NotFound(w, r)
	default:
		s.index(w, r)
	}
}

func (s *spa) index(w http.ResponseWriter, r *http.Request) {
	b, err := fs.ReadFile(s.fsys, "index.html")
	if err != nil {
		http.Error(w, "front end not installed", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(b)
}

// isImmutable matches content-hashed build output (Vite and SvelteKit).
func isImmutable(name string) bool {
	return strings.HasPrefix(name, "assets/") || strings.HasPrefix(name, "_app/immutable/")
}
