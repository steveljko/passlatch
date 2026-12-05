package httpapi

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/steveljko/passlatch/internal/icons"
)

// SetIcons replaces the icon source (tests).
func (s *Server) SetIcons(src IconSource) { s.icons = src }

// handleIcon serves a website icon fetched by the server, so browsers never
// contact the sites in a vault. The host is not logged (the request log
// records the route pattern only).
func (s *Server) handleIcon(w http.ResponseWriter, r *http.Request, p *principal) {
	if s.icons == nil {
		errNotFound(w)
		return
	}
	host, err := icons.NormalizeHost(r.PathValue("host"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_host", "not a public host name")
		return
	}
	if !s.icons.Cached(host) {
		if ok, wait := s.iconFetches.Allow("icons:user:" + p.User.ID); !ok {
			w.Header().Set("Retry-After", itoa(int(wait.Seconds())+1))
			writeError(w, http.StatusTooManyRequests, "rate_limited", "too many icon requests, try again later")
			return
		}
	}
	icon, err := s.icons.Get(r.Context(), host)
	if errors.Is(err, icons.ErrNotFound) {
		errNotFound(w)
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "unavailable", "icon fetch failed")
		return
	}
	h := w.Header()
	h.Set("Content-Type", icon.Type)
	h.Set("Content-Length", strconv.Itoa(len(icon.Data)))
	h.Set("Cache-Control", "private, max-age=86400")
	h.Set("X-Content-Type-Options", "nosniff")
	// The bytes come from another site: never let them run as a document.
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(icon.Data)
	}
}
