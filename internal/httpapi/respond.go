package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"

	"github.com/steveljko/passlatch/internal/store"
)

// apiError is the body of every error response.
type apiError struct {
	Error errorBody `json:"error"`
}

type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	// CurrentVersion is set on version conflicts.
	CurrentVersion *int64 `json:"currentVersion,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, apiError{Error: errorBody{Code: code, Message: msg}})
}

// Common errors.
func errBadRequest(w http.ResponseWriter, msg string) {
	writeError(w, http.StatusBadRequest, "bad_request", msg)
}

func errNotFound(w http.ResponseWriter) {
	writeError(w, http.StatusNotFound, "not_found", "not found")
}

func errUnauthorized(w http.ResponseWriter) {
	writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
}

func errForbidden(w http.ResponseWriter, msg string) {
	writeError(w, http.StatusForbidden, "forbidden", msg)
}

// storeError maps store errors to responses. Unknown errors are logged by
// the caller through the returned bool.
func (s *Server) storeError(w http.ResponseWriter, r *http.Request, err error) {
	var vc *store.VersionConflictError
	switch {
	case errors.As(err, &vc):
		cur := vc.Current
		writeJSON(w, http.StatusConflict, apiError{Error: errorBody{
			Code: "version_conflict", Message: "the item changed since the version you edited", CurrentVersion: &cur,
		}})
	case errors.Is(err, store.ErrNotFound):
		errNotFound(w)
	case errors.Is(err, store.ErrForbidden):
		errForbidden(w, "insufficient permission")
	case errors.Is(err, store.ErrExists):
		writeError(w, http.StatusConflict, "exists", "already exists")
	case errors.Is(err, store.ErrLimit):
		writeError(w, http.StatusUnprocessableEntity, "limit_reached", "item limit reached")
	case errors.Is(err, store.ErrInvalid):
		errBadRequest(w, "invalid request")
	case errors.Is(err, store.ErrInviteInvalid):
		writeError(w, http.StatusForbidden, "invite_invalid", "invite is invalid, expired or already used")
	default:
		s.internalError(w, r, err)
	}
}

func (s *Server) internalError(w http.ResponseWriter, r *http.Request, err error) {
	s.log.ErrorContext(r.Context(), "request failed", "route", r.Pattern, "error", err)
	writeError(w, http.StatusInternalServerError, "internal", "internal server error")
}

// decode reads a JSON body strictly: correct content type, known fields
// only, a single value.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
		return false
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "too_large", "request body too large")
			return false
		}
		errBadRequest(w, "invalid JSON body")
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		errBadRequest(w, "invalid JSON body")
		return false
	}
	return true
}

func parseVersion(s string) (int64, bool) {
	v, err := strconv.ParseInt(s, 10, 64)
	return v, err == nil && v > 0
}
