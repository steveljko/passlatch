package httpapi

import (
	"errors"
	"net/http"
	"time"

	"github.com/steveljko/passlatch/internal/audit"
	"github.com/steveljko/passlatch/internal/config"
	"github.com/steveljko/passlatch/internal/store"
)

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Ready(r.Context()); err != nil {
		s.log.Warn("not ready", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

type serverInfo struct {
	Mode             string         `json:"mode"`
	SignupPolicy     string         `json:"signupPolicy"`
	Version          string         `json:"version"`
	MinClientVersion string         `json:"minClientVersion"`
	PublicURL        string         `json:"publicUrl,omitempty"`
	Features         map[string]any `json:"features"`
	Limits           map[string]int `json:"limits"`
	OPAQUE           map[string]any `json:"opaque"`
}

func (s *Server) handleServerInfo(w http.ResponseWriter, _ *http.Request) {
	multi := s.state.Mode() == config.ModeMulti
	wa := s.state.WebAuthn() != nil
	info := serverInfo{
		Mode:             s.state.Mode(),
		SignupPolicy:     s.state.Policy(),
		Version:          s.version,
		MinClientVersion: MinClientVersion,
		Features: map[string]any{
			"sharing":       multi,
			"admin":         multi,
			"invites":       multi,
			"signup":        multi && s.state.Policy() != config.SignupClosed,
			"webauthn":      wa,
			"passkeyUnlock": wa,
			"totp":          s.totp != nil,
			"icons":         s.icons != nil,
		},
		Limits: map[string]int{
			"maxItemSize":     s.cfg.MaxItemSize,
			"maxItemsPerUser": s.cfg.MaxItemsPerUser,
			"maxBatchItems":   s.cfg.MaxBatchItems,
		},
		OPAQUE: map[string]any{
			"suite":           "ristretto255-SHA512",
			"serverPublicKey": s.opaque.ServerPublicKey(),
			"clientIdentity":  "email",
			"serverIdentity":  "none",
		},
	}
	if u := s.state.PublicURL(); u != nil {
		info.PublicURL = u.String()
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	need, err := s.setup.NeedsSetup(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	resp := map[string]any{"needsSetup": need}
	if need {
		resp["modeFixed"] = s.cfg.Mode
		resp["publicUrlFixed"] = s.cfg.PublicURL != nil
	}
	writeJSON(w, http.StatusOK, resp)
}

// setupGuard verifies the server is still in setup state and the token is
// right. Wrong tokens count as failures for the caller's IP.
func (s *Server) setupGuard(w http.ResponseWriter, r *http.Request, token string) bool {
	need, err := s.setup.NeedsSetup(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return false
	}
	if !need {
		errNotFound(w)
		return false
	}
	key := "setup:fail:" + s.clientIP(r)
	if !s.allow(w, key) {
		return false
	}
	if !s.setup.Verify(r.Context(), token) {
		s.limiter.Fail(key)
		writeError(w, http.StatusForbidden, "invalid_setup_token", "invalid setup token")
		return false
	}
	return true
}

type setupStartReq struct {
	SetupToken          string `json:"setupToken"`
	Email               string `json:"email"`
	RegistrationRequest []byte `json:"registrationRequest"`
}

func (s *Server) handleSetupStart(w http.ResponseWriter, r *http.Request) {
	var req setupStartReq
	if !decode(w, r, &req) || !s.setupGuard(w, r, req.SetupToken) {
		return
	}
	email, ok := normalizeEmail(req.Email)
	if !ok {
		errBadRequest(w, "invalid email address")
		return
	}
	s.startRegistration(w, pendingRegistration{purpose: regSetup, email: email}, req.RegistrationRequest)
}

type setupFinishReq struct {
	SetupToken         string `json:"setupToken"`
	RegistrationID     string `json:"registrationId"`
	Mode               string `json:"mode"`
	PublicURL          string `json:"publicUrl"`
	SignupPolicy       string `json:"signupPolicy"`
	RegistrationRecord []byte `json:"registrationRecord"`
	keyMaterial
}

func (s *Server) handleSetupFinish(w http.ResponseWriter, r *http.Request) {
	var req setupFinishReq
	if !decode(w, r, &req) || !s.setupGuard(w, r, req.SetupToken) {
		return
	}
	mode := req.Mode
	if s.cfg.Mode != "" {
		if mode != "" && mode != s.cfg.Mode {
			errBadRequest(w, "mode is fixed to "+s.cfg.Mode+" by PASSLATCH_MODE")
			return
		}
		mode = s.cfg.Mode
	}
	if mode != config.ModeSingle && mode != config.ModeMulti {
		errBadRequest(w, "mode must be single or multi")
		return
	}
	settings := map[string]string{store.SettingMode: mode}
	if s.cfg.PublicURL == nil {
		u, err := config.ParsePublicURL(req.PublicURL)
		if err != nil {
			errBadRequest(w, "publicUrl "+err.Error())
			return
		}
		settings[store.SettingPublicURL] = u.String()
	} else if req.PublicURL != "" {
		if u, err := config.ParsePublicURL(req.PublicURL); err != nil || u.String() != s.cfg.PublicURL.String() {
			errBadRequest(w, "publicUrl is fixed by PASSLATCH_PUBLIC_URL")
			return
		}
	}
	policy := config.SignupClosed
	if mode == config.ModeMulti {
		policy = req.SignupPolicy
		if policy == "" {
			policy = config.SignupInvite
		}
		if !config.ValidSignupPolicy(policy) {
			errBadRequest(w, "signupPolicy must be open, invite or closed")
			return
		}
	}
	settings[store.SettingSignupPolicy] = policy
	if err := req.validate(true); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	pending, ok := s.regs.Take(req.RegistrationID)
	if !ok || pending.purpose != regSetup {
		writeError(w, http.StatusBadRequest, "registration_expired", "registration expired, start again")
		return
	}
	if err := s.opaque.ValidateRecord(req.RegistrationRecord); err != nil {
		errBadRequest(w, "invalid registrationRecord")
		return
	}
	kdf, err := encodeKDF(req.KDFParams)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	admin := &store.User{
		ID: pending.userID, Email: pending.email, Role: store.RoleAdmin, Status: store.StatusActive,
		OpaqueRecord: req.RegistrationRecord, KDFParams: kdf, WrappedVaultKey: req.WrappedVaultKey,
		PublicKey: req.PublicKey, WrappedPrivateKey: req.WrappedPrivateKey,
	}
	if err := s.store.CompleteSetup(r.Context(), settings, admin); err != nil {
		if errors.Is(err, store.ErrExists) {
			errNotFound(w)
			return
		}
		s.internalError(w, r, err)
		return
	}
	s.setup.MarkComplete()
	if err := s.LoadState(r.Context()); err != nil {
		s.internalError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), audit.Event{UserID: admin.ID, Action: audit.SetupCompleted, IP: s.clientIP(r)})
	s.log.Info("setup completed", "mode", mode, "user_id", admin.ID)
	writeJSON(w, http.StatusCreated, map[string]any{"user": userOf(admin), "mode": mode, "signupPolicy": policy,
		"completedAt": time.Now().UTC()})
}
