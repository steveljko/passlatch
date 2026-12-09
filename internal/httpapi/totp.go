package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/steveljko/passlatch/internal/audit"
	"github.com/steveljko/passlatch/internal/auth"
	"github.com/steveljko/passlatch/internal/store"
)

// totpOrNotFound answers 404 when authenticator apps are not configured.
func (s *Server) totpOrNotFound(w http.ResponseWriter) bool {
	if s.totp == nil {
		writeError(w, http.StatusNotFound, "not_found", "not found")
		return false
	}
	return true
}

// mfaMethods lists the second factors a user has set up.
func (s *Server) mfaMethods(ctx context.Context, userID string) ([]string, error) {
	out := []string{}
	creds, err := s.store.ListWebAuthnCredentials(ctx, userID)
	if err != nil {
		return nil, err
	}
	// A passkey allowed to sign in on its own replaces the master password;
	// it is not asked for after it. Only second-factor passkeys count.
	for i := range creds {
		if !canSignIn(&creds[i]) {
			out = append(out, "passkey")
			break
		}
	}
	if s.totp != nil {
		if _, err := s.store.GetTOTP(ctx, userID); err == nil {
			out = append(out, "totp")
		} else if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
	}
	return out, nil
}

type totpSetupResp struct {
	SetupToken string `json:"setupToken"`
	Secret     string `json:"secret"`
	URI        string `json:"uri"`
}

func (s *Server) handleTOTPSetup(w http.ResponseWriter, _ *http.Request, p *principal) {
	if !s.totpOrNotFound(w) {
		return
	}
	secret := s.totp.NewSecret()
	writeJSON(w, http.StatusOK, totpSetupResp{
		SetupToken: s.totp.SetupToken(p.User.ID, p.Session.ID, secret),
		Secret:     auth.Encode(secret),
		URI:        auth.URI("passlatch", p.User.Email, secret),
	})
}

type totpEnableReq struct {
	SetupToken string `json:"setupToken"`
	Code       string `json:"code"`
}

func (s *Server) handleTOTPEnable(w http.ResponseWriter, r *http.Request, p *principal) {
	if !s.totpOrNotFound(w) {
		return
	}
	var req totpEnableReq
	if !decode(w, r, &req) {
		return
	}
	failKey := "mfa:user:" + p.User.ID
	if !s.allow(w, failKey) {
		return
	}
	secret, err := s.totp.OpenSetupToken(p.User.ID, p.Session.ID, req.SetupToken)
	if err != nil {
		writeError(w, http.StatusBadRequest, "setup_expired", "setup expired, start again")
		return
	}
	step, err := s.totp.Verify(secret, cleanCode(req.Code))
	if err != nil {
		s.limiter.Fail(failKey)
		// 400, not 401: the session is fine, only the code is wrong.
		writeError(w, http.StatusBadRequest, "totp_invalid", "that code is not right")
		return
	}
	s.limiter.Succeed(failKey)
	if err := s.store.SetTOTP(r.Context(), &store.TOTP{UserID: p.User.ID, Secret: s.totp.Seal(p.User.ID, secret), LastStep: step}); err != nil {
		s.internalError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, Action: audit.TOTPAdded, IP: s.clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTOTPDisable(w http.ResponseWriter, r *http.Request, p *principal) {
	if !s.totpOrNotFound(w) {
		return
	}
	if _, err := s.store.GetTOTP(r.Context(), p.User.ID); err != nil {
		s.storeError(w, r, err)
		return
	}
	if err := s.store.DeleteTOTP(r.Context(), p.User.ID); err != nil {
		s.internalError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, Action: audit.TOTPRemoved, IP: s.clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

type totpLoginReq struct {
	Code string `json:"code"`
}

// handleTOTPLogin completes the second factor of an MFA-pending session.
func (s *Server) handleTOTPLogin(w http.ResponseWriter, r *http.Request, p *principal) {
	if !s.totpOrNotFound(w) {
		return
	}
	var req totpLoginReq
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	ip := s.clientIP(r)
	failKey := "mfa:user:" + p.User.ID
	if !s.allow(w, failKey) {
		return
	}
	fail := func() {
		s.limiter.Fail(failKey)
		s.audit.Record(ctx, audit.Event{UserID: p.User.ID, Action: audit.MFAFailed, IP: ip})
		writeError(w, http.StatusUnauthorized, "mfa_failed", "that code is not right")
	}
	rec, err := s.store.GetTOTP(ctx, p.User.ID)
	if errors.Is(err, store.ErrNotFound) {
		fail()
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	secret, err := s.totp.Open(p.User.ID, rec.Secret)
	if err != nil {
		s.log.Error("cannot decrypt authenticator secret; was the cookie key changed?", "user_id", p.User.ID)
		writeError(w, http.StatusServiceUnavailable, "totp_unavailable", "authenticator codes cannot be checked on this server; use a passkey or ask an admin")
		return
	}
	step, err := s.totp.Verify(secret, cleanCode(req.Code))
	if err != nil {
		fail()
		return
	}
	if err := s.store.UseTOTPStep(ctx, p.User.ID, step); err != nil {
		if errors.Is(err, store.ErrExists) { // the same code again
			fail()
			return
		}
		s.internalError(w, r, err)
		return
	}
	s.limiter.Succeed(failKey)
	x := p.Session
	resp := s.sessionResponse(p.User, x, true)
	if x.MFAPending {
		token, err := s.sessions.Promote(ctx, x, extensionClient(r))
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				errUnauthorized(w)
				return
			}
			s.internalError(w, r, err)
			return
		}
		resp = s.sessionResponse(p.User, x, true)
		s.handOver(w, r, token, x, &resp)
		s.audit.Record(ctx, audit.Event{UserID: p.User.ID, Action: audit.MFASucceeded, IP: ip})
	}
	writeJSON(w, http.StatusOK, resp)
}

// cleanCode drops the spaces people type or paste ("123 456").
func cleanCode(c string) string {
	return strings.ReplaceAll(strings.TrimSpace(c), " ", "")
}
