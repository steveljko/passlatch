package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/steveljko/passlatch/internal/audit"
	"github.com/steveljko/passlatch/internal/auth"
	"github.com/steveljko/passlatch/internal/config"
	"github.com/steveljko/passlatch/internal/store"
	"github.com/steveljko/passlatch/internal/store/sqlstore"
)

const ceremonyTTL = 3 * time.Minute

func encodeKDF(k *kdfParams) ([]byte, error) { return json.Marshal(k) }

// startRegistration runs the server's half of OPAQUE registration and
// remembers who is registering until finish.
func (s *Server) startRegistration(w http.ResponseWriter, p pendingRegistration, request []byte) {
	if p.userID == "" {
		p.userID = sqlstore.NewID()
	}
	resp, err := s.opaque.RegistrationResponse(request, p.userID)
	if err != nil {
		errBadRequest(w, "invalid registrationRequest")
		return
	}
	id, err := s.regs.Put(p, ceremonyTTL)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "busy", "too many pending registrations")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"registrationId": id, "registrationResponse": resp})
}

type registerStartReq struct {
	Email               string `json:"email"`
	RegistrationRequest []byte `json:"registrationRequest"`
	InviteToken         string `json:"inviteToken,omitempty"`
}

func (s *Server) handleRegisterStart(w http.ResponseWriter, r *http.Request) {
	var req registerStartReq
	if !decode(w, r, &req) {
		return
	}
	if s.state.Mode() != config.ModeMulti || s.state.Policy() == config.SignupClosed {
		writeError(w, http.StatusForbidden, "signup_closed", "sign-up is closed on this server")
		return
	}
	email, ok := normalizeEmail(req.Email)
	if !ok {
		errBadRequest(w, "invalid email address")
		return
	}
	if !s.allow(w, "register:acct:"+email) {
		return
	}
	p := pendingRegistration{purpose: regSignup, email: email}
	if req.InviteToken != "" || s.state.Policy() == config.SignupInvite {
		inv, err := s.store.GetInviteByTokenHash(r.Context(), auth.HashToken(req.InviteToken))
		if err != nil || inv.UsedAt != nil || time.Now().After(inv.ExpiresAt) || inv.Email != email {
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				s.internalError(w, r, err)
				return
			}
			s.limiter.Fail("register:ip:" + s.clientIP(r))
			writeError(w, http.StatusForbidden, "invite_invalid", "invite is invalid, expired or for another address")
			return
		}
		p.inviteID = inv.ID
	}
	// Whether the email is already registered is only revealed at finish,
	// so start answers the same for every address.
	s.startRegistration(w, p, req.RegistrationRequest)
}

type registerFinishReq struct {
	RegistrationID     string `json:"registrationId"`
	RegistrationRecord []byte `json:"registrationRecord"`
	keyMaterial
}

func (s *Server) handleRegisterFinish(w http.ResponseWriter, r *http.Request) {
	var req registerFinishReq
	if !decode(w, r, &req) {
		return
	}
	if err := req.validate(true); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	p, ok := s.regs.Take(req.RegistrationID)
	if !ok || p.purpose != regSignup {
		writeError(w, http.StatusBadRequest, "registration_expired", "registration expired, start again")
		return
	}
	if s.state.Mode() != config.ModeMulti || s.state.Policy() == config.SignupClosed {
		writeError(w, http.StatusForbidden, "signup_closed", "sign-up is closed on this server")
		return
	}
	if err := s.opaque.ValidateRecord(req.RegistrationRecord); err != nil {
		errBadRequest(w, "invalid registrationRecord")
		return
	}
	kdf, _ := encodeKDF(req.KDFParams)
	u := &store.User{
		ID: p.userID, Email: p.email, Role: store.RoleUser, Status: store.StatusActive,
		OpaqueRecord: req.RegistrationRecord, KDFParams: kdf, WrappedVaultKey: req.WrappedVaultKey,
		PublicKey: req.PublicKey, WrappedPrivateKey: req.WrappedPrivateKey,
	}
	switch err := s.store.CreateUser(r.Context(), u, p.inviteID); {
	case errors.Is(err, store.ErrExists):
		writeError(w, http.StatusConflict, "registration_failed", "registration could not be completed")
		return
	case err != nil:
		s.storeError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), audit.Event{UserID: u.ID, Action: audit.UserRegistered, IP: s.clientIP(r)})
	writeJSON(w, http.StatusCreated, map[string]any{"user": userOf(u)})
}

type loginStartReq struct {
	Email string `json:"email"`
	KE1   []byte `json:"ke1"`
}

// handleLoginStart answers known and unknown accounts the same way: an
// unknown or disabled account gets a KE2 built from a fake record.
func (s *Server) handleLoginStart(w http.ResponseWriter, r *http.Request) {
	var req loginStartReq
	if !decode(w, r, &req) {
		return
	}
	email, ok := normalizeEmail(req.Email)
	if !ok {
		errBadRequest(w, "invalid email address")
		return
	}
	acctNet, acct := s.loginKeys(r, email)
	if !s.allow(w, acctNet) || !s.allowLimiter(w, s.accounts, acct) {
		return
	}
	var record []byte
	var userID string
	u, err := s.store.GetUserByEmail(r.Context(), email)
	switch {
	case err == nil && u.Status == store.StatusActive:
		record, userID = u.OpaqueRecord, u.ID
	case err == nil, errors.Is(err, store.ErrNotFound):
	default:
		s.internalError(w, r, err)
		return
	}
	ke2, st, err := s.opaque.LoginStart(req.KE1, record, userID, email)
	if err != nil {
		if errors.Is(err, auth.ErrOPAQUE) {
			errBadRequest(w, "invalid ke1")
			return
		}
		s.internalError(w, r, err)
		return
	}
	id, err := s.logins.Put(pendingLogin{userID: userID, email: email, state: st}, ceremonyTTL)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "busy", "too many pending sign-ins")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"loginId": id, "ke2": ke2})
}

type loginFinishReq struct {
	LoginID    string `json:"loginId"`
	KE3        []byte `json:"ke3"`
	DeviceID   string `json:"deviceId,omitempty"`
	DeviceName string `json:"deviceName,omitempty"`
}

type sessionResponse struct {
	User            userJSON  `json:"user"`
	SessionID       string    `json:"sessionId"`
	DeviceID        string    `json:"deviceId"`
	CSRFToken       string    `json:"csrfToken"`
	ExpiresAt       time.Time `json:"expiresAt"`
	AuthenticatedAt time.Time `json:"authenticatedAt"`
	MFARequired     bool      `json:"mfaRequired"`
	MFAMethods      []string  `json:"mfaMethods,omitempty"` // when mfaRequired: "passkey", "totp"
	// Token is the session token, only for the browser extension, which
	// sends it as a bearer token. Everyone else gets a cookie.
	Token string       `json:"token,omitempty"`
	Keys  *keyMaterial `json:"keys,omitempty"`
}

func (s *Server) sessionResponse(u *store.User, x *store.Session, withKeys bool) sessionResponse {
	resp := sessionResponse{
		User: userOf(u), SessionID: x.ID, DeviceID: x.DeviceID, CSRFToken: s.sessions.CSRFToken(x.ID),
		ExpiresAt: x.ExpiresAt, AuthenticatedAt: x.AuthenticatedAt, MFARequired: x.MFAPending,
	}
	if withKeys && !x.MFAPending {
		resp.Keys = keysOf(u)
	}
	return resp
}

func (s *Server) handleLoginFinish(w http.ResponseWriter, r *http.Request) {
	var req loginFinishReq
	if !decode(w, r, &req) {
		return
	}
	p, ok := s.logins.Take(req.LoginID)
	if !ok {
		writeError(w, http.StatusUnauthorized, "login_failed", "sign-in failed")
		return
	}
	ip := s.clientIP(r)
	ipKey := "login:ip:" + ip
	acctNet, acct := s.loginKeys(r, p.email)
	if err := s.opaque.LoginFinish(req.KE3, p.state); err != nil || p.userID == "" {
		s.limiter.Fail(ipKey)
		s.limiter.Fail(acctNet)
		s.accounts.Fail(acct)
		if p.userID != "" {
			s.audit.Record(r.Context(), audit.Event{UserID: p.userID, Action: audit.LoginFailed, IP: ip})
		}
		writeError(w, http.StatusUnauthorized, "login_failed", "sign-in failed")
		return
	}
	u, err := s.store.GetUserByID(r.Context(), p.userID)
	if err != nil || u.Status != store.StatusActive {
		writeError(w, http.StatusUnauthorized, "login_failed", "sign-in failed")
		return
	}
	s.limiter.Succeed(ipKey)
	s.limiter.Succeed(acctNet)
	s.accounts.Succeed(acct)
	ctx := r.Context()

	// Re-authentication from a signed-in session refreshes that session
	// instead of creating another one.
	if c, err := r.Cookie(auth.CookieName); err == nil {
		if x, err := s.sessions.Lookup(ctx, c.Value); err == nil && x.UserID == u.ID && !x.MFAPending {
			now := time.Now().UTC().Truncate(time.Microsecond)
			if err := s.store.MarkSessionAuthenticated(ctx, x.ID, now); err != nil {
				s.internalError(w, r, err)
				return
			}
			x.AuthenticatedAt = now
			s.audit.Record(ctx, audit.Event{UserID: u.ID, Action: audit.LoginSucceeded, IP: ip})
			info(r).userID = u.ID
			writeJSON(w, http.StatusOK, s.sessionResponse(u, x, true))
			return
		}
	}

	dev, err := s.signInDevice(r, u, req.DeviceID, req.DeviceName)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	methods, err := s.mfaMethods(ctx, u.ID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	x, token, err := s.sessions.Create(ctx, u.ID, dev.ID, len(methods) > 0, extensionClient(r), ip, r.UserAgent())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	resp := s.sessionResponse(u, x, true)
	s.handOver(w, r, token, x, &resp)
	s.audit.Record(ctx, audit.Event{UserID: u.ID, Action: audit.LoginSucceeded, IP: ip})
	info(r).userID = u.ID
	if x.MFAPending {
		resp.MFAMethods = methods
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, p *principal) {
	if err := s.store.DeleteSession(r.Context(), p.User.ID, p.Session.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		s.internalError(w, r, err)
		return
	}
	http.SetCookie(w, auth.ClearCookie())
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, Action: audit.Logout, IP: s.clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

// handOver gives a new session token to the client: in the response body
// for the browser extension, in the cookie for everyone else.
// signInDevice records the device a sign-in comes from. An empty name keeps
// a known device's name; new devices get a default.
func (s *Server) signInDevice(r *http.Request, u *store.User, id, name string) (*store.Device, error) {
	name = strings.TrimSpace(name)
	if utf8.RuneCountInString(name) > 100 {
		name = string([]rune(name)[:100])
	}
	dev := &store.Device{ID: id, UserID: u.ID, Name: name}
	created, err := s.store.UpsertDevice(r.Context(), dev)
	if err != nil {
		return nil, err
	}
	if created {
		s.audit.Record(r.Context(), audit.Event{UserID: u.ID, Action: audit.NewDevice, IP: s.clientIP(r)})
	}
	return dev, nil
}

func (s *Server) handOver(w http.ResponseWriter, r *http.Request, token string, x *store.Session, resp *sessionResponse) {
	if extensionClient(r) {
		resp.Token = token
		return
	}
	http.SetCookie(w, s.sessions.Cookie(token, x))
}
