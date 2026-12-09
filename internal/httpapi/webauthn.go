package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/steveljko/passlatch/internal/audit"
	"github.com/steveljko/passlatch/internal/store"
)

// newWebAuthn configures the relying party from the public URL.
func newWebAuthn(u *url.URL) (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{
		RPID:          u.Hostname(),
		RPDisplayName: "passlatch",
		RPOrigins:     []string{u.Scheme + "://" + u.Host},
	})
}

// waUser adapts a user and their stored credentials to the library.
type waUser struct {
	u     *store.User
	creds []webauthn.Credential
}

func (w *waUser) WebAuthnID() []byte                         { return []byte(w.u.ID) }
func (w *waUser) WebAuthnName() string                       { return w.u.Email }
func (w *waUser) WebAuthnDisplayName() string                { return w.u.Email }
func (w *waUser) WebAuthnCredentials() []webauthn.Credential { return w.creds }

func (s *Server) loadWAUser(r *http.Request, u *store.User) (*waUser, []store.WebAuthnCredential, error) {
	stored, err := s.store.ListWebAuthnCredentials(r.Context(), u.ID)
	if err != nil {
		return nil, nil, err
	}
	wu := &waUser{u: u}
	for _, c := range stored {
		var cred webauthn.Credential
		if err := json.Unmarshal(c.Record, &cred); err != nil {
			return nil, nil, err
		}
		wu.creds = append(wu.creds, cred)
	}
	return wu, stored, nil
}

func (s *Server) webauthnOrUnavailable(w http.ResponseWriter) *webauthn.WebAuthn {
	wa := s.state.WebAuthn()
	if wa == nil {
		writeError(w, http.StatusServiceUnavailable, "webauthn_unavailable", "passkeys need PASSLATCH_PUBLIC_URL to be set")
	}
	return wa
}

func (s *Server) handleWebAuthnRegisterOptions(w http.ResponseWriter, r *http.Request, p *principal) {
	wa := s.webauthnOrUnavailable(w)
	if wa == nil {
		return
	}
	wu, _, err := s.loadWAUser(r, p.User)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	if len(wu.creds) >= 20 {
		writeError(w, http.StatusUnprocessableEntity, "limit_reached", "at most 20 passkeys per account")
		return
	}
	creation, data, err := wa.BeginRegistration(wu,
		webauthn.WithExclusions(webauthn.Credentials(wu.creds).CredentialDescriptors()),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementPreferred,
			UserVerification: protocol.VerificationPreferred,
		}),
	)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	id, err := s.ceremony.Put(pendingCeremony{kind: ceremonyRegister, userID: p.User.ID, sessionID: p.Session.ID, data: data}, ceremonyTTL)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "busy", "too many pending ceremonies")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ceremonyId": id, "options": creation})
}

type waRegisterFinishReq struct {
	CeremonyID    string          `json:"ceremonyId"`
	Name          string          `json:"name"`
	Credential    json.RawMessage `json:"credential"`
	PRFWrappedKey []byte          `json:"prfWrappedKey"`
	// PRFWrappedSecretKey: every passkey signs in on its own, so it carries
	// the Secret Key too (wrapped by the client with its PRF output).
	PRFWrappedSecretKey []byte `json:"prfWrappedSecretKey"`
}

func (s *Server) handleWebAuthnRegisterFinish(w http.ResponseWriter, r *http.Request, p *principal) {
	var req waRegisterFinishReq
	if !decode(w, r, &req) {
		return
	}
	wa := s.webauthnOrUnavailable(w)
	if wa == nil {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Passkey"
	}
	if utf8.RuneCountInString(name) > 64 {
		errBadRequest(w, "name is too long")
		return
	}
	// A passkey without PRF cannot unlock the vault, so it is not accepted.
	if err := sized("prfWrappedKey", req.PRFWrappedKey, 16, 1024); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if err := sized("prfWrappedSecretKey", req.PRFWrappedSecretKey, 16, 1024); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	c, ok := s.ceremony.Take(req.CeremonyID)
	if !ok || c.kind != ceremonyRegister || c.userID != p.User.ID || c.sessionID != p.Session.ID {
		writeError(w, http.StatusBadRequest, "ceremony_expired", "passkey registration expired, start again")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(req.Credential)
	if err != nil {
		errBadRequest(w, "invalid credential")
		return
	}
	wu, _, err := s.loadWAUser(r, p.User)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	cred, err := wa.CreateCredential(wu, *c.data, parsed)
	if err != nil {
		errBadRequest(w, "passkey verification failed")
		return
	}
	record, err := json.Marshal(cred)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	sc := &store.WebAuthnCredential{
		UserID: p.User.ID, CredentialID: cred.ID, PublicKey: cred.PublicKey, SignCount: cred.Authenticator.SignCount,
		Transports: transports, Record: record, PRFWrappedKey: req.PRFWrappedKey,
		PRFWrappedSecretKey: req.PRFWrappedSecretKey, Name: name,
	}
	if err := s.store.AddWebAuthnCredential(r.Context(), sc); err != nil {
		s.storeError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, Action: audit.PasskeyAdded, IP: s.clientIP(r)})
	writeJSON(w, http.StatusCreated, credJSONOf(sc))
}

func (s *Server) handleWebAuthnLoginOptions(w http.ResponseWriter, r *http.Request, p *principal) {
	wa := s.webauthnOrUnavailable(w)
	if wa == nil {
		return
	}
	wu, _, err := s.loadWAUser(r, p.User)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	if len(wu.creds) == 0 {
		writeError(w, http.StatusBadRequest, "no_passkeys", "no passkeys registered")
		return
	}
	// Required: this marks the session as freshly signed in, which unlocks
	// password changes and account deletion, so a touch alone is not enough.
	assertion, data, err := wa.BeginLogin(wu, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	id, err := s.ceremony.Put(pendingCeremony{kind: ceremonyLogin, userID: p.User.ID, sessionID: p.Session.ID, data: data}, ceremonyTTL)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "busy", "too many pending ceremonies")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ceremonyId": id, "options": assertion})
}

type waLoginFinishReq struct {
	CeremonyID string          `json:"ceremonyId"`
	Credential json.RawMessage `json:"credential"`
}

// handleWebAuthnLoginFinish completes the second factor of an MFA-pending
// session, or unlocks an already signed-in session with a passkey.
func (s *Server) handleWebAuthnLoginFinish(w http.ResponseWriter, r *http.Request, p *principal) {
	var req waLoginFinishReq
	if !decode(w, r, &req) {
		return
	}
	wa := s.webauthnOrUnavailable(w)
	if wa == nil {
		return
	}
	failKey := "mfa:user:" + p.User.ID
	if !s.allow(w, failKey) {
		return
	}
	c, ok := s.ceremony.Take(req.CeremonyID)
	if !ok || c.kind != ceremonyLogin || c.userID != p.User.ID || c.sessionID != p.Session.ID {
		writeError(w, http.StatusBadRequest, "ceremony_expired", "passkey sign-in expired, start again")
		return
	}
	ip := s.clientIP(r)
	fail := func() {
		s.limiter.Fail(failKey)
		s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, Action: audit.MFAFailed, IP: ip})
		writeError(w, http.StatusUnauthorized, "mfa_failed", "passkey verification failed")
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(req.Credential)
	if err != nil {
		fail()
		return
	}
	wu, stored, err := s.loadWAUser(r, p.User)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	cred, err := wa.ValidateLogin(wu, *c.data, parsed)
	if err != nil || !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		fail()
		return
	}
	var used *store.WebAuthnCredential
	for i := range stored {
		if bytes.Equal(stored[i].CredentialID, cred.ID) {
			used = &stored[i]
			break
		}
	}
	if used == nil {
		fail()
		return
	}
	if cred.Authenticator.CloneWarning {
		s.log.Warn("passkey sign counter went backwards; possible cloned authenticator", "user_id", p.User.ID, "credential", used.ID)
	}
	record, err := json.Marshal(cred)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	ctx := r.Context()
	if err := s.store.UpdateWebAuthnCredentialUse(ctx, p.User.ID, used.ID, cred.Authenticator.SignCount, record, now); err != nil {
		s.internalError(w, r, err)
		return
	}
	s.limiter.Succeed(failKey)
	x := p.Session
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
		resp := s.sessionResponse(p.User, x, true)
		s.handOver(w, r, token, x, &resp)
		s.audit.Record(ctx, audit.Event{UserID: p.User.ID, Action: audit.MFASucceeded, IP: ip})
		writeJSON(w, http.StatusOK, map[string]any{
			"session":       resp,
			"credentialId":  used.ID,
			"prfWrappedKey": used.PRFWrappedKey,
		})
		return
	}
	if err := s.store.MarkSessionAuthenticated(ctx, x.ID, now); err != nil {
		s.internalError(w, r, err)
		return
	}
	x.AuthenticatedAt = now
	s.audit.Record(ctx, audit.Event{UserID: p.User.ID, Action: audit.PasskeyUnlock, IP: ip})
	resp := s.sessionResponse(p.User, x, true)
	writeJSON(w, http.StatusOK, map[string]any{
		"session":       resp,
		"credentialId":  used.ID,
		"prfWrappedKey": used.PRFWrappedKey,
	})
}

type credJSON struct {
	ID string `json:"id"`
	// CredentialID is the authenticator's id for it (base64url), for asking
	// that passkey for its PRF output.
	CredentialID base64URL  `json:"credentialId"`
	Name         string     `json:"name"`
	Transports   []string   `json:"transports"`
	CreatedAt    time.Time  `json:"createdAt"`
	LastUsedAt   *time.Time `json:"lastUsedAt,omitempty"`
	PRFUnlock    bool       `json:"prfUnlock"`
	// SignIn: the passkey may sign in on its own, without the master password.
	SignIn bool `json:"signIn"`
}

func credJSONOf(c *store.WebAuthnCredential) credJSON {
	tr := c.Transports
	if tr == nil {
		tr = []string{}
	}
	return credJSON{ID: c.ID, CredentialID: c.CredentialID, Name: c.Name, Transports: tr, CreatedAt: c.CreatedAt,
		LastUsedAt: c.LastUsedAt, PRFUnlock: len(c.PRFWrappedKey) > 0, SignIn: canSignIn(c)}
}

func (s *Server) handleListWebAuthn(w http.ResponseWriter, r *http.Request, p *principal) {
	list, err := s.store.ListWebAuthnCredentials(r.Context(), p.User.ID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	out := make([]credJSON, 0, len(list))
	for i := range list {
		out = append(out, credJSONOf(&list[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": out})
}

func (s *Server) handleDeleteWebAuthn(w http.ResponseWriter, r *http.Request, p *principal) {
	if err := s.store.DeleteWebAuthnCredential(r.Context(), p.User.ID, r.PathValue("id")); err != nil {
		s.storeError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, Action: audit.PasskeyRemoved, IP: s.clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}
