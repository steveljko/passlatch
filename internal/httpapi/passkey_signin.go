package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/steveljko/passlatch/internal/audit"
	"github.com/steveljko/passlatch/internal/store"
)

// Passkey sign-in: a passkey the user has allowed for it replaces the master
// password, the Secret Key and the second factor. It is safe on its own
// only because:
//   - user verification (Touch ID, a device PIN) is required, so the
//     passkey is already two factors;
//   - the passkey holds the keys to the vault: the client wrapped the vault
//     key and the Secret Key with a key from the passkey's PRF output, which
//     never reaches the server. The server hands back what it cannot open.
//
// A passkey that is only a second factor (no wrapped Secret Key) cannot sign
// in here.

// base64URL marshals as unpadded base64url, the encoding WebAuthn uses.
type base64URL []byte

func (b base64URL) MarshalJSON() ([]byte, error) {
	return json.Marshal(base64.RawURLEncoding.EncodeToString(b))
}

func canSignIn(c *store.WebAuthnCredential) bool {
	return len(c.PRFWrappedKey) > 0 && len(c.PRFWrappedSecretKey) > 0
}

func (s *Server) handlePasskeySignInOptions(w http.ResponseWriter, r *http.Request) {
	wa := s.webauthnOrUnavailable(w)
	if wa == nil {
		return
	}
	// Discoverable: the authenticator says which account; the server reveals
	// nothing about which accounts have passkeys.
	assertion, data, err := wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	id, err := s.ceremony.Put(pendingCeremony{kind: ceremonySignIn, data: data}, ceremonyTTL)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "busy", "too many pending ceremonies")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ceremonyId": id, "options": assertion})
}

type passkeySignInReq struct {
	CeremonyID string          `json:"ceremonyId"`
	Credential json.RawMessage `json:"credential"`
	DeviceID   string          `json:"deviceId,omitempty"`
	DeviceName string          `json:"deviceName,omitempty"`
}

func (s *Server) handlePasskeySignInFinish(w http.ResponseWriter, r *http.Request) {
	var req passkeySignInReq
	if !decode(w, r, &req) {
		return
	}
	wa := s.webauthnOrUnavailable(w)
	if wa == nil {
		return
	}
	ip := s.clientIP(r)
	ipKey := "login:ip:" + ip
	fail := func(userID string) {
		s.limiter.Fail(ipKey)
		if userID != "" {
			s.audit.Record(r.Context(), audit.Event{UserID: userID, Action: audit.LoginFailed, IP: ip})
		}
		writeError(w, http.StatusUnauthorized, "login_failed", "sign-in failed")
	}
	c, ok := s.ceremony.Take(req.CeremonyID)
	if !ok || c.kind != ceremonySignIn {
		writeError(w, http.StatusBadRequest, "ceremony_expired", "passkey sign-in expired, start again")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(req.Credential)
	if err != nil {
		fail("")
		return
	}
	ctx := r.Context()
	var u *store.User
	var stored []store.WebAuthnCredential
	_, cred, err := wa.ValidatePasskeyLogin(func(_, userHandle []byte) (webauthn.User, error) {
		found, err := s.store.GetUserByID(ctx, string(userHandle))
		if err != nil {
			return nil, err
		}
		if found.Status != store.StatusActive {
			return nil, errors.New("account not active")
		}
		wu, list, err := s.loadWAUser(r, found)
		if err != nil {
			return nil, err
		}
		u, stored = found, list
		return wu, nil
	}, *c.data, parsed)
	if err != nil || u == nil || !parsed.Response.AuthenticatorData.Flags.HasUserVerified() {
		userID := ""
		if u != nil {
			userID = u.ID
		}
		fail(userID)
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
		fail(u.ID)
		return
	}
	if !canSignIn(used) {
		// A real passkey of this account, but only a second factor.
		writeError(w, http.StatusUnauthorized, "passkey_not_for_sign_in",
			"this passkey is not set up for sign-in; sign in with your master password")
		return
	}
	if cred.Authenticator.CloneWarning {
		s.log.Warn("passkey sign counter went backwards; possible cloned authenticator", "user_id", u.ID, "credential", used.ID)
	}
	record, err := json.Marshal(cred)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err := s.store.UpdateWebAuthnCredentialUse(ctx, u.ID, used.ID, cred.Authenticator.SignCount, record, now); err != nil {
		s.internalError(w, r, err)
		return
	}
	s.limiter.Succeed(ipKey)
	dev, err := s.signInDevice(r, u, req.DeviceID, req.DeviceName)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	x, token, err := s.sessions.Create(ctx, u.ID, dev.ID, false, extensionClient(r), ip, r.UserAgent())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	resp := s.sessionResponse(u, x, true)
	s.handOver(w, r, token, x, &resp)
	s.audit.Record(ctx, audit.Event{UserID: u.ID, Action: audit.PasskeySignIn, IP: ip})
	info(r).userID = u.ID
	writeJSON(w, http.StatusOK, map[string]any{
		"session":             resp,
		"credentialId":        used.ID,
		"prfWrappedKey":       used.PRFWrappedKey,
		"prfWrappedSecretKey": used.PRFWrappedSecretKey,
	})
}

type passkeySignInOnReq struct {
	PRFWrappedKey       []byte `json:"prfWrappedKey"`
	PRFWrappedSecretKey []byte `json:"prfWrappedSecretKey"`
}

// handlePasskeySignInOn allows a passkey to sign in. It needs a fresh sign-in
// with the master password: from then on, the passkey alone opens the account.
func (s *Server) handlePasskeySignInOn(w http.ResponseWriter, r *http.Request, p *principal) {
	var req passkeySignInOnReq
	if !decode(w, r, &req) {
		return
	}
	if err := sized("prfWrappedKey", req.PRFWrappedKey, 16, 1024); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if err := sized("prfWrappedSecretKey", req.PRFWrappedSecretKey, 16, 1024); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if err := s.store.SetWebAuthnPRF(r.Context(), p.User.ID, r.PathValue("id"), req.PRFWrappedKey, req.PRFWrappedSecretKey); err != nil {
		s.storeError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, Action: audit.PasskeySignInOn, IP: s.clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

// handlePasskeySignInOff makes a passkey a second factor again: it drops the
// wrapped Secret Key and keeps vault unlock.
func (s *Server) handlePasskeySignInOff(w http.ResponseWriter, r *http.Request, p *principal) {
	ctx := r.Context()
	list, err := s.store.ListWebAuthnCredentials(ctx, p.User.ID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	id := r.PathValue("id")
	for i := range list {
		if list[i].ID == id {
			if err := s.store.SetWebAuthnPRF(ctx, p.User.ID, id, list[i].PRFWrappedKey, nil); err != nil {
				s.storeError(w, r, err)
				return
			}
			s.audit.Record(ctx, audit.Event{UserID: p.User.ID, Action: audit.PasskeySignInOff, IP: s.clientIP(r)})
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	s.storeError(w, r, store.ErrNotFound)
}
