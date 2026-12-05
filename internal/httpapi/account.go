package httpapi

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/steveljko/passlatch/internal/audit"
	"github.com/steveljko/passlatch/internal/auth"
	"github.com/steveljko/passlatch/internal/config"
	"github.com/steveljko/passlatch/internal/store"
)

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, p *principal) {
	resp := s.sessionResponse(p.User, p.Session, false)
	if p.Session.MFAPending {
		methods, err := s.mfaMethods(r.Context(), p.User.ID)
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		resp.MFAMethods = methods
	}
	writeJSON(w, http.StatusOK, resp)
}

type sessionJSON struct {
	ID              string    `json:"id"`
	DeviceID        string    `json:"deviceId"`
	DeviceName      string    `json:"deviceName"`
	CreatedAt       time.Time `json:"createdAt"`
	LastSeenAt      time.Time `json:"lastSeenAt"`
	ExpiresAt       time.Time `json:"expiresAt"`
	AuthenticatedAt time.Time `json:"authenticatedAt"`
	MFAPending      bool      `json:"mfaPending"`
	IP              string    `json:"ip"`
	UserAgent       string    `json:"userAgent"`
	Current         bool      `json:"current"`
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request, p *principal) {
	ctx := r.Context()
	list, err := s.store.ListSessions(ctx, p.User.ID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	devs, err := s.store.ListDevices(ctx, p.User.ID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	names := map[string]string{}
	for _, d := range devs {
		names[d.ID] = d.Name
	}
	out := make([]sessionJSON, 0, len(list))
	for _, x := range list {
		out = append(out, sessionJSON{
			ID: x.ID, DeviceID: x.DeviceID, DeviceName: names[x.DeviceID], CreatedAt: x.CreatedAt,
			LastSeenAt: x.LastSeenAt, ExpiresAt: x.ExpiresAt, AuthenticatedAt: x.AuthenticatedAt,
			MFAPending: x.MFAPending, IP: x.IP, UserAgent: x.UserAgent, Current: x.ID == p.Session.ID,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("id")
	if err := s.store.DeleteSession(r.Context(), p.User.ID, id); err != nil {
		s.storeError(w, r, err)
		return
	}
	if id == p.Session.ID {
		http.SetCookie(w, auth.ClearCookie())
	}
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, Action: audit.SessionRevoked, IP: s.clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request, p *principal) {
	n, err := s.store.DeleteOtherSessions(r.Context(), p.User.ID, p.Session.ID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, Action: audit.OtherSessionsRevoked, IP: s.clientIP(r)})
	writeJSON(w, http.StatusOK, map[string]int{"revoked": n})
}

type deviceJSON struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	CreatedAt  time.Time `json:"createdAt"`
	LastSeenAt time.Time `json:"lastSeenAt"`
	Current    bool      `json:"current"`
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request, p *principal) {
	devs, err := s.store.ListDevices(r.Context(), p.User.ID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	out := make([]deviceJSON, 0, len(devs))
	for _, d := range devs {
		out = append(out, deviceJSON{ID: d.ID, Name: d.Name, CreatedAt: d.CreatedAt, LastSeenAt: d.LastSeenAt,
			Current: d.ID == p.Session.DeviceID})
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": out})
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("id")
	if err := s.store.DeleteDevice(r.Context(), p.User.ID, id); err != nil {
		s.storeError(w, r, err)
		return
	}
	if id == p.Session.DeviceID {
		http.SetCookie(w, auth.ClearCookie())
	}
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, Action: audit.DeviceRemoved, IP: s.clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request, p *principal) {
	methods, err := s.mfaMethods(r.Context(), p.User.ID)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":       userOf(p.User),
		"mfaEnabled": len(methods) > 0,
		"mfaMethods": methods,
		"updatedAt":  p.User.UpdatedAt,
	})
}

func (s *Server) handleAccountKeys(w http.ResponseWriter, _ *http.Request, p *principal) {
	writeJSON(w, http.StatusOK, keysOf(p.User))
}

type auditJSON struct {
	ID           string    `json:"id"`
	Action       string    `json:"action"`
	At           time.Time `json:"at"`
	UserID       string    `json:"userId,omitempty"`
	TargetUserID string    `json:"targetUserId,omitempty"`
	ItemID       string    `json:"itemId,omitempty"`
	IP           string    `json:"ip"`
}

func auditFilter(r *http.Request) (store.AuditFilter, bool) {
	var f store.AuditFilter
	q := r.URL.Query()
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			return f, false
		}
		f.Limit = n
	}
	if v := q.Get("before"); v != "" {
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			return f, false
		}
		f.Before = t
	}
	return f, true
}

func writeAudit(w http.ResponseWriter, events []store.AuditEvent) {
	out := make([]auditJSON, 0, len(events))
	for _, e := range events {
		out = append(out, auditJSON{ID: e.ID, Action: e.Action, At: e.At, UserID: e.UserID,
			TargetUserID: e.TargetUserID, ItemID: e.ItemID, IP: e.IP})
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": out})
}

func (s *Server) handleAccountAudit(w http.ResponseWriter, r *http.Request, p *principal) {
	f, ok := auditFilter(r)
	if !ok {
		errBadRequest(w, "invalid limit or before")
		return
	}
	f.UserID = p.User.ID
	events, err := s.store.ListAudit(r.Context(), f)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeAudit(w, events)
}

type passwordStartReq struct {
	RegistrationRequest []byte `json:"registrationRequest"`
}

// handlePasswordStart begins a fresh OPAQUE registration for the same
// credential ID. The new password never reaches the server either.
func (s *Server) handlePasswordStart(w http.ResponseWriter, r *http.Request, p *principal) {
	var req passwordStartReq
	if !decode(w, r, &req) {
		return
	}
	s.startRegistration(w, pendingRegistration{
		purpose: regPassword, userID: p.User.ID, email: p.User.Email, sessionID: p.Session.ID,
	}, req.RegistrationRequest)
}

type passwordFinishReq struct {
	RegistrationID     string `json:"registrationId"`
	RegistrationRecord []byte `json:"registrationRecord"`
	keyMaterial
}

func (s *Server) handlePasswordFinish(w http.ResponseWriter, r *http.Request, p *principal) {
	var req passwordFinishReq
	if !decode(w, r, &req) {
		return
	}
	if req.PublicKey != nil {
		errBadRequest(w, "publicKey cannot change with the password")
		return
	}
	if err := req.validate(false); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	pending, ok := s.regs.Take(req.RegistrationID)
	if !ok || pending.purpose != regPassword || pending.userID != p.User.ID || pending.sessionID != p.Session.ID {
		writeError(w, http.StatusBadRequest, "registration_expired", "registration expired, start again")
		return
	}
	if err := s.opaque.ValidateRecord(req.RegistrationRecord); err != nil {
		errBadRequest(w, "invalid registrationRecord")
		return
	}
	kdf, _ := encodeKDF(req.KDFParams)
	if err := s.store.ChangePassword(r.Context(), p.User.ID, p.Session.ID, req.RegistrationRecord, kdf,
		req.WrappedVaultKey, req.WrappedPrivateKey); err != nil {
		s.storeError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, Action: audit.PasswordChanged, IP: s.clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

// errLastAdmin protects multi-user servers from losing their only admin.
var errLastAdmin = errors.New("last admin")

func (s *Server) checkNotLastAdmin(r *http.Request, u *store.User) error {
	if u.Role != store.RoleAdmin {
		return nil
	}
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		return err
	}
	admins := 0
	for _, x := range users {
		if x.Role == store.RoleAdmin && x.Status == store.StatusActive && x.ID != u.ID {
			admins++
		}
	}
	if admins == 0 && len(users) > 1 {
		return errLastAdmin
	}
	return nil
}

func (s *Server) handleDeleteAccount(w http.ResponseWriter, r *http.Request, p *principal) {
	if s.state.Mode() == config.ModeSingle {
		writeError(w, http.StatusConflict, "single_user",
			"the only account of a single-user server cannot be deleted; remove the data volume instead")
		return
	}
	if err := s.checkNotLastAdmin(r, p.User); err != nil {
		if errors.Is(err, errLastAdmin) {
			writeError(w, http.StatusConflict, "last_admin", "promote another admin before deleting this account")
			return
		}
		s.internalError(w, r, err)
		return
	}
	if err := s.store.DeleteUser(r.Context(), p.User.ID); err != nil {
		s.storeError(w, r, err)
		return
	}
	http.SetCookie(w, auth.ClearCookie())
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, Action: audit.AccountDeleted, IP: s.clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}
