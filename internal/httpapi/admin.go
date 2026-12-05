package httpapi

import (
	"net/http"
	"time"

	"github.com/steveljko/passlatch/internal/audit"
	"github.com/steveljko/passlatch/internal/auth"
	"github.com/steveljko/passlatch/internal/config"
	"github.com/steveljko/passlatch/internal/store"
	"github.com/steveljko/passlatch/internal/store/sqlstore"
)

// Admin endpoints manage accounts, never vault content: there is no
// endpoint that returns another user's items, and the admin holds no key
// that could decrypt them.

type adminUserJSON struct {
	userJSON
	MFAEnabled bool     `json:"mfaEnabled"`
	MFAMethods []string `json:"mfaMethods"`
}

func (s *Server) handleAdminListUsers(w http.ResponseWriter, r *http.Request, _ *principal) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	out := make([]adminUserJSON, 0, len(users))
	for i := range users {
		methods, err := s.mfaMethods(r.Context(), users[i].ID)
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		out = append(out, adminUserJSON{userJSON: userOf(&users[i]), MFAEnabled: len(methods) > 0, MFAMethods: methods})
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

type adminUpdateUserReq struct {
	Status string `json:"status,omitempty"`
	Role   string `json:"role,omitempty"`
}

func (s *Server) handleAdminUpdateUser(w http.ResponseWriter, r *http.Request, p *principal) {
	var req adminUpdateUserReq
	if !decode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	if id == p.User.ID {
		errBadRequest(w, "admins cannot change their own account here")
		return
	}
	target, err := s.store.GetUserByID(r.Context(), id)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	ip := s.clientIP(r)
	switch req.Status {
	case "":
	case store.StatusActive, store.StatusDisabled:
		if err := s.store.SetUserStatus(r.Context(), id, req.Status); err != nil {
			s.storeError(w, r, err)
			return
		}
		action := audit.AdminUserEnabled
		if req.Status == store.StatusDisabled {
			action = audit.AdminUserDisabled
		}
		s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, TargetUserID: id, Action: action, IP: ip})
	default:
		errBadRequest(w, "status must be active or disabled")
		return
	}
	switch req.Role {
	case "":
	case store.RoleAdmin, store.RoleUser:
		if req.Role != target.Role {
			if err := s.store.SetUserRole(r.Context(), id, req.Role); err != nil {
				s.storeError(w, r, err)
				return
			}
			s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, TargetUserID: id, Action: audit.AdminUserRole, IP: ip})
		}
	default:
		errBadRequest(w, "role must be admin or user")
		return
	}
	u, err := s.store.GetUserByID(r.Context(), id)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, userOf(u))
}

func (s *Server) handleAdminDeleteUser(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("id")
	if id == p.User.ID {
		errBadRequest(w, "use account deletion to delete your own account")
		return
	}
	if err := s.store.DeleteUser(r.Context(), id); err != nil {
		s.storeError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, TargetUserID: id, Action: audit.AdminUserDeleted, IP: s.clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

// handleAdminResetMFA removes a user's passkeys (for a lost authenticator)
// and signs them out. Their master password is still required to sign in.
func (s *Server) handleAdminResetMFA(w http.ResponseWriter, r *http.Request, p *principal) {
	id := r.PathValue("id")
	if _, err := s.store.GetUserByID(r.Context(), id); err != nil {
		s.storeError(w, r, err)
		return
	}
	if err := s.store.DeleteAllWebAuthnCredentials(r.Context(), id); err != nil {
		s.internalError(w, r, err)
		return
	}
	if err := s.store.DeleteTOTP(r.Context(), id); err != nil {
		s.internalError(w, r, err)
		return
	}
	if err := s.store.DeleteUserSessions(r.Context(), id); err != nil {
		s.internalError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, TargetUserID: id, Action: audit.AdminMFAReset, IP: s.clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

type inviteJSON struct {
	ID        string     `json:"id"`
	Email     string     `json:"email"`
	CreatedBy string     `json:"createdBy,omitempty"`
	CreatedAt time.Time  `json:"createdAt"`
	ExpiresAt time.Time  `json:"expiresAt"`
	UsedAt    *time.Time `json:"usedAt,omitempty"`
}

func inviteOf(i *store.Invite) inviteJSON {
	return inviteJSON{ID: i.ID, Email: i.Email, CreatedBy: i.CreatedBy, CreatedAt: i.CreatedAt, ExpiresAt: i.ExpiresAt, UsedAt: i.UsedAt}
}

func (s *Server) handleAdminListInvites(w http.ResponseWriter, r *http.Request, _ *principal) {
	list, err := s.store.ListInvites(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	out := make([]inviteJSON, 0, len(list))
	for i := range list {
		out = append(out, inviteOf(&list[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"invites": out})
}

type createInviteReq struct {
	Email          string `json:"email"`
	ExpiresInHours int    `json:"expiresInHours,omitempty"`
}

func (s *Server) handleAdminCreateInvite(w http.ResponseWriter, r *http.Request, p *principal) {
	if !s.allow(w, "invite:ip:"+s.clientIP(r)) || !s.allow(w, "invite:user:"+p.User.ID) {
		return
	}
	var req createInviteReq
	if !decode(w, r, &req) {
		return
	}
	email, ok := normalizeEmail(req.Email)
	if !ok {
		errBadRequest(w, "invalid email address")
		return
	}
	ttl := s.cfg.InviteTTL
	if req.ExpiresInHours != 0 {
		if req.ExpiresInHours < 1 || req.ExpiresInHours > 24*90 {
			errBadRequest(w, "expiresInHours must be between 1 and 2160")
			return
		}
		ttl = time.Duration(req.ExpiresInHours) * time.Hour
	}
	token, hash := auth.NewToken()
	inv := &store.Invite{Email: email, TokenHash: hash, CreatedBy: p.User.ID, ExpiresAt: time.Now().UTC().Add(ttl)}
	if err := s.store.CreateInvite(r.Context(), inv); err != nil {
		s.storeError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, Action: audit.AdminInviteCreated, IP: s.clientIP(r)})
	// The token is shown once. Share it out of band; it is never stored.
	writeJSON(w, http.StatusCreated, map[string]any{"invite": inviteOf(inv), "token": token})
}

func (s *Server) handleAdminDeleteInvite(w http.ResponseWriter, r *http.Request, p *principal) {
	if err := s.store.DeleteInvite(r.Context(), r.PathValue("id")); err != nil {
		s.storeError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, Action: audit.AdminInviteDeleted, IP: s.clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminGetSettings(w http.ResponseWriter, _ *http.Request, _ *principal) {
	writeJSON(w, http.StatusOK, map[string]string{"signupPolicy": s.state.Policy()})
}

type settingsReq struct {
	SignupPolicy string `json:"signupPolicy"`
}

func (s *Server) handleAdminPutSettings(w http.ResponseWriter, r *http.Request, p *principal) {
	var req settingsReq
	if !decode(w, r, &req) {
		return
	}
	if !config.ValidSignupPolicy(req.SignupPolicy) {
		errBadRequest(w, "signupPolicy must be open, invite or closed")
		return
	}
	if err := s.store.SetSetting(r.Context(), store.SettingSignupPolicy, req.SignupPolicy); err != nil {
		s.internalError(w, r, err)
		return
	}
	s.state.setPolicy(req.SignupPolicy)
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, Action: audit.AdminSignupPolicy, IP: s.clientIP(r)})
	writeJSON(w, http.StatusOK, map[string]string{"signupPolicy": req.SignupPolicy})
}

func (s *Server) handleAdminAudit(w http.ResponseWriter, r *http.Request, _ *principal) {
	f, ok := auditFilter(r)
	if !ok {
		errBadRequest(w, "invalid limit or before")
		return
	}
	if v := r.URL.Query().Get("userId"); v != "" {
		if !sqlstore.ValidID(v) {
			errBadRequest(w, "invalid userId")
			return
		}
		f.UserID = v
	}
	events, err := s.store.ListAudit(r.Context(), f)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeAudit(w, events)
}
