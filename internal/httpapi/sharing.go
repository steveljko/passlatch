package httpapi

import (
	"errors"
	"net/http"
	"time"

	"github.com/steveljko/passlatch/internal/audit"
	"github.com/steveljko/passlatch/internal/store"
)

type lookupReq struct {
	Email string `json:"email"`
}

// handleUserLookup returns a user's public key so the client can wrap an
// item key for them. Limited per caller to slow down address scraping.
func (s *Server) handleUserLookup(w http.ResponseWriter, r *http.Request, p *principal) {
	var req lookupReq
	if !decode(w, r, &req) {
		return
	}
	if !s.allow(w, "lookup:user:"+p.User.ID) {
		return
	}
	email, ok := normalizeEmail(req.Email)
	if !ok {
		errBadRequest(w, "invalid email address")
		return
	}
	u, err := s.store.GetUserByEmail(r.Context(), email)
	if err != nil || u.Status != store.StatusActive {
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.internalError(w, r, err)
			return
		}
		errNotFound(w)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"userId": u.ID, "email": u.Email, "publicKey": u.PublicKey})
}

type accessJSON struct {
	UserID         string    `json:"userId"`
	Email          string    `json:"email"`
	Permission     string    `json:"permission"`
	WrappedItemKey []byte    `json:"wrappedItemKey"`
	GrantedBy      string    `json:"grantedBy,omitempty"`
	CreatedAt      time.Time `json:"createdAt"`
}

func (s *Server) handleListAccess(w http.ResponseWriter, r *http.Request, p *principal) {
	list, err := s.store.ListAccess(r.Context(), p.User.ID, r.PathValue("id"))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	out := make([]accessJSON, 0, len(list))
	for _, a := range list {
		email := ""
		if u, err := s.store.GetUserByID(r.Context(), a.UserID); err == nil {
			email = u.Email
		}
		out = append(out, accessJSON{UserID: a.UserID, Email: email, Permission: a.Permission,
			WrappedItemKey: a.WrappedItemKey, GrantedBy: a.GrantedBy, CreatedAt: a.CreatedAt})
	}
	writeJSON(w, http.StatusOK, map[string]any{"access": out})
}

type grantReq struct {
	UserID         string `json:"userId"`
	WrappedItemKey []byte `json:"wrappedItemKey"`
	Permission     string `json:"permission"`
}

func (s *Server) handleGrantAccess(w http.ResponseWriter, r *http.Request, p *principal) {
	var req grantReq
	if !decode(w, r, &req) {
		return
	}
	if err := sized("wrappedItemKey", req.WrappedItemKey, 16, 4096); err != nil {
		errBadRequest(w, err.Error())
		return
	}
	if req.Permission != store.PermEdit && req.Permission != store.PermRead {
		errBadRequest(w, "permission must be edit or read")
		return
	}
	itemID := r.PathValue("id")
	err := s.store.GrantAccess(r.Context(), p.User.ID, store.ItemAccess{
		ItemID: itemID, UserID: req.UserID, WrappedItemKey: req.WrappedItemKey, Permission: req.Permission,
	})
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, TargetUserID: req.UserID, ItemID: itemID,
		Action: audit.ItemShared, IP: s.clientIP(r)})
	w.WriteHeader(http.StatusCreated)
}

type permissionReq struct {
	Permission string `json:"permission"`
}

func (s *Server) handleSetPermission(w http.ResponseWriter, r *http.Request, p *principal) {
	var req permissionReq
	if !decode(w, r, &req) {
		return
	}
	if req.Permission != store.PermEdit && req.Permission != store.PermRead {
		errBadRequest(w, "permission must be edit or read")
		return
	}
	itemID, userID := r.PathValue("id"), r.PathValue("userId")
	if err := s.store.SetPermission(r.Context(), p.User.ID, itemID, userID, req.Permission); err != nil {
		s.storeError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, TargetUserID: userID, ItemID: itemID,
		Action: audit.ItemPermissionChanged, IP: s.clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

// handleRevokeAccess removes a user's access without rotating the key.
// The client should rotate the item key afterwards if the revoked user may
// have kept a copy of it.
func (s *Server) handleRevokeAccess(w http.ResponseWriter, r *http.Request, p *principal) {
	itemID, userID := r.PathValue("id"), r.PathValue("userId")
	if err := s.store.RevokeAccess(r.Context(), p.User.ID, itemID, userID); err != nil {
		s.storeError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, TargetUserID: userID, ItemID: itemID,
		Action: audit.ItemUnshared, IP: s.clientIP(r)})
	w.WriteHeader(http.StatusNoContent)
}

type rotateReq struct {
	Version    int64      `json:"version"`
	Ciphertext []byte     `json:"ciphertext"`
	Nonce      []byte     `json:"nonce"`
	Access     []grantReq `json:"access"`
}

// handleRotateKey replaces the blob (re-encrypted under a new item key) and
// the complete access list in one transaction. Users left out lose access.
func (s *Server) handleRotateKey(w http.ResponseWriter, r *http.Request, p *principal) {
	var req rotateReq
	if !decode(w, r, &req) {
		return
	}
	if req.Version < 1 {
		errBadRequest(w, "version is required")
		return
	}
	if err := s.checkBlob(req.Ciphertext, req.Nonce); err != nil {
		s.blobError(w, err)
		return
	}
	if len(req.Access) == 0 || len(req.Access) > 1000 {
		errBadRequest(w, "access must list 1 to 1000 users, including the owner")
		return
	}
	access := make([]store.ItemAccess, 0, len(req.Access))
	for _, a := range req.Access {
		if err := sized("wrappedItemKey", a.WrappedItemKey, 16, 4096); err != nil {
			errBadRequest(w, err.Error())
			return
		}
		access = append(access, store.ItemAccess{UserID: a.UserID, WrappedItemKey: a.WrappedItemKey, Permission: a.Permission})
	}
	itemID := r.PathValue("id")
	v, err := s.store.RotateItemKey(r.Context(), p.User.ID, itemID, req.Version, req.Ciphertext, req.Nonce, access)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	s.audit.Record(r.Context(), audit.Event{UserID: p.User.ID, ItemID: itemID, Action: audit.ItemKeyRotated, IP: s.clientIP(r)})
	writeJSON(w, http.StatusOK, itemOf(v))
}
