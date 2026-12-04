package httpapi

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/steveljko/passlatch/internal/store"
)

// itemJSON is everything the server knows about an item: identifiers,
// version, size, times, and opaque client ciphertext.
type itemJSON struct {
	ID             string     `json:"id"`
	OwnerID        string     `json:"ownerId"`
	Version        int64      `json:"version"`
	Ciphertext     []byte     `json:"ciphertext"`
	Nonce          []byte     `json:"nonce"`
	Size           int        `json:"size"`
	WrappedItemKey []byte     `json:"wrappedItemKey"`
	Permission     string     `json:"permission"`
	CreatedAt      time.Time  `json:"createdAt"`
	UpdatedAt      time.Time  `json:"updatedAt"`
	DeletedAt      *time.Time `json:"deletedAt,omitempty"`
}

func itemOf(v *store.ItemView) itemJSON {
	return itemJSON{
		ID: v.ID, OwnerID: v.OwnerID, Version: v.Version, Ciphertext: nonNilBytes(v.Ciphertext),
		Nonce: nonNilBytes(v.Nonce), Size: v.Size, WrappedItemKey: v.WrappedItemKey, Permission: v.Permission,
		CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt, DeletedAt: v.DeletedAt,
	}
}

func nonNilBytes(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}

func (s *Server) checkBlob(ciphertext, nonce []byte) error {
	if len(ciphertext) == 0 {
		return errors.New("ciphertext is required")
	}
	if len(ciphertext) > s.cfg.MaxItemSize {
		return errTooLarge
	}
	return sized("nonce", nonce, 8, 64)
}

var errTooLarge = errors.New("ciphertext exceeds the maximum item size")

func (s *Server) blobError(w http.ResponseWriter, err error) {
	if errors.Is(err, errTooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large",
			"ciphertext exceeds the maximum item size of "+strconv.Itoa(s.cfg.MaxItemSize)+" bytes")
		return
	}
	errBadRequest(w, err.Error())
}

type newItemReq struct {
	ID             string `json:"id,omitempty"`
	Ciphertext     []byte `json:"ciphertext"`
	Nonce          []byte `json:"nonce"`
	WrappedItemKey []byte `json:"wrappedItemKey"`
}

func (s *Server) toNewItem(req newItemReq) (store.NewItem, error) {
	if err := s.checkBlob(req.Ciphertext, req.Nonce); err != nil {
		return store.NewItem{}, err
	}
	if err := sized("wrappedItemKey", req.WrappedItemKey, 16, 4096); err != nil {
		return store.NewItem{}, err
	}
	return store.NewItem{ID: req.ID, Ciphertext: req.Ciphertext, Nonce: req.Nonce, WrappedItemKey: req.WrappedItemKey}, nil
}

func (s *Server) handleCreateItem(w http.ResponseWriter, r *http.Request, p *principal) {
	var req newItemReq
	if !decode(w, r, &req) {
		return
	}
	it, err := s.toNewItem(req)
	if err != nil {
		s.blobError(w, err)
		return
	}
	views, err := s.store.CreateItems(r.Context(), p.User.ID, []store.NewItem{it}, s.cfg.MaxItemsPerUser)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, itemOf(&views[0]))
}

type batchReq struct {
	Items []newItemReq `json:"items"`
}

// handleBatchItems creates many items in one transaction (imports). Either
// all are created or none.
func (s *Server) handleBatchItems(w http.ResponseWriter, r *http.Request, p *principal) {
	var req batchReq
	if !decode(w, r, &req) {
		return
	}
	if len(req.Items) == 0 || len(req.Items) > s.cfg.MaxBatchItems {
		errBadRequest(w, "items must contain 1 to "+strconv.Itoa(s.cfg.MaxBatchItems)+" entries")
		return
	}
	items := make([]store.NewItem, 0, len(req.Items))
	for i, x := range req.Items {
		it, err := s.toNewItem(x)
		if err != nil {
			if errors.Is(err, errTooLarge) {
				s.blobError(w, err)
				return
			}
			errBadRequest(w, "items["+strconv.Itoa(i)+"]: "+err.Error())
			return
		}
		items = append(items, it)
	}
	views, err := s.store.CreateItems(r.Context(), p.User.ID, items, s.cfg.MaxItemsPerUser)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	out := make([]itemJSON, 0, len(views))
	for i := range views {
		out = append(out, itemOf(&views[i]))
	}
	writeJSON(w, http.StatusCreated, map[string]any{"items": out})
}

func (s *Server) handleGetItem(w http.ResponseWriter, r *http.Request, p *principal) {
	v, err := s.store.GetItem(r.Context(), p.User.ID, r.PathValue("id"))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, itemOf(v))
}

type updateItemReq struct {
	Version    int64  `json:"version"`
	Ciphertext []byte `json:"ciphertext"`
	Nonce      []byte `json:"nonce"`
}

func (s *Server) handleUpdateItem(w http.ResponseWriter, r *http.Request, p *principal) {
	var req updateItemReq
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
	v, err := s.store.UpdateItem(r.Context(), p.User.ID, r.PathValue("id"), req.Version, req.Ciphertext, req.Nonce)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, itemOf(v))
}

func (s *Server) handleDeleteItem(w http.ResponseWriter, r *http.Request, p *principal) {
	version, ok := parseVersion(r.URL.Query().Get("version"))
	if !ok {
		errBadRequest(w, "version query parameter is required")
		return
	}
	if err := s.store.DeleteItem(r.Context(), p.User.ID, r.PathValue("id"), version); err != nil {
		s.storeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type syncJSON struct {
	Items   []itemJSON `json:"items"`
	Removed []string   `json:"removed"`
	Cursor  string     `json:"cursor"`
	Reset   bool       `json:"reset"`
}

// handleSyncItems returns everything changed since the cursor. Without a
// cursor it returns the full list of live items.
func (s *Server) handleSyncItems(w http.ResponseWriter, r *http.Request, p *principal) {
	var since int64
	if v := r.URL.Query().Get("since"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			errBadRequest(w, "invalid since cursor")
			return
		}
		since = n
	}
	res, err := s.store.Sync(r.Context(), p.User.ID, since)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	out := syncJSON{Items: make([]itemJSON, 0, len(res.Items)), Removed: res.Removed,
		Cursor: strconv.FormatInt(res.Cursor, 10), Reset: res.Reset}
	if out.Removed == nil {
		out.Removed = []string{}
	}
	for i := range res.Items {
		out.Items = append(out.Items, itemOf(&res.Items[i]))
	}
	writeJSON(w, http.StatusOK, out)
}
