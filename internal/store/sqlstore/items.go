package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/steveljko/passlatch/internal/store"
)

// Permission checks happen here as well as in the API, so the SQLite store
// enforces the same rules that Postgres row-level security backs up.

const viewCols = `i.id, i.owner_id, i.version, i.ciphertext, i.nonce, i.size, i.created_at, i.updated_at,
	i.deleted_at, a.wrapped_item_key, a.permission`

func scanView(sc interface{ Scan(...any) error }) (*store.ItemView, error) {
	var v store.ItemView
	err := sc.Scan(&v.ID, &v.OwnerID, &v.Version, &v.Ciphertext, &v.Nonce, &v.Size,
		scanTime{&v.CreatedAt}, scanTime{&v.UpdatedAt}, scanNullTime{&v.DeletedAt},
		&v.WrappedItemKey, &v.Permission)
	return &v, err
}

func (q q) view(userID, itemID string) (*store.ItemView, error) {
	v, err := scanView(q.row(`SELECT `+viewCols+` FROM item_access a JOIN items i ON i.id = a.item_id
		WHERE a.user_id = ? AND a.item_id = ?`, userID, itemID))
	if err != nil {
		return nil, notFound(err)
	}
	return v, nil
}

func (s *Store) CreateItems(ctx context.Context, userID string, items []store.NewItem, maxItems int) ([]store.ItemView, error) {
	var out []store.ItemView
	err := s.tx(ctx, userID, func(q q) error {
		var n int
		if err := q.row(`SELECT COUNT(*) FROM items WHERE owner_id = ? AND deleted_at IS NULL`, userID).Scan(&n); err != nil {
			return err
		}
		if n+len(items) > maxItems {
			return store.ErrLimit
		}
		seq, err := q.nextSeq()
		if err != nil {
			return err
		}
		now := Now()
		for _, it := range items {
			id := it.ID
			if id == "" {
				id = NewID()
			} else if !ValidID(id) {
				return store.ErrInvalid
			}
			_, err := q.exec(`INSERT INTO items (id, owner_id, version, ciphertext, nonce, size, seq, created_at, updated_at)
				VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?)`,
				id, userID, it.Ciphertext, it.Nonce, len(it.Ciphertext), seq, q.t(now), q.t(now))
			if q.d.IsUniqueViolation(err) {
				return store.ErrExists
			}
			if err != nil {
				return err
			}
			if _, err := q.exec(`INSERT INTO item_access (item_id, user_id, owner_id, wrapped_item_key, permission, granted_by, seq, created_at)
				VALUES (?, ?, ?, ?, 'owner', ?, ?, ?)`, id, userID, userID, it.WrappedItemKey, userID, seq, q.t(now)); err != nil {
				return err
			}
			out = append(out, store.ItemView{
				Item: store.Item{
					ID: id, OwnerID: userID, Version: 1, Ciphertext: it.Ciphertext, Nonce: it.Nonce,
					Size: len(it.Ciphertext), CreatedAt: now, UpdatedAt: now,
				},
				WrappedItemKey: it.WrappedItemKey,
				Permission:     store.PermOwner,
			})
		}
		return nil
	})
	return out, err
}

func (s *Store) GetItem(ctx context.Context, userID, itemID string) (*store.ItemView, error) {
	if !ValidID(itemID) {
		return nil, store.ErrNotFound
	}
	var v *store.ItemView
	err := s.tx(ctx, userID, func(q q) error {
		var err error
		v, err = q.view(userID, itemID)
		return err
	})
	return v, err
}

// checkWritable loads the user's view of an item and checks it may be
// changed at baseVersion.
func (q q) checkWritable(userID, itemID string, baseVersion int64, ownerOnly bool) (*store.ItemView, error) {
	v, err := q.view(userID, itemID)
	if err != nil {
		return nil, err
	}
	if v.DeletedAt != nil {
		return nil, store.ErrNotFound
	}
	switch {
	case ownerOnly && v.Permission != store.PermOwner:
		return nil, store.ErrForbidden
	case v.Permission == store.PermRead:
		return nil, store.ErrForbidden
	}
	if v.Version != baseVersion {
		return nil, &store.VersionConflictError{Current: v.Version}
	}
	return v, nil
}

func (q q) writeBlob(v *store.ItemView, ciphertext, nonce []byte, seq int64, now time.Time) error {
	n, err := q.execN(`UPDATE items SET ciphertext = ?, nonce = ?, size = ?, version = version + 1, seq = ?, updated_at = ?
		WHERE id = ? AND version = ? AND deleted_at IS NULL`,
		ciphertext, nonce, len(ciphertext), seq, q.t(now), v.ID, v.Version)
	if err != nil {
		return err
	}
	if n != 1 {
		var cur int64
		if err := q.row(`SELECT version FROM items WHERE id = ?`, v.ID).Scan(&cur); err != nil {
			return notFound(err)
		}
		return &store.VersionConflictError{Current: cur}
	}
	v.Ciphertext, v.Nonce, v.Size = ciphertext, nonce, len(ciphertext)
	v.Version++
	v.UpdatedAt = now
	return nil
}

func (s *Store) UpdateItem(ctx context.Context, userID, itemID string, baseVersion int64, ciphertext, nonce []byte) (*store.ItemView, error) {
	if !ValidID(itemID) {
		return nil, store.ErrNotFound
	}
	var v *store.ItemView
	err := s.tx(ctx, userID, func(q q) error {
		var err error
		if v, err = q.checkWritable(userID, itemID, baseVersion, false); err != nil {
			return err
		}
		seq, err := q.nextSeq()
		if err != nil {
			return err
		}
		return q.writeBlob(v, ciphertext, nonce, seq, Now())
	})
	return v, err
}

func (s *Store) DeleteItem(ctx context.Context, userID, itemID string, baseVersion int64) error {
	if !ValidID(itemID) {
		return store.ErrNotFound
	}
	return s.tx(ctx, userID, func(q q) error {
		v, err := q.checkWritable(userID, itemID, baseVersion, true)
		if err != nil {
			return err
		}
		seq, err := q.nextSeq()
		if err != nil {
			return err
		}
		now := Now()
		// The blob is dropped right away; only the tombstone row remains
		// until the retention period ends.
		n, err := q.execN(`UPDATE items SET ciphertext = ?, nonce = ?, size = 0, version = version + 1, seq = ?,
			updated_at = ?, deleted_at = ? WHERE id = ? AND version = ? AND deleted_at IS NULL`,
			[]byte{}, []byte{}, seq, q.t(now), q.t(now), itemID, v.Version)
		if err != nil {
			return err
		}
		if n != 1 {
			return &store.VersionConflictError{Current: v.Version}
		}
		return nil
	})
}

func (s *Store) Sync(ctx context.Context, userID string, since int64) (*store.SyncResult, error) {
	res := &store.SyncResult{}
	err := s.tx(ctx, userID, func(q q) error {
		// Read the cursor first: every change with seq <= cursor has committed.
		if err := q.row(`SELECT value FROM counters WHERE name = 'sync'`).Scan(&res.Cursor); err != nil {
			return err
		}
		var purge int64
		var raw string
		err := q.row(`SELECT value FROM settings WHERE key = ?`, store.SettingPurgeCursor).Scan(&raw)
		switch {
		case err == nil:
			purge, _ = strconv.ParseInt(raw, 10, 64)
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		full := since <= 0
		if !full && (since < purge || since > res.Cursor) {
			full, res.Reset = true, true
		}

		var rows *sql.Rows
		if full {
			rows, err = q.query(`SELECT `+viewCols+` FROM item_access a JOIN items i ON i.id = a.item_id
				WHERE a.user_id = ? AND i.deleted_at IS NULL ORDER BY i.seq, i.id`, userID)
		} else {
			rows, err = q.query(`SELECT `+viewCols+` FROM item_access a JOIN items i ON i.id = a.item_id
				WHERE a.user_id = ? AND ((i.seq > ? AND i.seq <= ?) OR (a.seq > ? AND a.seq <= ?))
				ORDER BY i.seq, i.id`, userID, since, res.Cursor, since, res.Cursor)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			v, err := scanView(rows)
			if err != nil {
				return err
			}
			res.Items = append(res.Items, *v)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if full {
			return nil
		}
		trows, err := q.query(`SELECT item_id FROM item_tombstones WHERE user_id = ? AND seq > ? AND seq <= ?
			ORDER BY seq, item_id`, userID, since, res.Cursor)
		if err != nil {
			return err
		}
		defer trows.Close()
		for trows.Next() {
			var id string
			if err := trows.Scan(&id); err != nil {
				return err
			}
			res.Removed = append(res.Removed, id)
		}
		return trows.Err()
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func (s *Store) PurgeDeletedItems(ctx context.Context, before time.Time) (int, error) {
	var n int64
	err := s.tx(ctx, "", func(q q) error {
		var maxSeq sql.NullInt64
		if err := q.row(`SELECT MAX(seq) FROM items WHERE deleted_at IS NOT NULL AND deleted_at < ?`,
			q.t(before)).Scan(&maxSeq); err != nil {
			return err
		}
		if !maxSeq.Valid {
			return nil
		}
		var err error
		if n, err = q.execN(`DELETE FROM items WHERE deleted_at IS NOT NULL AND deleted_at < ?`, q.t(before)); err != nil {
			return err
		}
		// Clients whose cursor predates a purged deletion must resync fully.
		var prev int64
		var raw string
		if err := q.row(`SELECT value FROM settings WHERE key = ?`, store.SettingPurgeCursor).Scan(&raw); err == nil {
			prev, _ = strconv.ParseInt(raw, 10, 64)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if maxSeq.Int64 > prev {
			return q.setSetting(store.SettingPurgeCursor, strconv.FormatInt(maxSeq.Int64, 10))
		}
		return nil
	})
	return int(n), err
}

func (q q) requireOwner(ownerID, itemID string) (*store.ItemView, error) {
	v, err := q.view(ownerID, itemID)
	if err != nil {
		return nil, err
	}
	if v.DeletedAt != nil {
		return nil, store.ErrNotFound
	}
	if v.Permission != store.PermOwner {
		return nil, store.ErrForbidden
	}
	return v, nil
}

func (q q) requireActiveUser(id string) error {
	if !ValidID(id) {
		return store.ErrNotFound
	}
	var status string
	if err := q.row(`SELECT status FROM users WHERE id = ?`, id).Scan(&status); err != nil {
		return notFound(err)
	}
	if status != store.StatusActive {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) ListAccess(ctx context.Context, userID, itemID string) ([]store.ItemAccess, error) {
	if !ValidID(itemID) {
		return nil, store.ErrNotFound
	}
	var out []store.ItemAccess
	err := s.tx(ctx, userID, func(q q) error {
		if _, err := q.requireOwner(userID, itemID); err != nil {
			return err
		}
		rows, err := q.query(`SELECT item_id, user_id, wrapped_item_key, permission, granted_by, created_at
			FROM item_access WHERE item_id = ? ORDER BY created_at, user_id`, itemID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a store.ItemAccess
			var grantedBy sql.NullString
			if err := rows.Scan(&a.ItemID, &a.UserID, &a.WrappedItemKey, &a.Permission, &grantedBy,
				scanTime{&a.CreatedAt}); err != nil {
				return err
			}
			a.GrantedBy = grantedBy.String
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

func validSharePermission(p string) bool { return p == store.PermEdit || p == store.PermRead }

func (q q) putAccess(ownerID string, a store.ItemAccess, seq int64, now time.Time) error {
	if _, err := q.exec(`INSERT INTO item_access (item_id, user_id, owner_id, wrapped_item_key, permission, granted_by, seq, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (item_id, user_id) DO UPDATE SET wrapped_item_key = excluded.wrapped_item_key,
			permission = excluded.permission, seq = excluded.seq`,
		a.ItemID, a.UserID, ownerID, a.WrappedItemKey, a.Permission, ownerID, seq, q.t(now)); err != nil {
		return err
	}
	_, err := q.exec(`DELETE FROM item_tombstones WHERE user_id = ? AND item_id = ?`, a.UserID, a.ItemID)
	return err
}

func (q q) tombstone(userID, itemID string, seq int64) error {
	_, err := q.exec(`INSERT INTO item_tombstones (user_id, item_id, seq) VALUES (?, ?, ?)
		ON CONFLICT (user_id, item_id) DO UPDATE SET seq = excluded.seq`, userID, itemID, seq)
	return err
}

func (s *Store) GrantAccess(ctx context.Context, ownerID string, a store.ItemAccess) error {
	if !ValidID(a.ItemID) {
		return store.ErrNotFound
	}
	if !validSharePermission(a.Permission) || a.UserID == ownerID || len(a.WrappedItemKey) == 0 {
		return store.ErrInvalid
	}
	return s.tx(ctx, ownerID, func(q q) error {
		if _, err := q.requireOwner(ownerID, a.ItemID); err != nil {
			return err
		}
		if err := q.requireActiveUser(a.UserID); err != nil {
			return err
		}
		var exists int
		err := q.row(`SELECT 1 FROM item_access WHERE item_id = ? AND user_id = ?`, a.ItemID, a.UserID).Scan(&exists)
		if err == nil {
			return store.ErrExists
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		seq, err := q.nextSeq()
		if err != nil {
			return err
		}
		return q.putAccess(ownerID, a, seq, Now())
	})
}

func (s *Store) SetPermission(ctx context.Context, ownerID, itemID, userID, permission string) error {
	if !ValidID(itemID) || !ValidID(userID) {
		return store.ErrNotFound
	}
	if !validSharePermission(permission) || userID == ownerID {
		return store.ErrInvalid
	}
	return s.tx(ctx, ownerID, func(q q) error {
		if _, err := q.requireOwner(ownerID, itemID); err != nil {
			return err
		}
		seq, err := q.nextSeq()
		if err != nil {
			return err
		}
		n, err := q.execN(`UPDATE item_access SET permission = ?, seq = ? WHERE item_id = ? AND user_id = ?`,
			permission, seq, itemID, userID)
		if err != nil {
			return err
		}
		if n == 0 {
			return store.ErrNotFound
		}
		return nil
	})
}

func (s *Store) RevokeAccess(ctx context.Context, actorID, itemID, userID string) error {
	if !ValidID(itemID) || !ValidID(userID) {
		return store.ErrNotFound
	}
	return s.tx(ctx, actorID, func(q q) error {
		v, err := q.view(actorID, itemID)
		if err != nil {
			return err
		}
		if actorID == userID {
			if v.Permission == store.PermOwner {
				return store.ErrInvalid // owners delete the item instead
			}
		} else if v.Permission != store.PermOwner {
			return store.ErrForbidden
		}
		seq, err := q.nextSeq()
		if err != nil {
			return err
		}
		n, err := q.execN(`DELETE FROM item_access WHERE item_id = ? AND user_id = ? AND permission <> 'owner'`,
			itemID, userID)
		if err != nil {
			return err
		}
		if n == 0 {
			return store.ErrNotFound
		}
		return q.tombstone(userID, itemID, seq)
	})
}

func (s *Store) RotateItemKey(ctx context.Context, ownerID, itemID string, baseVersion int64, ciphertext, nonce []byte, access []store.ItemAccess) (*store.ItemView, error) {
	if !ValidID(itemID) {
		return nil, store.ErrNotFound
	}
	want := make(map[string]store.ItemAccess, len(access))
	for _, a := range access {
		if len(a.WrappedItemKey) == 0 {
			return nil, store.ErrInvalid
		}
		if _, dup := want[a.UserID]; dup {
			return nil, store.ErrInvalid
		}
		if a.UserID == ownerID {
			a.Permission = store.PermOwner
		} else if !validSharePermission(a.Permission) {
			return nil, store.ErrInvalid
		}
		a.ItemID = itemID
		want[a.UserID] = a
	}
	if _, ok := want[ownerID]; !ok {
		return nil, store.ErrInvalid
	}
	var v *store.ItemView
	err := s.tx(ctx, ownerID, func(q q) error {
		var err error
		if v, err = q.checkWritable(ownerID, itemID, baseVersion, true); err != nil {
			return err
		}
		current, err := q.accessUsers(itemID)
		if err != nil {
			return err
		}
		seq, err := q.nextSeq()
		if err != nil {
			return err
		}
		now := Now()
		for _, id := range current {
			if _, keep := want[id]; keep {
				continue
			}
			if _, err := q.exec(`DELETE FROM item_access WHERE item_id = ? AND user_id = ?`, itemID, id); err != nil {
				return err
			}
			if err := q.tombstone(id, itemID, seq); err != nil {
				return err
			}
		}
		for id, a := range want {
			if id != ownerID {
				if err := q.requireActiveUser(id); err != nil {
					return err
				}
			}
			if err := q.putAccess(ownerID, a, seq, now); err != nil {
				return err
			}
		}
		if err := q.writeBlob(v, ciphertext, nonce, seq, now); err != nil {
			return err
		}
		v.WrappedItemKey = want[ownerID].WrappedItemKey
		return nil
	})
	return v, err
}

func (q q) accessUsers(itemID string) ([]string, error) {
	rows, err := q.query(`SELECT user_id FROM item_access WHERE item_id = ?`, itemID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
