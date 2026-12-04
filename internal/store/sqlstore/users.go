package sqlstore

import (
	"context"
	"database/sql"
	"errors"

	"github.com/steveljko/passlatch/internal/store"
)

func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	var v string
	err := s.conn(ctx).row(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	return v, notFound(err)
}

func (q q) setSetting(key, value string) error {
	_, err := q.exec(`INSERT INTO settings (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	return s.conn(ctx).setSetting(key, value)
}

func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	_, err := s.conn(ctx).exec(`DELETE FROM settings WHERE key = ?`, key)
	return err
}

func (s *Store) CompleteSetup(ctx context.Context, settings map[string]string, admin *store.User) error {
	return s.tx(ctx, "", func(q q) error {
		var done string
		err := q.row(`SELECT value FROM settings WHERE key = ?`, store.SettingSetupComplete).Scan(&done)
		if err == nil {
			return store.ErrExists
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var n int
		if err := q.row(`SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return store.ErrExists
		}
		if err := q.insertUser(admin); err != nil {
			return err
		}
		for k, v := range settings {
			if err := q.setSetting(k, v); err != nil {
				return err
			}
		}
		if err := q.setSetting(store.SettingSetupComplete, "true"); err != nil {
			return err
		}
		_, err = q.exec(`DELETE FROM settings WHERE key = ?`, store.SettingSetupTokenHash)
		return err
	})
}

const userCols = `id, email, role, status, opaque_record, kdf_params, wrapped_vault_key,
	public_key, wrapped_private_key, created_at, updated_at`

func scanUser(sc interface{ Scan(...any) error }) (*store.User, error) {
	var u store.User
	var kdf []byte
	err := sc.Scan(&u.ID, &u.Email, &u.Role, &u.Status, &u.OpaqueRecord, &kdf, &u.WrappedVaultKey,
		&u.PublicKey, &u.WrappedPrivateKey, scanTime{&u.CreatedAt}, scanTime{&u.UpdatedAt})
	if err != nil {
		return nil, err
	}
	u.KDFParams = kdf
	return &u, nil
}

func (q q) insertUser(u *store.User) error {
	if u.ID == "" {
		u.ID = NewID()
	}
	now := Now()
	u.CreatedAt, u.UpdatedAt = now, now
	_, err := q.exec(`INSERT INTO users (`+userCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Email, u.Role, u.Status, u.OpaqueRecord, string(u.KDFParams), u.WrappedVaultKey,
		u.PublicKey, u.WrappedPrivateKey, q.t(now), q.t(now))
	if q.d.IsUniqueViolation(err) {
		return store.ErrExists
	}
	return err
}

func (s *Store) CreateUser(ctx context.Context, u *store.User, inviteID string) error {
	return s.tx(ctx, "", func(q q) error {
		if inviteID != "" {
			now := Now()
			n, err := q.execN(`UPDATE invites SET used_at = ?
				WHERE id = ? AND used_at IS NULL AND expires_at > ?`, q.t(now), inviteID, q.t(now))
			if err != nil {
				return err
			}
			if n != 1 {
				return store.ErrInviteInvalid
			}
		}
		return q.insertUser(u)
	})
}

func (s *Store) GetUserByID(ctx context.Context, id string) (*store.User, error) {
	if !ValidID(id) {
		return nil, store.ErrNotFound
	}
	u, err := scanUser(s.conn(ctx).row(`SELECT `+userCols+` FROM users WHERE id = ?`, id))
	return u, notFound(err)
}

func (s *Store) GetUserByEmail(ctx context.Context, email string) (*store.User, error) {
	u, err := scanUser(s.conn(ctx).row(`SELECT `+userCols+` FROM users WHERE email = ?`, email))
	return u, notFound(err)
}

func (s *Store) ListUsers(ctx context.Context) ([]store.User, error) {
	rows, err := s.conn(ctx).query(`SELECT ` + userCols + ` FROM users ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

func (s *Store) SetUserStatus(ctx context.Context, id, status string) error {
	if !ValidID(id) {
		return store.ErrNotFound
	}
	return s.tx(ctx, "", func(q q) error {
		n, err := q.execN(`UPDATE users SET status = ?, updated_at = ? WHERE id = ?`, status, q.t(Now()), id)
		if err != nil {
			return err
		}
		if n == 0 {
			return store.ErrNotFound
		}
		if status == store.StatusDisabled {
			_, err = q.exec(`DELETE FROM sessions WHERE user_id = ?`, id)
		}
		return err
	})
}

func (s *Store) SetUserRole(ctx context.Context, id, role string) error {
	if !ValidID(id) {
		return store.ErrNotFound
	}
	q := s.conn(ctx)
	n, err := q.execN(`UPDATE users SET role = ?, updated_at = ? WHERE id = ?`, role, q.t(Now()), id)
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) ChangePassword(ctx context.Context, userID, keepSessionID string, opaqueRecord, kdfParams, wrappedVaultKey, wrappedPrivateKey []byte) error {
	return s.tx(ctx, "", func(q q) error {
		var n int64
		var err error
		if wrappedPrivateKey != nil {
			n, err = q.execN(`UPDATE users SET opaque_record = ?, kdf_params = ?, wrapped_vault_key = ?,
				wrapped_private_key = ?, updated_at = ? WHERE id = ?`,
				opaqueRecord, string(kdfParams), wrappedVaultKey, wrappedPrivateKey, q.t(Now()), userID)
		} else {
			n, err = q.execN(`UPDATE users SET opaque_record = ?, kdf_params = ?, wrapped_vault_key = ?,
				updated_at = ? WHERE id = ?`,
				opaqueRecord, string(kdfParams), wrappedVaultKey, q.t(Now()), userID)
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return store.ErrNotFound
		}
		_, err = q.exec(`DELETE FROM sessions WHERE user_id = ? AND id <> ?`, userID, keepSessionID)
		return err
	})
}

func (s *Store) DeleteUser(ctx context.Context, id string) error {
	if !ValidID(id) {
		return store.ErrNotFound
	}
	return s.tx(ctx, "", func(q q) error {
		seq, err := q.nextSeq()
		if err != nil {
			return err
		}
		// Others who could see this user's items must sync their removal.
		if _, err := q.exec(`INSERT INTO item_tombstones (user_id, item_id, seq)
			SELECT a.user_id, a.item_id, ? FROM item_access a
			WHERE a.owner_id = ? AND a.user_id <> ?
			ON CONFLICT (user_id, item_id) DO UPDATE SET seq = excluded.seq`, seq, id, id); err != nil {
			return err
		}
		n, err := q.execN(`DELETE FROM users WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n == 0 {
			return store.ErrNotFound
		}
		return nil
	})
}

const inviteCols = `id, email, token_hash, created_by, created_at, expires_at, used_at`

func scanInvite(sc interface{ Scan(...any) error }) (*store.Invite, error) {
	var inv store.Invite
	var createdBy sql.NullString
	err := sc.Scan(&inv.ID, &inv.Email, &inv.TokenHash, &createdBy, scanTime{&inv.CreatedAt},
		scanTime{&inv.ExpiresAt}, scanNullTime{&inv.UsedAt})
	inv.CreatedBy = createdBy.String
	return &inv, err
}

func (s *Store) CreateInvite(ctx context.Context, inv *store.Invite) error {
	if inv.ID == "" {
		inv.ID = NewID()
	}
	inv.CreatedAt = Now()
	q := s.conn(ctx)
	_, err := q.exec(`INSERT INTO invites (`+inviteCols+`) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		inv.ID, inv.Email, inv.TokenHash, nullString(inv.CreatedBy), q.t(inv.CreatedAt), q.t(inv.ExpiresAt), q.nt(inv.UsedAt))
	if s.d.IsUniqueViolation(err) {
		return store.ErrExists
	}
	return err
}

func (s *Store) GetInviteByTokenHash(ctx context.Context, hash []byte) (*store.Invite, error) {
	inv, err := scanInvite(s.conn(ctx).row(`SELECT `+inviteCols+` FROM invites WHERE token_hash = ?`, hash))
	if err != nil {
		return nil, notFound(err)
	}
	return inv, nil
}

func (s *Store) ListInvites(ctx context.Context) ([]store.Invite, error) {
	rows, err := s.conn(ctx).query(`SELECT ` + inviteCols + ` FROM invites ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Invite
	for rows.Next() {
		inv, err := scanInvite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *inv)
	}
	return out, rows.Err()
}

func (s *Store) DeleteInvite(ctx context.Context, id string) error {
	if !ValidID(id) {
		return store.ErrNotFound
	}
	n, err := s.conn(ctx).execN(`DELETE FROM invites WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}
