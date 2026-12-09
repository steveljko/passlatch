package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/steveljko/passlatch/internal/store"
)

func (s *Store) UpsertDevice(ctx context.Context, d *store.Device) (bool, error) {
	created := false
	err := s.tx(ctx, "", func(q q) error {
		now := Now()
		if d.ID != "" && ValidID(d.ID) {
			var name string
			var createdAt time.Time
			err := q.row(`SELECT name, created_at FROM devices WHERE id = ? AND user_id = ?`, d.ID, d.UserID).
				Scan(&name, scanTime{&createdAt})
			if err == nil {
				if d.Name == "" {
					d.Name = name
				}
				d.CreatedAt, d.LastSeenAt = createdAt, now
				_, err = q.exec(`UPDATE devices SET name = ?, last_seen_at = ? WHERE id = ?`, d.Name, q.t(now), d.ID)
				return err
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}
		}
		// Unknown or foreign device IDs always get a fresh server-side ID.
		d.ID = NewID()
		if d.Name == "" {
			d.Name = "Unknown device"
		}
		d.CreatedAt, d.LastSeenAt = now, now
		created = true
		_, err := q.exec(`INSERT INTO devices (id, user_id, name, created_at, last_seen_at) VALUES (?, ?, ?, ?, ?)`,
			d.ID, d.UserID, d.Name, q.t(now), q.t(now))
		return err
	})
	return created, err
}

func (s *Store) ListDevices(ctx context.Context, userID string) ([]store.Device, error) {
	rows, err := s.conn(ctx).query(`SELECT id, user_id, name, created_at, last_seen_at FROM devices
		WHERE user_id = ? ORDER BY last_seen_at DESC, id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Device
	for rows.Next() {
		var d store.Device
		if err := rows.Scan(&d.ID, &d.UserID, &d.Name, scanTime{&d.CreatedAt}, scanTime{&d.LastSeenAt}); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) DeleteDevice(ctx context.Context, userID, id string) error {
	if !ValidID(id) {
		return store.ErrNotFound
	}
	n, err := s.conn(ctx).execN(`DELETE FROM devices WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

const sessionCols = `id, user_id, token_hash, device_id, mfa_pending, authenticated_at, created_at,
	last_seen_at, expires_at, ip, user_agent`

func scanSession(sc interface{ Scan(...any) error }) (*store.Session, error) {
	var x store.Session
	err := sc.Scan(&x.ID, &x.UserID, &x.TokenHash, &x.DeviceID, &x.MFAPending, scanTime{&x.AuthenticatedAt},
		scanTime{&x.CreatedAt}, scanTime{&x.LastSeenAt}, scanTime{&x.ExpiresAt}, &x.IP, &x.UserAgent)
	return &x, err
}

func (s *Store) CreateSession(ctx context.Context, x *store.Session) error {
	if x.ID == "" {
		x.ID = NewID()
	}
	q := s.conn(ctx)
	_, err := q.exec(`INSERT INTO sessions (`+sessionCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		x.ID, x.UserID, x.TokenHash, x.DeviceID, x.MFAPending, q.t(x.AuthenticatedAt), q.t(x.CreatedAt),
		q.t(x.LastSeenAt), q.t(x.ExpiresAt), x.IP, x.UserAgent)
	return err
}

func (s *Store) GetSessionByTokenHash(ctx context.Context, hash []byte) (*store.Session, error) {
	x, err := scanSession(s.conn(ctx).row(`SELECT `+sessionCols+` FROM sessions WHERE token_hash = ?`, hash))
	if err != nil {
		return nil, notFound(err)
	}
	return x, nil
}

func (s *Store) TouchSession(ctx context.Context, id string, lastSeen time.Time) error {
	q := s.conn(ctx)
	_, err := q.exec(`UPDATE sessions SET last_seen_at = ? WHERE id = ?`, q.t(lastSeen), id)
	if err != nil {
		return err
	}
	_, err = q.exec(`UPDATE devices SET last_seen_at = ? WHERE id = (SELECT device_id FROM sessions WHERE id = ?)`,
		q.t(lastSeen), id)
	return err
}

func (s *Store) PromoteSession(ctx context.Context, id string, newTokenHash []byte, at, expiresAt time.Time) error {
	q := s.conn(ctx)
	n, err := q.execN(`UPDATE sessions SET token_hash = ?, mfa_pending = ?, authenticated_at = ?, last_seen_at = ?,
		expires_at = ? WHERE id = ? AND mfa_pending = ?`, newTokenHash, false, q.t(at), q.t(at), q.t(expiresAt), id, true)
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) MarkSessionAuthenticated(ctx context.Context, id string, at time.Time) error {
	q := s.conn(ctx)
	_, err := q.exec(`UPDATE sessions SET authenticated_at = ? WHERE id = ?`, q.t(at), id)
	return err
}

func (s *Store) ListSessions(ctx context.Context, userID string) ([]store.Session, error) {
	rows, err := s.conn(ctx).query(`SELECT `+sessionCols+` FROM sessions WHERE user_id = ?
		ORDER BY last_seen_at DESC, id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Session
	for rows.Next() {
		x, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *x)
	}
	return out, rows.Err()
}

func (s *Store) DeleteSession(ctx context.Context, userID, id string) error {
	if !ValidID(id) {
		return store.ErrNotFound
	}
	n, err := s.conn(ctx).execN(`DELETE FROM sessions WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) DeleteOtherSessions(ctx context.Context, userID, keepID string) (int, error) {
	n, err := s.conn(ctx).execN(`DELETE FROM sessions WHERE user_id = ? AND id <> ?`, userID, keepID)
	return int(n), err
}

func (s *Store) DeleteUserSessions(ctx context.Context, userID string) error {
	_, err := s.conn(ctx).exec(`DELETE FROM sessions WHERE user_id = ?`, userID)
	return err
}

func (s *Store) DeleteExpiredSessions(ctx context.Context, now time.Time, idle time.Duration) (int, error) {
	q := s.conn(ctx)
	n, err := q.execN(`DELETE FROM sessions WHERE expires_at < ? OR last_seen_at < ?`,
		q.t(now), q.t(now.Add(-idle)))
	return int(n), err
}

const credCols = `id, user_id, credential_id, public_key, sign_count, transports, record,
	prf_wrapped_key, prf_wrapped_secret_key, name, created_at, last_used_at` // #nosec G101 -- column names, not credentials

func (s *Store) AddWebAuthnCredential(ctx context.Context, c *store.WebAuthnCredential) error {
	if c.ID == "" {
		c.ID = NewID()
	}
	c.CreatedAt = Now()
	tr, err := json.Marshal(nonNil(c.Transports))
	if err != nil {
		return err
	}
	q := s.conn(ctx)
	_, err = q.exec(`INSERT INTO webauthn_creds (`+credCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, c.UserID, c.CredentialID, c.PublicKey, int64(c.SignCount), string(tr), c.Record,
		c.PRFWrappedKey, c.PRFWrappedSecretKey, c.Name, q.t(c.CreatedAt), q.nt(c.LastUsedAt))
	if s.d.IsUniqueViolation(err) {
		return store.ErrExists
	}
	return err
}

func (s *Store) ListWebAuthnCredentials(ctx context.Context, userID string) ([]store.WebAuthnCredential, error) {
	rows, err := s.conn(ctx).query(`SELECT `+credCols+` FROM webauthn_creds WHERE user_id = ?
		ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.WebAuthnCredential
	for rows.Next() {
		var c store.WebAuthnCredential
		var signCount int64
		var tr string
		if err := rows.Scan(&c.ID, &c.UserID, &c.CredentialID, &c.PublicKey, &signCount, &tr, &c.Record,
			&c.PRFWrappedKey, &c.PRFWrappedSecretKey, &c.Name, scanTime{&c.CreatedAt}, scanNullTime{&c.LastUsedAt}); err != nil {
			return nil, err
		}
		c.SignCount = uint32(signCount) // #nosec G115 -- stored from a uint32
		if err := json.Unmarshal([]byte(tr), &c.Transports); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) UpdateWebAuthnCredentialUse(ctx context.Context, userID, id string, signCount uint32, record []byte, at time.Time) error {
	q := s.conn(ctx)
	n, err := q.execN(`UPDATE webauthn_creds SET sign_count = ?, record = ?, last_used_at = ?
		WHERE id = ? AND user_id = ?`, int64(signCount), record, q.t(at), id, userID)
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) SetWebAuthnPRF(ctx context.Context, userID, id string, prfWrappedKey, prfWrappedSecretKey []byte) error {
	if !ValidID(id) {
		return store.ErrNotFound
	}
	n, err := s.conn(ctx).execN(`UPDATE webauthn_creds SET prf_wrapped_key = ?, prf_wrapped_secret_key = ?
		WHERE id = ? AND user_id = ?`, prfWrappedKey, prfWrappedSecretKey, id, userID)
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) DeleteWebAuthnCredential(ctx context.Context, userID, id string) error {
	if !ValidID(id) {
		return store.ErrNotFound
	}
	n, err := s.conn(ctx).execN(`DELETE FROM webauthn_creds WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

func (s *Store) DeleteAllWebAuthnCredentials(ctx context.Context, userID string) error {
	_, err := s.conn(ctx).exec(`DELETE FROM webauthn_creds WHERE user_id = ?`, userID)
	return err
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (s *Store) SetTOTP(ctx context.Context, t *store.TOTP) error {
	t.CreatedAt = Now()
	return s.tx(ctx, t.UserID, func(q q) error {
		if _, err := q.exec(`DELETE FROM totp_creds WHERE user_id = ?`, t.UserID); err != nil {
			return err
		}
		_, err := q.exec(`INSERT INTO totp_creds (user_id, secret, last_step, created_at) VALUES (?, ?, ?, ?)`,
			t.UserID, t.Secret, t.LastStep, q.t(t.CreatedAt))
		return err
	})
}

func (s *Store) GetTOTP(ctx context.Context, userID string) (*store.TOTP, error) {
	if !ValidID(userID) {
		return nil, store.ErrNotFound
	}
	t := &store.TOTP{}
	err := s.conn(ctx).row(`SELECT user_id, secret, last_step, created_at FROM totp_creds WHERE user_id = ?`, userID).
		Scan(&t.UserID, &t.Secret, &t.LastStep, scanTime{&t.CreatedAt})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return t, nil
}

func (s *Store) UseTOTPStep(ctx context.Context, userID string, step int64) error {
	q := s.conn(ctx)
	n, err := q.execN(`UPDATE totp_creds SET last_step = ? WHERE user_id = ? AND last_step < ?`, step, userID, step)
	if err != nil {
		return err
	}
	if n == 1 {
		return nil
	}
	if _, err := s.GetTOTP(ctx, userID); err != nil {
		return err
	}
	return store.ErrExists
}

func (s *Store) DeleteTOTP(ctx context.Context, userID string) error {
	_, err := s.conn(ctx).exec(`DELETE FROM totp_creds WHERE user_id = ?`, userID)
	return err
}
