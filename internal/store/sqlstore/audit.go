package sqlstore

import (
	"context"
	"database/sql"
	"time"

	"github.com/steveljko/passlatch/internal/store"
)

func (s *Store) AppendAudit(ctx context.Context, e *store.AuditEvent) error {
	if e.ID == "" {
		e.ID = NewID()
	}
	if e.At.IsZero() {
		e.At = Now()
	}
	q := s.conn(ctx)
	_, err := q.exec(`INSERT INTO audit_events (id, user_id, target_user_id, item_id, action, at, ip)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		e.ID, nullString(e.UserID), nullString(e.TargetUserID), nullString(e.ItemID), e.Action, q.t(e.At), e.IP)
	return err
}

func (s *Store) ListAudit(ctx context.Context, f store.AuditFilter) ([]store.AuditEvent, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	before := f.Before
	if before.IsZero() {
		before = time.Now().Add(time.Hour)
	}
	q := s.conn(ctx)
	var rows *sql.Rows
	var err error
	const cols = `SELECT id, user_id, target_user_id, item_id, action, at, ip FROM audit_events`
	if f.UserID != "" {
		rows, err = q.query(cols+` WHERE (user_id = ? OR target_user_id = ?) AND at < ? ORDER BY at DESC, id DESC LIMIT ?`,
			f.UserID, f.UserID, q.t(before), f.Limit)
	} else {
		rows, err = q.query(cols+` WHERE at < ? ORDER BY at DESC, id DESC LIMIT ?`, q.t(before), f.Limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.AuditEvent
	for rows.Next() {
		var e store.AuditEvent
		var uid, tid, iid sql.NullString
		if err := rows.Scan(&e.ID, &uid, &tid, &iid, &e.Action, scanTime{&e.At}, &e.IP); err != nil {
			return nil, err
		}
		e.UserID, e.TargetUserID, e.ItemID = uid.String, tid.String, iid.String
		out = append(out, e)
	}
	return out, rows.Err()
}
