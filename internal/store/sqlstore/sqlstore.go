// Package sqlstore holds the SQL shared by the Postgres and SQLite stores.
// Queries are written with ? placeholders and rebound per dialect. Dialect
// differences (placeholders, time encoding, error codes, row-level security)
// are isolated behind the Dialect interface.
package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/steveljko/passlatch/internal/store"
	"github.com/steveljko/passlatch/internal/store/migrations"
)

// Dialect captures what differs between databases.
type Dialect interface {
	Name() migrations.Dialect
	// Rebind converts ? placeholders into the dialect's form.
	Rebind(q string) string
	// Time encodes a time for binding.
	Time(t time.Time) any
	// SetActor scopes a transaction to a user for row-level security. An
	// empty userID means maintenance work that may see every row.
	SetActor(ctx context.Context, tx *sql.Tx, userID string) error
	IsUniqueViolation(err error) bool
}

// Store implements store.Store on a *sql.DB.
type Store struct {
	db       *sql.DB
	d        Dialect
	migrated atomic.Bool
}

var _ store.Store = (*Store)(nil)

// New wraps an open database. Migrations must already have been applied.
func New(db *sql.DB, d Dialect) *Store { return &Store{db: db, d: d} }

// DB exposes the underlying handle for tests and tooling.
func (s *Store) DB() *sql.DB { return s.db }

func (s *Store) Close() error { return s.db.Close() }

// Ready checks the database is reachable and fully migrated.
func (s *Store) Ready(ctx context.Context) error {
	if err := s.db.PingContext(ctx); err != nil {
		return fmt.Errorf("database unreachable: %w", err)
	}
	if s.migrated.Load() {
		return nil
	}
	if err := migrations.Check(ctx, s.db, s.d.Name()); err != nil {
		return err
	}
	s.migrated.Store(true)
	return nil
}

// NewID returns a new UUIDv7 string.
func NewID() string { return uuid.Must(uuid.NewV7()).String() }

// Now returns the current UTC time at the precision both databases keep.
func Now() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }

// q runs queries against a transaction or the database with rebinding.
type q struct {
	ex interface {
		ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
		QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
		QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	}
	d   Dialect
	ctx context.Context
}

func (q q) exec(query string, args ...any) (sql.Result, error) {
	return q.ex.ExecContext(q.ctx, q.d.Rebind(query), args...)
}

func (q q) execN(query string, args ...any) (int64, error) {
	res, err := q.exec(query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (q q) query(query string, args ...any) (*sql.Rows, error) {
	return q.ex.QueryContext(q.ctx, q.d.Rebind(query), args...)
}

func (q q) row(query string, args ...any) *sql.Row {
	return q.ex.QueryRowContext(q.ctx, q.d.Rebind(query), args...)
}

func (q q) t(t time.Time) any { return q.d.Time(t) }

func (q q) nt(t *time.Time) any {
	if t == nil {
		return nil
	}
	return q.d.Time(*t)
}

// nextSeq allocates the next sync sequence number. The row lock it takes is
// held until commit, so sequence order equals commit order.
func (q q) nextSeq() (int64, error) {
	var v int64
	err := q.row(`UPDATE counters SET value = value + 1 WHERE name = 'sync' RETURNING value`).Scan(&v)
	return v, err
}

func (s *Store) conn(ctx context.Context) q { return q{ex: s.db, d: s.d, ctx: ctx} }

// tx runs fn in a transaction scoped to actor (see Dialect.SetActor).
func (s *Store) tx(ctx context.Context, actor string, fn func(q) error) (err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err = s.d.SetActor(ctx, tx, actor); err != nil {
		return err
	}
	if err = fn(q{ex: tx, d: s.d, ctx: ctx}); err != nil {
		return err
	}
	return tx.Commit()
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	return err
}

// ValidID reports whether s is a UUID in canonical form.
func ValidID(s string) bool {
	u, err := uuid.Parse(s)
	return err == nil && u.String() == strings.ToLower(s) && len(s) == 36
}

// scanTime scans a timestamp stored natively or as text.
type scanTime struct{ t *time.Time }

func (s scanTime) Scan(v any) error {
	t, err := parseTime(v)
	if err != nil {
		return err
	}
	if t == nil {
		return errors.New("unexpected NULL time")
	}
	*s.t = *t
	return nil
}

type scanNullTime struct{ t **time.Time }

func (s scanNullTime) Scan(v any) error {
	t, err := parseTime(v)
	if err != nil {
		return err
	}
	*s.t = t
	return nil
}

func parseTime(v any) (*time.Time, error) {
	var str string
	switch x := v.(type) {
	case nil:
		return nil, nil
	case time.Time:
		t := x.UTC()
		return &t, nil
	case string:
		str = x
	case []byte:
		str = string(x)
	default:
		return nil, fmt.Errorf("cannot scan %T into time", v)
	}
	t, err := time.Parse(time.RFC3339Nano, str)
	if err != nil {
		return nil, err
	}
	t = t.UTC()
	return &t, nil
}

// SQLiteTimeFormat is fixed width so text comparison orders correctly.
const SQLiteTimeFormat = "2006-01-02T15:04:05.000000Z"
