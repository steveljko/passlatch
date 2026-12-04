// Package sqlite opens the SQLite store using the pure-Go modernc.org/sqlite
// driver, so the binary builds with CGO_ENABLED=0.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/steveljko/passlatch/internal/store/migrations"
	"github.com/steveljko/passlatch/internal/store/sqlstore"
)

type dialect struct{}

func (dialect) Name() migrations.Dialect { return migrations.SQLite }
func (dialect) Rebind(q string) string   { return q }
func (dialect) Time(t time.Time) any     { return t.UTC().Format(sqlstore.SQLiteTimeFormat) }

// SetActor is a no-op: SQLite has no row-level security, so the store
// enforces access in its queries.
func (dialect) SetActor(context.Context, *sql.Tx, string) error { return nil }

func (dialect) IsUniqueViolation(err error) bool {
	var se *sqlite.Error
	if !errors.As(err, &se) {
		return false
	}
	c := se.Code()
	return c == sqlite3.SQLITE_CONSTRAINT_UNIQUE || c == sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY
}

// OpenDB opens the database file with WAL, foreign keys and a busy timeout.
func OpenDB(path string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	v := url.Values{}
	v.Add("_pragma", "foreign_keys(1)")
	v.Add("_pragma", "journal_mode(WAL)")
	v.Add("_pragma", "busy_timeout(10000)")
	v.Add("_pragma", "synchronous(NORMAL)")
	// Temporary tables and indices stay in memory, so nothing is written
	// outside the data directory (the container root is read-only).
	v.Add("_pragma", "temp_store(MEMORY)")
	// Immediate transactions take the write lock up front, so concurrent
	// writers wait on the busy timeout instead of failing mid-transaction.
	v.Add("_txlock", "immediate")
	db, err := sql.Open("sqlite", "file:"+path+"?"+v.Encode())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	db.SetConnMaxIdleTime(5 * time.Minute)
	return db, nil
}

// Migrate applies pending migrations to the database at path.
func Migrate(ctx context.Context, path string) (int, error) {
	db, err := OpenDB(path)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	return migrations.Up(ctx, db, migrations.SQLite)
}

// Open opens the store, optionally applying migrations first.
func Open(ctx context.Context, path string, migrate bool) (*sqlstore.Store, error) {
	db, err := OpenDB(path)
	if err != nil {
		return nil, err
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// The database holds wrapped keys and OPAQUE records: keep it private.
	if err := os.Chmod(path, 0o600); err != nil {
		_ = db.Close()
		return nil, err
	}
	if migrate {
		if _, err := migrations.Up(ctx, db, migrations.SQLite); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	return sqlstore.New(db, dialect{}), nil
}
