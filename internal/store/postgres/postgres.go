// Package postgres opens the PostgreSQL store through pgx.
package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/steveljko/passlatch/internal/store/migrations"
	"github.com/steveljko/passlatch/internal/store/sqlstore"
)

type dialect struct{}

func (dialect) Name() migrations.Dialect { return migrations.Postgres }
func (dialect) Time(t time.Time) any     { return t.UTC() }

// Rebind turns ? placeholders into $1, $2, ... The shared queries never
// contain a literal question mark.
func (dialect) Rebind(q string) string {
	var b strings.Builder
	b.Grow(len(q) + 16)
	n := 0
	for i := 0; i < len(q); i++ {
		if q[i] == '?' {
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			continue
		}
		b.WriteByte(q[i])
	}
	return b.String()
}

// SetActor sets the transaction-local settings read by the row-level
// security policies on items and item_access.
func (dialect) SetActor(ctx context.Context, tx *sql.Tx, userID string) error {
	if userID == "" {
		_, err := tx.ExecContext(ctx, `SELECT set_config('passlatch.bypass_rls', 'on', true)`)
		return err
	}
	_, err := tx.ExecContext(ctx, `SELECT set_config('passlatch.user_id', $1, true), set_config('passlatch.bypass_rls', 'off', true)`, userID)
	return err
}

func (dialect) IsUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// OpenDB opens a connection pool.
func OpenDB(url string) (*sql.DB, error) {
	db, err := sql.Open("pgx", url)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	db.SetConnMaxIdleTime(5 * time.Minute)
	return db, nil
}

// Migrate applies pending migrations.
func Migrate(ctx context.Context, url string) (int, error) {
	db, err := OpenDB(url)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	return migrations.Up(ctx, db, migrations.Postgres)
}

// Open opens the store, optionally applying migrations first.
func Open(ctx context.Context, url string, migrate bool) (*sqlstore.Store, error) {
	db, err := OpenDB(url)
	if err != nil {
		return nil, err
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open postgres: %w", err)
	}
	if migrate {
		if _, err := migrations.Up(ctx, db, migrations.Postgres); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	return sqlstore.New(db, dialect{}), nil
}

var _ = stdlib.GetDefaultDriver // registers the "pgx" database/sql driver
