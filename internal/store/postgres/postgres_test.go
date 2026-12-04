package postgres_test

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/steveljko/passlatch/internal/store"
	"github.com/steveljko/passlatch/internal/store/postgres"
	"github.com/steveljko/passlatch/internal/store/sqlstore"
	"github.com/steveljko/passlatch/internal/store/storetest"
)

// The suite needs PASSLATCH_TEST_DATABASE_URL pointing at a database the
// test user may create other databases from. Each test gets its own.
func adminURL(t *testing.T) string {
	u := os.Getenv("PASSLATCH_TEST_DATABASE_URL")
	if u == "" {
		t.Skip("PASSLATCH_TEST_DATABASE_URL not set")
	}
	return u
}

var dbN atomic.Int64

// NewTestDB creates an empty database and returns its URL.
func NewTestDB(t *testing.T) string {
	base := adminURL(t)
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	name := fmt.Sprintf("passlatch_test_%d_%d", time.Now().UnixNano(), dbN.Add(1))
	ctx := context.Background()
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a, err := sql.Open("pgx", base)
		if err != nil {
			return
		}
		defer a.Close()
		_, _ = a.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	return u.String()
}

func open(t *testing.T) *sqlstore.Store {
	s, err := postgres.Open(context.Background(), NewTestDB(t), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestSuite(t *testing.T) {
	storetest.Run(t, func(t *testing.T) store.Store { return open(t) })
}

// TestRowLevelSecurity checks the database itself refuses cross-user reads
// when the API checks are bypassed, provided the role is not a superuser.
func TestRowLevelSecurity(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	db := s.DB()
	var super bool
	if err := db.QueryRowContext(ctx, `SELECT rolsuper FROM pg_roles WHERE rolname = current_user`).Scan(&super); err != nil {
		t.Fatal(err)
	}
	if super {
		// Superusers bypass RLS. Run the check as a fresh ordinary role.
		role := fmt.Sprintf("pl_rls_%d", time.Now().UnixNano())
		var dbname string
		if err := db.QueryRowContext(ctx, `SELECT current_database()`).Scan(&dbname); err != nil {
			t.Fatal(err)
		}
		for _, stmt := range []string{
			`CREATE ROLE ` + role + ` NOSUPERUSER`,
			`GRANT SELECT ON items, item_access TO ` + role,
		} {
			if _, err := db.ExecContext(ctx, stmt); err != nil {
				t.Fatal(err)
			}
		}
		t.Cleanup(func() {
			_, _ = db.ExecContext(context.Background(), `DROP OWNED BY `+role)
			_, _ = db.ExecContext(context.Background(), `DROP ROLE `+role)
		})
		mkUsersAndCheck(t, s, func(tx *sql.Tx) {
			if _, err := tx.ExecContext(ctx, `SET LOCAL ROLE `+role); err != nil {
				t.Fatal(err)
			}
		})
		return
	}
	mkUsersAndCheck(t, s, func(*sql.Tx) {})
}

func mkUsersAndCheck(t *testing.T, s *sqlstore.Store, asRole func(*sql.Tx)) {
	ctx := context.Background()
	mk := func(email string) *store.User {
		u := &store.User{Email: email, Role: store.RoleUser, Status: store.StatusActive, OpaqueRecord: []byte("r"),
			KDFParams: []byte(`{}`), WrappedVaultKey: []byte("w"), PublicKey: []byte("p"), WrappedPrivateKey: []byte("q")}
		if err := s.CreateUser(ctx, u, ""); err != nil {
			t.Fatal(err)
		}
		return u
	}
	alice, bob := mk("alice@example.com"), mk("bob@example.com")
	if _, err := s.CreateItems(ctx, alice.ID, []store.NewItem{{Ciphertext: []byte("c"), Nonce: []byte("n"), WrappedItemKey: []byte("k")}}, 10); err != nil {
		t.Fatal(err)
	}
	count := func(userID string) int {
		tx, err := s.DB().BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		asRole(tx)
		if userID != "" {
			if _, err := tx.ExecContext(ctx, `SELECT set_config('passlatch.user_id', $1, true)`, userID); err != nil {
				t.Fatal(err)
			}
		}
		var n int
		// A query without any user filter: only RLS limits the rows.
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM items`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		var m int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM item_access`).Scan(&m); err != nil {
			t.Fatal(err)
		}
		if n != m {
			t.Fatalf("items %d vs access %d", n, m)
		}
		return n
	}
	if n := count(alice.ID); n != 1 {
		t.Fatalf("alice sees %d", n)
	}
	if n := count(bob.ID); n != 0 {
		t.Fatalf("bob sees %d items through RLS", n)
	}
	if n := count(""); n != 0 {
		t.Fatalf("no actor sees %d items", n)
	}
}
