// Package e2e runs the whole client flow against a real server, on every
// configured database, and checks that no plaintext reaches the database
// or the logs.
package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/steveljko/passlatch/internal/config"
	"github.com/steveljko/passlatch/internal/testclient"
)

type syncResp struct {
	Items   []testclient.Item `json:"items"`
	Removed []string          `json:"removed"`
	Cursor  string            `json:"cursor"`
	Reset   bool              `json:"reset"`
}

func TestEndToEnd(t *testing.T) {
	for _, driver := range testclient.Drivers() {
		t.Run(driver, func(t *testing.T) { run(t, driver) })
	}
}

func run(t *testing.T, driver string) {
	mb := make([]byte, 8)
	_, _ = rand.Read(mb)
	marker := "PLAINTEXT-MARKER-" + hex.EncodeToString(mb)
	secret := func(s string) string { return s + "-" + marker }

	env := testclient.Start(t, driver, nil)
	var leaks []string // values that must never show up in logs or the database

	// 1. Setup: claim the server with the token from the logs.
	setupToken := env.SetupToken()
	if !bytes.Contains(env.Logs.Bytes(), []byte(setupToken)) {
		t.Fatal("setup token must be printed on first start")
	}
	admin := env.Client("admin@example.com", secret("admin master password"))
	leaks = append(leaks, admin.Password)
	if r := admin.Setup(setupToken, "multi", testclient.PublicURL, "invite"); r.Status != 201 {
		t.Fatalf("setup: %d %s", r.Status, r.Body)
	}
	admin.MustLogin()

	// 2. OPAQUE sign-up through invites.
	alice := env.Client("alice@example.com", secret("alice master password"))
	bob := env.Client("bob@example.com", secret("bob master password"))
	leaks = append(leaks, alice.Password, bob.Password)
	for _, c := range []*testclient.Client{alice, bob} {
		var inv struct {
			Token string `json:"token"`
		}
		admin.Must(201, "POST", "/api/v1/admin/invites", map[string]any{"email": c.Email}, &inv)
		leaks = append(leaks, inv.Token)
		if r := c.SignUp(inv.Token); r.Status != 201 {
			t.Fatalf("sign-up %s: %d %s", c.Email, r.Status, r.Body)
		}
	}

	// 3. OPAQUE login; keys come back and unlock locally.
	si := alice.MustLogin()
	if si.Keys == nil || alice.VaultKey == nil {
		t.Fatal("login must return the wrapped keys")
	}
	bob.MustLogin()
	if r, _ := alice.Login("not the password"); r.Status != 401 {
		t.Fatalf("wrong password: %d", r.Status)
	}

	// 4. WebAuthn as the second factor, with a virtual authenticator.
	prfWrapped := bytes.Repeat([]byte{9}, 48)
	if r := alice.AddPasskey("virtual key", prfWrapped); r.Status != 201 {
		t.Fatalf("add passkey: %d %s", r.Status, r.Body)
	}
	alice.Must(204, "POST", "/api/v1/auth/logout", nil, nil)
	alice.CSRF = ""
	r, si := alice.Login(alice.Password)
	if r.Status != 200 || !si.MFARequired || si.Keys != nil {
		t.Fatalf("expected MFA step without keys: %d %+v", r.Status, si)
	}
	if r := alice.Do("GET", "/api/v1/items", nil); r.Status != 401 || r.ErrorCode() != "mfa_required" {
		t.Fatalf("pending session reached items: %d", r.Status)
	}
	preMFACookie := alice.SessionCookie()
	if r := alice.PasskeyLogin(); r.Status != 200 {
		t.Fatalf("passkey login: %d %s", r.Status, r.Body)
	}
	if alice.SessionCookie() == preMFACookie {
		t.Fatal("session token must rotate after the second factor")
	}
	// Passkey unlock on a full session returns the PRF-wrapped key.
	if r := alice.PasskeyLogin(); r.Status != 200 || !bytes.Contains(r.Body, []byte(`"prfWrappedKey"`)) {
		t.Fatalf("passkey unlock: %d %s", r.Status, r.Body)
	}

	// 5. Items: create, sync on a second device, update with a conflict.
	plaintext := fmt.Sprintf(`{"title":"Bank %s","username":"alice","password":"hunter2 %s","url":"https://bank.example/%s","notes":"%s","folder":"Finance %s","tags":["%s"]}`,
		marker, marker, marker, marker, marker, marker)
	ct, nonce, wrapped, itemKey := alice.EncryptItem(plaintext)
	var created testclient.Item
	alice.Must(201, "POST", "/api/v1/items", map[string]any{"ciphertext": ct, "nonce": nonce, "wrappedItemKey": wrapped}, &created)
	if created.Version != 1 || !bytes.Equal(created.Ciphertext, ct) || created.Size != len(ct) {
		t.Fatalf("created: %+v", created)
	}

	phone := env.Client(alice.Email, alice.Password)
	phone.Authn, phone.Cred = alice.Authn, alice.Cred
	phone.MustLogin()
	if r := phone.PasskeyLogin(); r.Status != 200 {
		t.Fatalf("phone mfa: %d %s", r.Status, r.Body)
	}
	var full syncResp
	phone.Must(200, "GET", "/api/v1/items", nil, &full)
	if len(full.Items) != 1 || phone.DecryptItem(&full.Items[0]) != plaintext {
		t.Fatal("second device cannot read the item")
	}

	ct2, n2 := testclient.EncryptWithKey(itemKey, plaintext+" v2")
	var v2 testclient.Item
	alice.Must(200, "PUT", "/api/v1/items/"+created.ID, map[string]any{"version": 1, "ciphertext": ct2, "nonce": n2}, &v2)
	if v2.Version != 2 {
		t.Fatal(v2.Version)
	}
	ct3, n3 := testclient.EncryptWithKey(itemKey, plaintext+" from phone")
	conflict := phone.Do("PUT", "/api/v1/items/"+created.ID, map[string]any{"version": 1, "ciphertext": ct3, "nonce": n3})
	if conflict.Status != 409 || conflict.ErrorCode() != "version_conflict" || !bytes.Contains(conflict.Body, []byte(`"currentVersion":2`)) {
		t.Fatalf("expected conflict: %d %s", conflict.Status, conflict.Body)
	}
	var delta syncResp
	phone.Must(200, "GET", "/api/v1/items?since="+full.Cursor, nil, &delta)
	if len(delta.Items) != 1 || delta.Items[0].Version != 2 || phone.DecryptItem(&delta.Items[0]) != plaintext+" v2" {
		t.Fatalf("delta sync: %+v", delta)
	}
	var v3 testclient.Item
	phone.Must(200, "PUT", "/api/v1/items/"+created.ID, map[string]any{"version": 2, "ciphertext": ct3, "nonce": n3}, &v3)

	// A second item, deleted, syncs as a deletion.
	dct, dn, dw, _ := alice.EncryptItem("to delete " + marker)
	var del testclient.Item
	alice.Must(201, "POST", "/api/v1/items", map[string]any{"ciphertext": dct, "nonce": dn, "wrappedItemKey": dw}, &del)
	var before syncResp
	phone.Must(200, "GET", "/api/v1/items?since="+delta.Cursor, nil, &before)
	alice.Must(204, "DELETE", "/api/v1/items/"+del.ID+"?version=1", nil, nil)
	var afterDel syncResp
	phone.Must(200, "GET", "/api/v1/items?since="+before.Cursor, nil, &afterDel)
	if len(afterDel.Items) != 1 || afterDel.Items[0].ID != del.ID || afterDel.Items[0].DeletedAt == nil {
		t.Fatalf("deletion not synced: %+v", afterDel)
	}

	// Batch import.
	var batch []map[string]any
	for i := range 5 {
		bct, bn, bw, _ := alice.EncryptItem(fmt.Sprintf("imported %d %s", i, marker))
		batch = append(batch, map[string]any{"ciphertext": bct, "nonce": bn, "wrappedItemKey": bw})
	}
	alice.Must(201, "POST", "/api/v1/items/batch", map[string]any{"items": batch}, nil)

	// 6. Share with Bob, change permission, revoke, rotate.
	var lookup struct {
		UserID    string `json:"userId"`
		PublicKey []byte `json:"publicKey"`
	}
	alice.Must(200, "POST", "/api/v1/users/lookup", map[string]any{"email": bob.Email}, &lookup)
	var bobStart syncResp
	bob.Must(200, "GET", "/api/v1/items", nil, &bobStart)
	alice.Must(201, "POST", "/api/v1/items/"+created.ID+"/access", map[string]any{
		"userId": lookup.UserID, "wrappedItemKey": alice.WrapFor(lookup.PublicKey, itemKey), "permission": "read"}, nil)
	var bobDelta syncResp
	bob.Must(200, "GET", "/api/v1/items?since="+bobStart.Cursor, nil, &bobDelta)
	if len(bobDelta.Items) != 1 || bob.DecryptItem(&bobDelta.Items[0]) != plaintext+" from phone" {
		t.Fatalf("bob cannot read the shared item: %+v", bobDelta)
	}
	ctB, nB := testclient.EncryptWithKey(itemKey, plaintext+" bob")
	if r := bob.Do("PUT", "/api/v1/items/"+created.ID, map[string]any{"version": 3, "ciphertext": ctB, "nonce": nB}); r.Status != 403 {
		t.Fatalf("read-only share accepted a write: %d", r.Status)
	}
	alice.Must(204, "PATCH", "/api/v1/items/"+created.ID+"/access/"+lookup.UserID, map[string]any{"permission": "edit"}, nil)
	bob.Must(200, "PUT", "/api/v1/items/"+created.ID, map[string]any{"version": 3, "ciphertext": ctB, "nonce": nB}, nil)
	if r := bob.Do("DELETE", "/api/v1/items/"+created.ID+"?version=4", nil); r.Status != 403 {
		t.Fatalf("editor deleted the item: %d", r.Status)
	}
	var acl struct {
		Access []struct {
			UserID     string `json:"userId"`
			Permission string `json:"permission"`
		} `json:"access"`
	}
	alice.Must(200, "GET", "/api/v1/items/"+created.ID+"/access", nil, &acl)
	if len(acl.Access) != 2 {
		t.Fatalf("acl: %+v", acl)
	}

	var bobBeforeRevoke syncResp
	bob.Must(200, "GET", "/api/v1/items", nil, &bobBeforeRevoke)
	alice.Must(204, "DELETE", "/api/v1/items/"+created.ID+"/access/"+lookup.UserID, nil, nil)
	var bobAfter syncResp
	bob.Must(200, "GET", "/api/v1/items?since="+bobBeforeRevoke.Cursor, nil, &bobAfter)
	if len(bobAfter.Removed) != 1 || bobAfter.Removed[0] != created.ID {
		t.Fatalf("revocation not synced: %+v", bobAfter)
	}
	if r := bob.Do("GET", "/api/v1/items/"+created.ID, nil); r.Status != 404 {
		t.Fatalf("revoked user still reads the item: %d", r.Status)
	}

	// Re-share, then rotate the item key leaving Bob out: one transaction.
	alice.Must(201, "POST", "/api/v1/items/"+created.ID+"/access", map[string]any{
		"userId": lookup.UserID, "wrappedItemKey": alice.WrapFor(lookup.PublicKey, itemKey), "permission": "read"}, nil)
	var cur testclient.Item
	alice.Must(200, "GET", "/api/v1/items/"+created.ID, nil, &cur)
	newKeyCT, newNonce, newWrapped, newKey := alice.EncryptItem(plaintext + " rotated")
	var rotated testclient.Item
	alice.Must(200, "POST", "/api/v1/items/"+created.ID+"/rotate", map[string]any{
		"version": cur.Version, "ciphertext": newKeyCT, "nonce": newNonce,
		"access": []map[string]any{{"userId": alice.UserID, "wrappedItemKey": newWrapped, "permission": "owner"}},
	}, &rotated)
	if rotated.Version != cur.Version+1 || alice.DecryptItem(&rotated) != plaintext+" rotated" {
		t.Fatalf("rotate: %+v", rotated)
	}
	_ = newKey
	if r := bob.Do("GET", "/api/v1/items/"+created.ID, nil); r.Status != 404 {
		t.Fatal("rotation must remove users left out")
	}

	// 7. Change the master password; other sessions are signed out.
	alice.MustLogin() // fresh OPAQUE login (refreshes this session in place)
	if r := alice.ChangePassword(secret("alice new master password")); r.Status != 204 {
		t.Fatalf("change password: %d %s", r.Status, r.Body)
	}
	leaks = append(leaks, alice.Password)
	if r := phone.Do("GET", "/api/v1/items", nil); r.Status != 401 {
		t.Fatalf("other device still signed in after password change: %d", r.Status)
	}
	old := env.Client(alice.Email, "")
	if r, _ := old.Login(phone.Password); r.Status != 401 {
		t.Fatal("old password still works")
	}
	fresh := env.Client(alice.Email, alice.Password)
	fresh.Authn, fresh.Cred = alice.Authn, alice.Cred
	if _, si := fresh.Login(alice.Password); si == nil || !si.MFARequired {
		t.Fatal("new password must work and still require the passkey")
	}
	if r := fresh.PasskeyLogin(); r.Status != 200 {
		t.Fatalf("mfa after password change: %d", r.Status)
	}
	var mine testclient.Item
	fresh.Must(200, "GET", "/api/v1/items/"+created.ID, nil, &mine)
	if fresh.DecryptItem(&mine) != plaintext+" rotated" {
		t.Fatal("vault key not preserved across password change")
	}

	// 8. Delete the account after a fresh sign-in.
	fresh.MustLogin()
	fresh.Must(204, "DELETE", "/api/v1/account", nil, nil)
	if r, _ := env.Client(alice.Email, alice.Password).Login(alice.Password); r.Status != 401 {
		t.Fatal("deleted account can still sign in")
	}
	if r := bob.Do("GET", "/api/v1/items/"+created.ID, nil); r.Status != 404 {
		t.Fatal("deleted user's items still visible")
	}

	// Collect bearer values seen during the run.
	for _, c := range []*testclient.Client{admin, bob} {
		leaks = append(leaks, c.SessionCookie(), c.CSRF)
	}

	// 9. Nothing secret in the database or the logs.
	logs := env.Logs.Bytes()
	if len(logs) == 0 {
		t.Fatal("no logs captured")
	}
	db := dumpDatabase(t, env, driver)
	for _, where := range []struct {
		name string
		data []byte
	}{{"logs", logs}, {"database", db}} {
		if bytes.Contains(where.data, []byte(marker)) {
			t.Errorf("plaintext marker found in %s", where.name)
		}
		for _, s := range leaks {
			if s != "" && bytes.Contains(where.data, []byte(s)) {
				t.Errorf("secret value %.12q… found in %s", s, where.name)
			}
		}
	}
	// Sanity check that the dump really contains the data we looked at.
	if !bytes.Contains(db, []byte(created.ID)) && !bytes.Contains(db, []byte(bobStart.Cursor)) {
		t.Log("note: deleted account rows are gone, as expected")
	}
	if !bytes.Contains(db, []byte("bob@example.com")) {
		t.Fatal("database dump looks empty; the leak check would be meaningless")
	}
}

// dumpDatabase returns every row of every table, plus for SQLite the raw
// database and WAL files, so the leak check also sees free pages.
func dumpDatabase(t *testing.T, env *testclient.Env, driver string) []byte {
	t.Helper()
	var out bytes.Buffer
	db := env.App.Store.DB()
	ctx := context.Background()
	tables := []string{"settings", "counters", "users", "invites", "devices", "sessions", "webauthn_creds",
		"items", "item_access", "item_tombstones", "audit_events"}
	for _, table := range tables {
		q := "SELECT * FROM " + table
		if driver == config.DriverPostgres && (table == "items" || table == "item_access") {
			// Row-level security hides rows without an actor; look at all.
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, "SELECT set_config('passlatch.bypass_rls', 'on', true)"); err != nil {
				t.Fatal(err)
			}
			dumpRows(t, &out, func() (rowsLike, error) { return tx.QueryContext(ctx, q) })
			_ = tx.Rollback()
			continue
		}
		dumpRows(t, &out, func() (rowsLike, error) { return db.QueryContext(ctx, q) })
	}
	if driver == config.DriverSQLite {
		for _, suffix := range []string{"", "-wal"} {
			b, err := os.ReadFile(filepath.Join(env.Config.DataDir, "passlatch.db"+suffix))
			if err == nil {
				out.Write(b)
			}
		}
	}
	return out.Bytes()
}

type rowsLike interface {
	Columns() ([]string, error)
	Next() bool
	Scan(...any) error
	Close() error
	Err() error
}

func dumpRows(t *testing.T, out *bytes.Buffer, query func() (rowsLike, error)) {
	t.Helper()
	rows, err := query()
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		for _, v := range vals {
			switch x := v.(type) {
			case []byte:
				out.Write(x)
			case string:
				out.WriteString(x)
			case int64:
				out.WriteString(strconv.FormatInt(x, 10))
			default:
				fmt.Fprint(out, x)
			}
			out.WriteByte('\n')
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}
