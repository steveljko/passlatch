// Package storetest is the integration suite every store implementation must
// pass. The Postgres and SQLite packages run it against real databases.
package storetest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/steveljko/passlatch/internal/store"
	"github.com/steveljko/passlatch/internal/store/sqlstore"
)

// Factory returns a fresh, migrated, empty store.
type Factory func(t *testing.T) store.Store

// Run runs the whole suite.
func Run(t *testing.T, newStore Factory) {
	tests := map[string]func(*testing.T, store.Store){
		"Settings":           testSettings,
		"Setup":              testSetup,
		"Users":              testUsers,
		"Invites":            testInvites,
		"SessionsDevices":    testSessionsDevices,
		"WebAuthn":           testWebAuthn,
		"TOTP":               testTOTP,
		"ItemsVersioning":    testItemsVersioning,
		"ItemLimits":         testItemLimits,
		"Sync":               testSync,
		"Sharing":            testSharing,
		"RotateItemKey":      testRotate,
		"DeleteUser":         testDeleteUser,
		"Purge":              testPurge,
		"Audit":              testAudit,
		"ConcurrentUpdates":  testConcurrentUpdates,
		"BlobsUnchanged":     testBlobsUnchanged,
		"ChangePassword":     testChangePassword,
		"InvalidIDsNotFound": testInvalidIDs,
	}
	names := make([]string, 0, len(tests))
	for n := range tests {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		t.Run(n, func(t *testing.T) { tests[n](t, newStore(t)) })
	}
}

var userN int

func mkUser(t *testing.T, s store.Store, role string) *store.User {
	t.Helper()
	userN++
	u := &store.User{
		Email:             fmt.Sprintf("user%d-%d@example.com", userN, time.Now().UnixNano()),
		Role:              role,
		Status:            store.StatusActive,
		OpaqueRecord:      []byte("record"),
		KDFParams:         []byte(`{"algorithm":"argon2id","memory":65536,"iterations":3,"parallelism":4}`),
		WrappedVaultKey:   []byte("wvk"),
		PublicKey:         []byte("pk"),
		WrappedPrivateKey: []byte("wpk"),
	}
	if err := s.CreateUser(context.Background(), u, ""); err != nil {
		t.Fatal(err)
	}
	return u
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t *testing.T, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("want %v, got %v", target, err)
	}
}

func newItem(ct string) store.NewItem {
	return store.NewItem{Ciphertext: []byte(ct), Nonce: []byte("nonce-123456"), WrappedItemKey: []byte("wik-" + ct)}
}

func testSettings(t *testing.T, s store.Store) {
	ctx := context.Background()
	_, err := s.GetSetting(ctx, "x")
	wantErr(t, err, store.ErrNotFound)
	must(t, s.SetSetting(ctx, "x", "1"))
	must(t, s.SetSetting(ctx, "x", "2"))
	v, err := s.GetSetting(ctx, "x")
	must(t, err)
	if v != "2" {
		t.Fatal(v)
	}
	must(t, s.DeleteSetting(ctx, "x"))
	_, err = s.GetSetting(ctx, "x")
	wantErr(t, err, store.ErrNotFound)
	must(t, s.Ready(ctx))
}

func testSetup(t *testing.T, s store.Store) {
	ctx := context.Background()
	must(t, s.SetSetting(ctx, store.SettingSetupTokenHash, "abc"))
	admin := &store.User{Email: "admin@example.com", Role: store.RoleAdmin, Status: store.StatusActive,
		OpaqueRecord: []byte("r"), KDFParams: []byte(`{}`), WrappedVaultKey: []byte("w"), PublicKey: []byte("p"), WrappedPrivateKey: []byte("q")}
	must(t, s.CompleteSetup(ctx, map[string]string{store.SettingMode: "multi"}, admin))
	if v, _ := s.GetSetting(ctx, store.SettingMode); v != "multi" {
		t.Fatal("mode not stored")
	}
	if _, err := s.GetSetting(ctx, store.SettingSetupTokenHash); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("setup token hash must be destroyed")
	}
	again := *admin
	again.ID, again.Email = "", "other@example.com"
	wantErr(t, s.CompleteSetup(ctx, nil, &again), store.ErrExists)
}

func testUsers(t *testing.T, s store.Store) {
	ctx := context.Background()
	u := mkUser(t, s, store.RoleUser)
	if !sqlstore.ValidID(u.ID) {
		t.Fatal("bad id", u.ID)
	}
	got, err := s.GetUserByEmail(ctx, u.Email)
	must(t, err)
	if got.ID != u.ID || string(got.WrappedVaultKey) != "wvk" || got.CreatedAt.IsZero() {
		t.Fatalf("%+v", got)
	}
	if !got.CreatedAt.Equal(u.CreatedAt) {
		t.Fatalf("time round trip: %v vs %v", got.CreatedAt, u.CreatedAt)
	}
	dup := *u
	dup.ID = ""
	wantErr(t, s.CreateUser(ctx, &dup, ""), store.ErrExists)
	_, err = s.GetUserByEmail(ctx, "nobody@example.com")
	wantErr(t, err, store.ErrNotFound)

	must(t, s.SetUserStatus(ctx, u.ID, store.StatusDisabled))
	got, _ = s.GetUserByID(ctx, u.ID)
	if got.Status != store.StatusDisabled {
		t.Fatal("status")
	}
	users, err := s.ListUsers(ctx)
	must(t, err)
	if len(users) != 1 {
		t.Fatal(len(users))
	}
}

func testInvites(t *testing.T, s store.Store) {
	ctx := context.Background()
	admin := mkUser(t, s, store.RoleAdmin)
	inv := &store.Invite{Email: "new@example.com", TokenHash: []byte("hash-1"), CreatedBy: admin.ID,
		ExpiresAt: time.Now().Add(time.Hour)}
	must(t, s.CreateInvite(ctx, inv))
	got, err := s.GetInviteByTokenHash(ctx, []byte("hash-1"))
	must(t, err)
	if got.ID != inv.ID || got.UsedAt != nil {
		t.Fatalf("%+v", got)
	}
	u := &store.User{Email: "new@example.com", Role: store.RoleUser, Status: store.StatusActive,
		OpaqueRecord: []byte("r"), KDFParams: []byte(`{}`), WrappedVaultKey: []byte("w"), PublicKey: []byte("p"), WrappedPrivateKey: []byte("q")}
	must(t, s.CreateUser(ctx, u, inv.ID))
	u2 := *u
	u2.ID, u2.Email = "", "again@example.com"
	wantErr(t, s.CreateUser(ctx, &u2, inv.ID), store.ErrInviteInvalid)

	expired := &store.Invite{Email: "x@example.com", TokenHash: []byte("hash-2"), ExpiresAt: time.Now().Add(-time.Minute)}
	must(t, s.CreateInvite(ctx, expired))
	wantErr(t, s.CreateUser(ctx, &u2, expired.ID), store.ErrInviteInvalid)

	list, err := s.ListInvites(ctx)
	must(t, err)
	if len(list) != 2 {
		t.Fatal(len(list))
	}
	must(t, s.DeleteInvite(ctx, expired.ID))
	wantErr(t, s.DeleteInvite(ctx, expired.ID), store.ErrNotFound)
}

func testSessionsDevices(t *testing.T, s store.Store) {
	ctx := context.Background()
	u := mkUser(t, s, store.RoleUser)
	d := &store.Device{UserID: u.ID, Name: "laptop"}
	created, err := s.UpsertDevice(ctx, d)
	must(t, err)
	if !created {
		t.Fatal("expected created")
	}
	d2 := &store.Device{ID: d.ID, UserID: u.ID}
	created, err = s.UpsertDevice(ctx, d2)
	must(t, err)
	if created || d2.Name != "laptop" {
		t.Fatal("expected existing device")
	}
	other := mkUser(t, s, store.RoleUser)
	d3 := &store.Device{ID: d.ID, UserID: other.ID, Name: "x"}
	created, err = s.UpsertDevice(ctx, d3)
	must(t, err)
	if !created || d3.ID == d.ID {
		t.Fatal("foreign device id must not be reused")
	}

	now := sqlstore.Now()
	mk := func(tok string, dev string) *store.Session {
		x := &store.Session{UserID: u.ID, TokenHash: []byte(tok), DeviceID: dev, AuthenticatedAt: now,
			CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour), IP: "127.0.0.1", UserAgent: "test"}
		must(t, s.CreateSession(ctx, x))
		return x
	}
	s1 := mk("t1", d.ID)
	s2 := mk("t2", d.ID)
	got, err := s.GetSessionByTokenHash(ctx, []byte("t1"))
	must(t, err)
	if got.ID != s1.ID || got.MFAPending {
		t.Fatal("session lookup")
	}
	must(t, s.TouchSession(ctx, s1.ID, now.Add(time.Minute)))

	pending := &store.Session{UserID: u.ID, TokenHash: []byte("p1"), DeviceID: d.ID, MFAPending: true,
		AuthenticatedAt: now, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)}
	must(t, s.CreateSession(ctx, pending))
	must(t, s.PromoteSession(ctx, pending.ID, []byte("p2"), now, now.Add(time.Hour)))
	wantErr(t, s.PromoteSession(ctx, pending.ID, []byte("p3"), now, now.Add(time.Hour)), store.ErrNotFound)
	_, err = s.GetSessionByTokenHash(ctx, []byte("p1"))
	wantErr(t, err, store.ErrNotFound)
	got, err = s.GetSessionByTokenHash(ctx, []byte("p2"))
	must(t, err)
	if got.MFAPending {
		t.Fatal("still pending")
	}

	n, err := s.DeleteOtherSessions(ctx, u.ID, s1.ID)
	must(t, err)
	if n != 2 {
		t.Fatal(n)
	}
	list, _ := s.ListSessions(ctx, u.ID)
	if len(list) != 1 {
		t.Fatal(len(list))
	}
	wantErr(t, s.DeleteSession(ctx, other.ID, s1.ID), store.ErrNotFound)
	_ = s2

	old := &store.Session{UserID: u.ID, TokenHash: []byte("old"), DeviceID: d.ID, AuthenticatedAt: now,
		CreatedAt: now, LastSeenAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(time.Hour)}
	must(t, s.CreateSession(ctx, old))
	n, err = s.DeleteExpiredSessions(ctx, now, time.Hour)
	must(t, err)
	if n != 1 {
		t.Fatal("expired", n)
	}
	// Deleting a device signs out its sessions.
	must(t, s.DeleteDevice(ctx, u.ID, d.ID))
	_, err = s.GetSessionByTokenHash(ctx, []byte("t1"))
	wantErr(t, err, store.ErrNotFound)
	devs, _ := s.ListDevices(ctx, u.ID)
	if len(devs) != 0 {
		t.Fatal(len(devs))
	}
}

func testWebAuthn(t *testing.T, s store.Store) {
	ctx := context.Background()
	u := mkUser(t, s, store.RoleUser)
	c := &store.WebAuthnCredential{UserID: u.ID, CredentialID: []byte("cred"), PublicKey: []byte("pub"),
		SignCount: 1, Transports: []string{"usb"}, Record: []byte(`{}`), Name: "key"}
	must(t, s.AddWebAuthnCredential(ctx, c))
	dup := *c
	dup.ID = ""
	wantErr(t, s.AddWebAuthnCredential(ctx, &dup), store.ErrExists)
	must(t, s.UpdateWebAuthnCredentialUse(ctx, u.ID, c.ID, 7, []byte(`{"x":1}`), sqlstore.Now()))
	list, err := s.ListWebAuthnCredentials(ctx, u.ID)
	must(t, err)
	if len(list) != 1 || list[0].SignCount != 7 || list[0].LastUsedAt == nil || list[0].Transports[0] != "usb" {
		t.Fatalf("%+v", list)
	}
	other := mkUser(t, s, store.RoleUser)
	// Wrapped keys: set both, then clear one; never another user's.
	must(t, s.SetWebAuthnPRF(ctx, u.ID, c.ID, []byte("vault"), []byte("secret")))
	wantErr(t, s.SetWebAuthnPRF(ctx, other.ID, c.ID, nil, nil), store.ErrNotFound)
	list, _ = s.ListWebAuthnCredentials(ctx, u.ID)
	if string(list[0].PRFWrappedKey) != "vault" || string(list[0].PRFWrappedSecretKey) != "secret" {
		t.Fatalf("%+v", list[0])
	}
	must(t, s.SetWebAuthnPRF(ctx, u.ID, c.ID, []byte("vault"), nil))
	list, _ = s.ListWebAuthnCredentials(ctx, u.ID)
	if string(list[0].PRFWrappedKey) != "vault" || list[0].PRFWrappedSecretKey != nil {
		t.Fatalf("%+v", list[0])
	}
	wantErr(t, s.DeleteWebAuthnCredential(ctx, other.ID, c.ID), store.ErrNotFound)
	must(t, s.DeleteWebAuthnCredential(ctx, u.ID, c.ID))
}

func testTOTP(t *testing.T, s store.Store) {
	ctx := context.Background()
	u := mkUser(t, s, store.RoleUser)
	_, err := s.GetTOTP(ctx, u.ID)
	wantErr(t, err, store.ErrNotFound)
	wantErr(t, s.UseTOTPStep(ctx, u.ID, 5), store.ErrNotFound)
	must(t, s.SetTOTP(ctx, &store.TOTP{UserID: u.ID, Secret: []byte("s1"), LastStep: 10}))
	must(t, s.SetTOTP(ctx, &store.TOTP{UserID: u.ID, Secret: []byte("s2"), LastStep: 10})) // replaces
	got, err := s.GetTOTP(ctx, u.ID)
	must(t, err)
	if string(got.Secret) != "s2" || got.LastStep != 10 || got.CreatedAt.IsZero() {
		t.Fatalf("%+v", got)
	}
	wantErr(t, s.UseTOTPStep(ctx, u.ID, 10), store.ErrExists) // not newer
	must(t, s.UseTOTPStep(ctx, u.ID, 11))
	wantErr(t, s.UseTOTPStep(ctx, u.ID, 11), store.ErrExists) // replay
	must(t, s.DeleteTOTP(ctx, u.ID))
	_, err = s.GetTOTP(ctx, u.ID)
	wantErr(t, err, store.ErrNotFound)
	// Deleting the user removes it too.
	must(t, s.SetTOTP(ctx, &store.TOTP{UserID: u.ID, Secret: []byte("s3")}))
	must(t, s.DeleteUser(ctx, u.ID))
	_, err = s.GetTOTP(ctx, u.ID)
	wantErr(t, err, store.ErrNotFound)
}

func testItemsVersioning(t *testing.T, s store.Store) {
	ctx := context.Background()
	u := mkUser(t, s, store.RoleUser)
	items, err := s.CreateItems(ctx, u.ID, []store.NewItem{newItem("a")}, 100)
	must(t, err)
	it := items[0]
	if it.Version != 1 || it.Permission != store.PermOwner {
		t.Fatalf("%+v", it)
	}
	v, err := s.UpdateItem(ctx, u.ID, it.ID, 1, []byte("b"), []byte("n2"))
	must(t, err)
	if v.Version != 2 || string(v.Ciphertext) != "b" {
		t.Fatal(v.Version)
	}
	_, err = s.UpdateItem(ctx, u.ID, it.ID, 1, []byte("c"), []byte("n3"))
	var vc *store.VersionConflictError
	if !errors.As(err, &vc) || vc.Current != 2 {
		t.Fatalf("want conflict at 2, got %v", err)
	}
	got, err := s.GetItem(ctx, u.ID, it.ID)
	must(t, err)
	if string(got.Ciphertext) != "b" {
		t.Fatal("conflicting write must not overwrite")
	}
	// Another user cannot see it.
	other := mkUser(t, s, store.RoleUser)
	_, err = s.GetItem(ctx, other.ID, it.ID)
	wantErr(t, err, store.ErrNotFound)
	_, err = s.UpdateItem(ctx, other.ID, it.ID, 2, []byte("x"), []byte("x"))
	wantErr(t, err, store.ErrNotFound)

	// Delete requires the current version.
	err = s.DeleteItem(ctx, u.ID, it.ID, 1)
	if !errors.As(err, &vc) {
		t.Fatal(err)
	}
	must(t, s.DeleteItem(ctx, u.ID, it.ID, 2))
	got, err = s.GetItem(ctx, u.ID, it.ID)
	must(t, err)
	if got.DeletedAt == nil || len(got.Ciphertext) != 0 || got.Version != 3 {
		t.Fatalf("soft delete: %+v", got)
	}
	_, err = s.UpdateItem(ctx, u.ID, it.ID, 3, []byte("x"), []byte("x"))
	wantErr(t, err, store.ErrNotFound)

	// Client-chosen IDs.
	id := sqlstore.NewID()
	ni := newItem("z")
	ni.ID = id
	items, err = s.CreateItems(ctx, u.ID, []store.NewItem{ni}, 100)
	must(t, err)
	if items[0].ID != id {
		t.Fatal("client id not kept")
	}
	_, err = s.CreateItems(ctx, u.ID, []store.NewItem{ni}, 100)
	wantErr(t, err, store.ErrExists)
	bad := newItem("q")
	bad.ID = "not-a-uuid"
	_, err = s.CreateItems(ctx, u.ID, []store.NewItem{bad}, 100)
	wantErr(t, err, store.ErrInvalid)
}

func testItemLimits(t *testing.T, s store.Store) {
	ctx := context.Background()
	u := mkUser(t, s, store.RoleUser)
	_, err := s.CreateItems(ctx, u.ID, []store.NewItem{newItem("1"), newItem("2")}, 2)
	must(t, err)
	_, err = s.CreateItems(ctx, u.ID, []store.NewItem{newItem("3")}, 2)
	wantErr(t, err, store.ErrLimit)
	// A failed batch is all or nothing.
	res, err := s.Sync(ctx, u.ID, 0)
	must(t, err)
	if len(res.Items) != 2 {
		t.Fatal(len(res.Items))
	}
}

func ids(vs []store.ItemView) []string {
	out := make([]string, 0, len(vs))
	for _, v := range vs {
		out = append(out, v.ID)
	}
	slices.Sort(out)
	return out
}

func testSync(t *testing.T, s store.Store) {
	ctx := context.Background()
	u := mkUser(t, s, store.RoleUser)
	items, err := s.CreateItems(ctx, u.ID, []store.NewItem{newItem("a"), newItem("b"), newItem("c")}, 100)
	must(t, err)
	full, err := s.Sync(ctx, u.ID, 0)
	must(t, err)
	if len(full.Items) != 3 || full.Cursor <= 0 || full.Reset {
		t.Fatalf("%+v", full)
	}
	empty, err := s.Sync(ctx, u.ID, full.Cursor)
	must(t, err)
	if len(empty.Items) != 0 || len(empty.Removed) != 0 || empty.Cursor != full.Cursor {
		t.Fatalf("%+v", empty)
	}
	_, err = s.UpdateItem(ctx, u.ID, items[0].ID, 1, []byte("a2"), []byte("n"))
	must(t, err)
	must(t, s.DeleteItem(ctx, u.ID, items[1].ID, 1))
	delta, err := s.Sync(ctx, u.ID, full.Cursor)
	must(t, err)
	if got := ids(delta.Items); !slices.Equal(got, ids([]store.ItemView{items[0], items[1]})) {
		t.Fatalf("delta %v", got)
	}
	for _, v := range delta.Items {
		if v.ID == items[1].ID && v.DeletedAt == nil {
			t.Fatal("deletion not synced")
		}
	}
	// Deleted items are not part of a full sync.
	full2, _ := s.Sync(ctx, u.ID, 0)
	if len(full2.Items) != 2 {
		t.Fatal(len(full2.Items))
	}
	// A cursor from the future forces a reset.
	res, err := s.Sync(ctx, u.ID, delta.Cursor+1000)
	must(t, err)
	if !res.Reset || len(res.Items) != 2 {
		t.Fatalf("%+v", res)
	}
}

func testSharing(t *testing.T, s store.Store) {
	ctx := context.Background()
	alice := mkUser(t, s, store.RoleUser)
	bob := mkUser(t, s, store.RoleUser)
	carol := mkUser(t, s, store.RoleUser)
	items, err := s.CreateItems(ctx, alice.ID, []store.NewItem{newItem("secret")}, 100)
	must(t, err)
	id := items[0].ID

	bobStart, _ := s.Sync(ctx, bob.ID, 0)
	must(t, s.GrantAccess(ctx, alice.ID, store.ItemAccess{ItemID: id, UserID: bob.ID, WrappedItemKey: []byte("for-bob"), Permission: store.PermRead}))
	wantErr(t, s.GrantAccess(ctx, alice.ID, store.ItemAccess{ItemID: id, UserID: bob.ID, WrappedItemKey: []byte("x"), Permission: store.PermRead}), store.ErrExists)
	wantErr(t, s.GrantAccess(ctx, bob.ID, store.ItemAccess{ItemID: id, UserID: carol.ID, WrappedItemKey: []byte("x"), Permission: store.PermRead}), store.ErrForbidden)
	wantErr(t, s.GrantAccess(ctx, alice.ID, store.ItemAccess{ItemID: id, UserID: carol.ID, WrappedItemKey: []byte("x"), Permission: store.PermOwner}), store.ErrInvalid)

	delta, err := s.Sync(ctx, bob.ID, bobStart.Cursor)
	must(t, err)
	if len(delta.Items) != 1 || string(delta.Items[0].WrappedItemKey) != "for-bob" || delta.Items[0].Permission != store.PermRead {
		t.Fatalf("bob delta %+v", delta)
	}
	// Read permission cannot write.
	_, err = s.UpdateItem(ctx, bob.ID, id, 1, []byte("x"), []byte("x"))
	wantErr(t, err, store.ErrForbidden)
	must(t, s.SetPermission(ctx, alice.ID, id, bob.ID, store.PermEdit))
	v, err := s.UpdateItem(ctx, bob.ID, id, 1, []byte("edited"), []byte("n"))
	must(t, err)
	if v.Version != 2 {
		t.Fatal(v.Version)
	}
	// Editors cannot delete, share or list access.
	wantErr(t, s.DeleteItem(ctx, bob.ID, id, 2), store.ErrForbidden)
	_, err = s.ListAccess(ctx, bob.ID, id)
	wantErr(t, err, store.ErrForbidden)
	acl, err := s.ListAccess(ctx, alice.ID, id)
	must(t, err)
	if len(acl) != 2 {
		t.Fatal(len(acl))
	}

	// Revoke and sync the removal.
	before, _ := s.Sync(ctx, bob.ID, 0)
	must(t, s.RevokeAccess(ctx, alice.ID, id, bob.ID))
	after, err := s.Sync(ctx, bob.ID, before.Cursor)
	must(t, err)
	if !slices.Equal(after.Removed, []string{id}) {
		t.Fatalf("removed %v", after.Removed)
	}
	_, err = s.GetItem(ctx, bob.ID, id)
	wantErr(t, err, store.ErrNotFound)
	wantErr(t, s.RevokeAccess(ctx, alice.ID, id, alice.ID), store.ErrInvalid)

	// Re-grant clears the tombstone; the user may leave on their own.
	must(t, s.GrantAccess(ctx, alice.ID, store.ItemAccess{ItemID: id, UserID: bob.ID, WrappedItemKey: []byte("again"), Permission: store.PermRead}))
	res, _ := s.Sync(ctx, bob.ID, after.Cursor)
	if len(res.Items) != 1 || len(res.Removed) != 0 {
		t.Fatalf("%+v", res)
	}
	must(t, s.RevokeAccess(ctx, bob.ID, id, bob.ID))
	wantErr(t, s.RevokeAccess(ctx, carol.ID, id, carol.ID), store.ErrNotFound)

	// Disabled users cannot receive shares.
	must(t, s.SetUserStatus(ctx, carol.ID, store.StatusDisabled))
	wantErr(t, s.GrantAccess(ctx, alice.ID, store.ItemAccess{ItemID: id, UserID: carol.ID, WrappedItemKey: []byte("x"), Permission: store.PermRead}), store.ErrNotFound)
}

func testRotate(t *testing.T, s store.Store) {
	ctx := context.Background()
	alice := mkUser(t, s, store.RoleUser)
	bob := mkUser(t, s, store.RoleUser)
	carol := mkUser(t, s, store.RoleUser)
	items, _ := s.CreateItems(ctx, alice.ID, []store.NewItem{newItem("s")}, 100)
	id := items[0].ID
	for _, u := range []*store.User{bob, carol} {
		must(t, s.GrantAccess(ctx, alice.ID, store.ItemAccess{ItemID: id, UserID: u.ID, WrappedItemKey: []byte("old"), Permission: store.PermEdit}))
	}
	carolBefore, _ := s.Sync(ctx, carol.ID, 0)

	// Missing owner entry is rejected.
	_, err := s.RotateItemKey(ctx, alice.ID, id, 1, []byte("new"), []byte("n"), []store.ItemAccess{{UserID: bob.ID, WrappedItemKey: []byte("k"), Permission: store.PermEdit}})
	wantErr(t, err, store.ErrInvalid)
	// Stale version is a conflict.
	_, err = s.RotateItemKey(ctx, alice.ID, id, 9, []byte("new"), []byte("n"), []store.ItemAccess{{UserID: alice.ID, WrappedItemKey: []byte("k")}})
	var vc *store.VersionConflictError
	if !errors.As(err, &vc) {
		t.Fatal(err)
	}
	// Only the owner may rotate.
	_, err = s.RotateItemKey(ctx, bob.ID, id, 1, []byte("new"), []byte("n"), []store.ItemAccess{{UserID: bob.ID, WrappedItemKey: []byte("k")}})
	wantErr(t, err, store.ErrForbidden)

	v, err := s.RotateItemKey(ctx, alice.ID, id, 1, []byte("rotated"), []byte("n2"), []store.ItemAccess{
		{UserID: alice.ID, WrappedItemKey: []byte("new-alice")},
		{UserID: bob.ID, WrappedItemKey: []byte("new-bob"), Permission: store.PermRead},
	})
	must(t, err)
	if v.Version != 2 || string(v.WrappedItemKey) != "new-alice" {
		t.Fatalf("%+v", v)
	}
	bv, err := s.GetItem(ctx, bob.ID, id)
	must(t, err)
	if string(bv.WrappedItemKey) != "new-bob" || bv.Permission != store.PermRead || string(bv.Ciphertext) != "rotated" {
		t.Fatalf("%+v", bv)
	}
	_, err = s.GetItem(ctx, carol.ID, id)
	wantErr(t, err, store.ErrNotFound)
	cs, _ := s.Sync(ctx, carol.ID, carolBefore.Cursor)
	if !slices.Equal(cs.Removed, []string{id}) {
		t.Fatalf("%+v", cs)
	}
}

func testDeleteUser(t *testing.T, s store.Store) {
	ctx := context.Background()
	alice := mkUser(t, s, store.RoleUser)
	bob := mkUser(t, s, store.RoleUser)
	a, _ := s.CreateItems(ctx, alice.ID, []store.NewItem{newItem("a")}, 100)
	b, _ := s.CreateItems(ctx, bob.ID, []store.NewItem{newItem("b")}, 100)
	must(t, s.GrantAccess(ctx, alice.ID, store.ItemAccess{ItemID: a[0].ID, UserID: bob.ID, WrappedItemKey: []byte("k"), Permission: store.PermRead}))
	must(t, s.GrantAccess(ctx, bob.ID, store.ItemAccess{ItemID: b[0].ID, UserID: alice.ID, WrappedItemKey: []byte("k"), Permission: store.PermRead}))
	bobBefore, _ := s.Sync(ctx, bob.ID, 0)
	must(t, s.DeleteUser(ctx, alice.ID))
	_, err := s.GetUserByID(ctx, alice.ID)
	wantErr(t, err, store.ErrNotFound)
	res, err := s.Sync(ctx, bob.ID, bobBefore.Cursor)
	must(t, err)
	if !slices.Equal(res.Removed, []string{a[0].ID}) {
		t.Fatalf("%+v", res)
	}
	acl, err := s.ListAccess(ctx, bob.ID, b[0].ID)
	must(t, err)
	if len(acl) != 1 {
		t.Fatal("deleted user's access must go", len(acl))
	}
	wantErr(t, s.DeleteUser(ctx, alice.ID), store.ErrNotFound)
}

func testPurge(t *testing.T, s store.Store) {
	ctx := context.Background()
	u := mkUser(t, s, store.RoleUser)
	items, _ := s.CreateItems(ctx, u.ID, []store.NewItem{newItem("a"), newItem("b")}, 100)
	start, _ := s.Sync(ctx, u.ID, 0)
	must(t, s.DeleteItem(ctx, u.ID, items[0].ID, 1))
	n, err := s.PurgeDeletedItems(ctx, time.Now().Add(-time.Hour))
	must(t, err)
	if n != 0 {
		t.Fatal("purged too early")
	}
	n, err = s.PurgeDeletedItems(ctx, time.Now().Add(time.Hour))
	must(t, err)
	if n != 1 {
		t.Fatal(n)
	}
	_, err = s.GetItem(ctx, u.ID, items[0].ID)
	wantErr(t, err, store.ErrNotFound)
	// A client that never saw the deletion must reset.
	res, err := s.Sync(ctx, u.ID, start.Cursor)
	must(t, err)
	if !res.Reset || len(res.Items) != 1 {
		t.Fatalf("%+v", res)
	}
	// A client that is up to date does not.
	res2, _ := s.Sync(ctx, u.ID, res.Cursor)
	if res2.Reset {
		t.Fatal("unexpected reset")
	}
}

func testAudit(t *testing.T, s store.Store) {
	ctx := context.Background()
	alice := mkUser(t, s, store.RoleUser)
	bob := mkUser(t, s, store.RoleUser)
	base := time.Now().Add(-time.Minute)
	must(t, s.AppendAudit(ctx, &store.AuditEvent{UserID: alice.ID, Action: "login", At: base, IP: "1.2.3.4"}))
	must(t, s.AppendAudit(ctx, &store.AuditEvent{UserID: alice.ID, TargetUserID: bob.ID, ItemID: sqlstore.NewID(), Action: "item_shared", At: base.Add(time.Second)}))
	must(t, s.AppendAudit(ctx, &store.AuditEvent{UserID: bob.ID, Action: "login", At: base.Add(2 * time.Second)}))
	bobs, err := s.ListAudit(ctx, store.AuditFilter{UserID: bob.ID})
	must(t, err)
	if len(bobs) != 2 || bobs[0].Action != "login" || bobs[1].Action != "item_shared" {
		t.Fatalf("%+v", bobs)
	}
	all, _ := s.ListAudit(ctx, store.AuditFilter{Limit: 2})
	if len(all) != 2 {
		t.Fatal(len(all))
	}
	older, _ := s.ListAudit(ctx, store.AuditFilter{Before: all[1].At})
	if len(older) != 1 {
		t.Fatal(len(older))
	}
}

func testConcurrentUpdates(t *testing.T, s store.Store) {
	ctx := context.Background()
	u := mkUser(t, s, store.RoleUser)
	items, _ := s.CreateItems(ctx, u.ID, []store.NewItem{newItem("a")}, 100)
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok, conflicts := 0, 0
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.UpdateItem(ctx, u.ID, items[0].ID, 1, fmt.Appendf(nil, "w%d", i), []byte("n"))
			mu.Lock()
			defer mu.Unlock()
			var vc *store.VersionConflictError
			switch {
			case err == nil:
				ok++
			case errors.As(err, &vc):
				conflicts++
			default:
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if ok != 1 || conflicts != 7 {
		t.Fatalf("ok=%d conflicts=%d", ok, conflicts)
	}
}

func testBlobsUnchanged(t *testing.T, s store.Store) {
	ctx := context.Background()
	u := mkUser(t, s, store.RoleUser)
	blob := make([]byte, 256)
	for i := range blob {
		blob[i] = byte(i)
	}
	items, err := s.CreateItems(ctx, u.ID, []store.NewItem{{Ciphertext: blob, Nonce: []byte{0, 1, 2}, WrappedItemKey: []byte{255, 0}}}, 10)
	must(t, err)
	got, err := s.GetItem(ctx, u.ID, items[0].ID)
	must(t, err)
	if !slices.Equal(got.Ciphertext, blob) || !slices.Equal(got.Nonce, []byte{0, 1, 2}) || !slices.Equal(got.WrappedItemKey, []byte{255, 0}) || got.Size != 256 {
		t.Fatal("blob changed")
	}
}

func testChangePassword(t *testing.T, s store.Store) {
	ctx := context.Background()
	u := mkUser(t, s, store.RoleUser)
	d := &store.Device{UserID: u.ID, Name: "d"}
	_, err := s.UpsertDevice(ctx, d)
	must(t, err)
	now := sqlstore.Now()
	var sessions []*store.Session
	for i := range 3 {
		x := &store.Session{UserID: u.ID, TokenHash: fmt.Appendf(nil, "cp%d", i), DeviceID: d.ID,
			AuthenticatedAt: now, CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(time.Hour)}
		must(t, s.CreateSession(ctx, x))
		sessions = append(sessions, x)
	}
	must(t, s.ChangePassword(ctx, u.ID, sessions[0].ID, []byte("rec2"), []byte(`{"v":2}`), []byte("wvk2"), nil))
	got, _ := s.GetUserByID(ctx, u.ID)
	if string(got.OpaqueRecord) != "rec2" || string(got.WrappedVaultKey) != "wvk2" || string(got.WrappedPrivateKey) != "wpk" {
		t.Fatalf("%+v", got)
	}
	list, _ := s.ListSessions(ctx, u.ID)
	if len(list) != 1 || list[0].ID != sessions[0].ID {
		t.Fatal("other sessions must be revoked")
	}
}

func testInvalidIDs(t *testing.T, s store.Store) {
	ctx := context.Background()
	u := mkUser(t, s, store.RoleUser)
	_, err := s.GetItem(ctx, u.ID, "nope")
	wantErr(t, err, store.ErrNotFound)
	_, err = s.GetUserByID(ctx, "nope")
	wantErr(t, err, store.ErrNotFound)
	wantErr(t, s.DeleteSession(ctx, u.ID, "nope"), store.ErrNotFound)
}
