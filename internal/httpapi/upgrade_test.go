package httpapi_test

import (
	"context"
	"testing"

	"github.com/steveljko/passlatch/internal/setup"
	"github.com/steveljko/passlatch/internal/testclient"
)

// A single-user server upgraded to multi-user keeps its account, items and
// sessions, and can then invite people and share with them.
func TestUpgradeSingleToMulti(t *testing.T) {
	forEachDriver(t, func(t *testing.T, driver string) {
		env, owner := setupServer(t, driver, "single", nil)
		ct, nonce, wrapped, itemKey := owner.EncryptItem("kept across the upgrade")
		var item testclient.Item
		owner.Must(201, "POST", "/api/v1/items", map[string]any{"ciphertext": ct, "nonce": nonce, "wrappedItemKey": wrapped}, &item)
		owner.Must(404, "GET", "/api/v1/admin/users", nil, nil) // no admin area in single-user mode

		ctx := context.Background()
		if err := setup.UpgradeToMulti(ctx, env.App.Store); err != nil {
			t.Fatal(err)
		}
		if err := env.App.Server.LoadState(ctx); err != nil { // what a restart does
			t.Fatal(err)
		}

		var info struct {
			Mode         string          `json:"mode"`
			SignupPolicy string          `json:"signupPolicy"`
			Features     map[string]bool `json:"features"`
		}
		owner.Must(200, "GET", "/api/v1/server-info", nil, &info)
		if info.Mode != "multi" || info.SignupPolicy != "invite" || !info.Features["sharing"] {
			t.Fatalf("%+v", info)
		}
		// The existing session still works and the owner is the admin.
		owner.Must(200, "GET", "/api/v1/admin/users", nil, nil)
		var got testclient.Item
		owner.Must(200, "GET", "/api/v1/items/"+item.ID, nil, &got)
		if owner.DecryptItem(&got) != "kept across the upgrade" {
			t.Fatal("item changed")
		}

		var inv struct {
			Token string `json:"token"`
		}
		owner.Must(201, "POST", "/api/v1/admin/invites", map[string]any{"email": "family@example.com"}, &inv)
		fam := env.Client("family@example.com", "family pw")
		if r := fam.SignUp(inv.Token); r.Status != 201 {
			t.Fatalf("signup %d %s", r.Status, r.Body)
		}
		fam.MustLogin()
		var lookup struct {
			UserID    string `json:"userId"`
			PublicKey []byte `json:"publicKey"`
		}
		owner.Must(200, "POST", "/api/v1/users/lookup", map[string]any{"email": fam.Email}, &lookup)
		owner.Must(201, "POST", "/api/v1/items/"+item.ID+"/access", map[string]any{
			"userId": lookup.UserID, "wrappedItemKey": owner.WrapFor(lookup.PublicKey, itemKey), "permission": "read"}, nil)
		var shared testclient.Item
		fam.Must(200, "GET", "/api/v1/items/"+item.ID, nil, &shared)
		if fam.DecryptItem(&shared) != "kept across the upgrade" {
			t.Fatal("shared item unreadable")
		}

		if err := setup.UpgradeToMulti(ctx, env.App.Store); err == nil {
			t.Fatal("upgraded twice")
		}
	})
}
