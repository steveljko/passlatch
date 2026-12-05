package setup

import (
	"context"
	"errors"
	"testing"

	"github.com/steveljko/passlatch/internal/config"
	"github.com/steveljko/passlatch/internal/store"
)

func TestUpgradeToMulti(t *testing.T) {
	_, s, _ := newManager(t)
	ctx := context.Background()
	if err := UpgradeToMulti(ctx, s); !errors.Is(err, ErrNotSetUp) {
		t.Fatalf("before setup: %v", err)
	}
	admin := &store.User{Email: "me@example.com", Role: store.RoleAdmin, Status: store.StatusActive,
		OpaqueRecord: []byte("r"), KDFParams: []byte("{}"), WrappedVaultKey: []byte("w"), PublicKey: []byte("p"), WrappedPrivateKey: []byte("k")}
	if err := s.CompleteSetup(ctx, map[string]string{store.SettingMode: config.ModeSingle, store.SettingSignupPolicy: config.SignupClosed}, admin); err != nil {
		t.Fatal(err)
	}
	if err := UpgradeToMulti(ctx, s); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{store.SettingMode: config.ModeMulti, store.SettingSignupPolicy: config.SignupInvite} {
		if v, _ := s.GetSetting(ctx, k); v != want {
			t.Errorf("%s = %q, want %q", k, v, want)
		}
	}
	u, err := s.GetUserByEmail(ctx, "me@example.com")
	if err != nil || u.Role != store.RoleAdmin || string(u.WrappedVaultKey) != "w" {
		t.Fatalf("account changed: %+v %v", u, err)
	}
	if err := UpgradeToMulti(ctx, s); !errors.Is(err, ErrAlreadyMulti) {
		t.Fatalf("second upgrade: %v", err)
	}
}
