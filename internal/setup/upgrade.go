package setup

import (
	"context"
	"errors"

	"github.com/steveljko/passlatch/internal/config"
	"github.com/steveljko/passlatch/internal/store"
)

var (
	// ErrNotSetUp means there is no completed setup to upgrade.
	ErrNotSetUp = errors.New("setup is not complete")
	// ErrAlreadyMulti means the server is already in multi-user mode.
	ErrAlreadyMulti = errors.New("the server is already in multi-user mode")
)

// UpgradeToMulti turns a single-user server into a multi-user one. It is
// one-way: a multi-user server may hold several accounts and shared items.
// The single user is already an admin, so they become the multi-user
// admin; sign-up starts as invite-only. Nothing about anyone's keys or
// items changes. The server must be restarted to pick it up.
func UpgradeToMulti(ctx context.Context, st store.Store) error {
	mode, err := st.GetSetting(ctx, store.SettingMode)
	if errors.Is(err, store.ErrNotFound) {
		return ErrNotSetUp
	}
	if err != nil {
		return err
	}
	switch mode {
	case config.ModeMulti:
		return ErrAlreadyMulti
	case config.ModeSingle:
	default:
		return ErrNotSetUp
	}
	users, err := st.ListUsers(ctx)
	if err != nil {
		return err
	}
	admin := false
	for _, u := range users {
		admin = admin || (u.Role == store.RoleAdmin && u.Status == store.StatusActive)
	}
	if !admin {
		return errors.New("no active admin account; a multi-user server needs one")
	}
	// Policy first: if the mode write failed, the server would still be
	// single-user, where the policy is ignored.
	if err := st.SetSetting(ctx, store.SettingSignupPolicy, config.SignupInvite); err != nil {
		return err
	}
	return st.SetSetting(ctx, store.SettingMode, config.ModeMulti)
}
