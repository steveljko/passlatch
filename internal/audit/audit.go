// Package audit records security-relevant events. Events carry IDs, an
// action name, a time and an IP address; never secrets or vault content.
package audit

import (
	"context"
	"log/slog"

	"github.com/steveljko/passlatch/internal/store"
)

// Actions.
const (
	SetupCompleted        = "setup_completed"
	UserRegistered        = "user_registered"
	LoginSucceeded        = "login_succeeded"
	LoginFailed           = "login_failed"
	MFASucceeded          = "mfa_succeeded"
	MFAFailed             = "mfa_failed"
	NewDevice             = "new_device"
	Logout                = "logout"
	SessionRevoked        = "session_revoked"
	OtherSessionsRevoked  = "other_sessions_revoked"
	DeviceRemoved         = "device_removed"
	PasskeyAdded          = "passkey_added"
	PasskeyRemoved        = "passkey_removed"
	PasskeyUnlock         = "passkey_unlock"
	PasskeySignIn         = "passkey_sign_in"
	PasskeySignInOn       = "passkey_sign_in_on"
	PasskeySignInOff      = "passkey_sign_in_off"
	TOTPAdded             = "totp_added"
	TOTPRemoved           = "totp_removed"
	PasswordChanged       = "password_changed"
	AccountDeleted        = "account_deleted"
	ItemShared            = "item_shared"
	ItemUnshared          = "item_unshared"
	ItemPermissionChanged = "item_permission_changed"
	ItemKeyRotated        = "item_key_rotated"
	AdminUserDisabled     = "admin_user_disabled"
	AdminUserEnabled      = "admin_user_enabled"
	AdminUserDeleted      = "admin_user_deleted"
	AdminUserRole         = "admin_user_role_changed"
	AdminMFAReset         = "admin_mfa_reset"
	AdminInviteCreated    = "admin_invite_created"
	AdminInviteDeleted    = "admin_invite_deleted"
	AdminSignupPolicy     = "admin_signup_policy_changed"
)

// Recorder writes events to the store. A failed write is logged; it does
// not fail the request that triggered it.
type Recorder struct {
	store store.Store
	log   *slog.Logger
}

func New(s store.Store, log *slog.Logger) *Recorder { return &Recorder{store: s, log: log} }

// Event describes one audit entry.
type Event struct {
	UserID       string
	TargetUserID string
	ItemID       string
	Action       string
	IP           string
}

func (r *Recorder) Record(ctx context.Context, e Event) {
	err := r.store.AppendAudit(context.WithoutCancel(ctx), &store.AuditEvent{
		UserID: e.UserID, TargetUserID: e.TargetUserID, ItemID: e.ItemID, Action: e.Action, IP: e.IP,
	})
	if err != nil {
		r.log.Error("audit write failed", "action", e.Action, "user_id", e.UserID, "error", err)
	}
}
