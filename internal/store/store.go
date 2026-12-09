// Package store defines the storage interface and models. Implementations
// live in the postgres and sqlite sub-packages and share their SQL through
// sqlstore. The store never sees plaintext vault data: items are opaque
// ciphertext with IDs, versions, sizes, timestamps and access rows.
package store

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Errors returned by Store implementations.
var (
	ErrNotFound      = errors.New("not found")
	ErrExists        = errors.New("already exists")
	ErrForbidden     = errors.New("forbidden")
	ErrLimit         = errors.New("limit reached")
	ErrInviteInvalid = errors.New("invite invalid or already used")
	ErrInvalid       = errors.New("invalid input")
)

// VersionConflictError is returned when an update was based on a stale version.
type VersionConflictError struct{ Current int64 }

func (e *VersionConflictError) Error() string {
	return fmt.Sprintf("version conflict: current version is %d", e.Current)
}

// Roles, statuses and permissions.
const (
	RoleAdmin = "admin"
	RoleUser  = "user"

	StatusActive   = "active"
	StatusDisabled = "disabled"

	PermOwner = "owner"
	PermEdit  = "edit"
	PermRead  = "read"
)

// Setting keys.
const (
	SettingMode           = "mode"
	SettingSignupPolicy   = "signup_policy"
	SettingPublicURL      = "public_url"
	SettingSetupComplete  = "setup_complete"
	SettingSetupTokenHash = "setup_token_hash"
	SettingPurgeCursor    = "purge_cursor"
)

type User struct {
	ID                string
	Email             string
	Role              string
	Status            string
	OpaqueRecord      []byte
	KDFParams         []byte // JSON
	WrappedVaultKey   []byte
	PublicKey         []byte
	WrappedPrivateKey []byte
	CreatedAt         time.Time
	UpdatedAt         time.Time
}

type Invite struct {
	ID        string
	Email     string
	TokenHash []byte
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    *time.Time
}

type Session struct {
	ID              string
	UserID          string
	TokenHash       []byte
	DeviceID        string
	MFAPending      bool
	AuthenticatedAt time.Time
	CreatedAt       time.Time
	LastSeenAt      time.Time
	ExpiresAt       time.Time
	IP              string
	UserAgent       string
}

type Device struct {
	ID         string
	UserID     string
	Name       string
	CreatedAt  time.Time
	LastSeenAt time.Time
}

type WebAuthnCredential struct {
	ID            string
	UserID        string
	CredentialID  []byte
	PublicKey     []byte
	SignCount     uint32
	Transports    []string
	Record        []byte // library credential record, JSON
	PRFWrappedKey []byte // optional, vault key wrapped by the client with a PRF output
	// PRFWrappedSecretKey is set when the passkey may sign in on its own:
	// the Secret Key, wrapped by the client with a PRF output.
	PRFWrappedSecretKey []byte
	Name                string
	CreatedAt           time.Time
	LastUsedAt          *time.Time
}

// TOTP is a user's authenticator app. Secret is encrypted by the API layer.
type TOTP struct {
	UserID    string
	Secret    []byte
	LastStep  int64
	CreatedAt time.Time
}

type Item struct {
	ID         string
	OwnerID    string
	Version    int64
	Ciphertext []byte
	Nonce      []byte
	Size       int
	CreatedAt  time.Time
	UpdatedAt  time.Time
	DeletedAt  *time.Time
}

// ItemView is an item as seen by one user, with that user's access row.
type ItemView struct {
	Item
	WrappedItemKey []byte
	Permission     string
}

type ItemAccess struct {
	ItemID         string
	UserID         string
	WrappedItemKey []byte
	Permission     string
	GrantedBy      string
	CreatedAt      time.Time
}

// NewItem is the input to CreateItems.
type NewItem struct {
	ID             string
	Ciphertext     []byte
	Nonce          []byte
	WrappedItemKey []byte
}

// SyncResult is the outcome of a sync since a cursor.
type SyncResult struct {
	Items   []ItemView // changed or soft-deleted items the user can see
	Removed []string   // items the user lost access to, or that were purged
	Cursor  int64      // pass back as since on the next sync
	Reset   bool       // the cursor was too old; Items is a full list
}

type AuditEvent struct {
	ID           string
	UserID       string // actor
	TargetUserID string // optional
	ItemID       string // optional
	Action       string
	At           time.Time
	IP           string
}

type AuditFilter struct {
	UserID string // events where the user is the actor or the target; empty for all
	Before time.Time
	Limit  int
}

// Store is the persistence interface used by the API.
type Store interface {
	Close() error
	Ready(ctx context.Context) error

	GetSetting(ctx context.Context, key string) (string, error)
	SetSetting(ctx context.Context, key, value string) error
	DeleteSetting(ctx context.Context, key string) error
	// CompleteSetup creates the first user and stores settings in one
	// transaction. It fails with ErrExists when setup was already completed.
	CompleteSetup(ctx context.Context, settings map[string]string, admin *User) error

	CreateUser(ctx context.Context, u *User, inviteID string) error
	GetUserByID(ctx context.Context, id string) (*User, error)
	GetUserByEmail(ctx context.Context, email string) (*User, error)
	ListUsers(ctx context.Context) ([]User, error)
	SetUserStatus(ctx context.Context, id, status string) error
	SetUserRole(ctx context.Context, id, role string) error
	// ChangePassword replaces the OPAQUE record and wrapped keys and signs
	// out every other session of the user.
	ChangePassword(ctx context.Context, userID, keepSessionID string, opaqueRecord, kdfParams, wrappedVaultKey, wrappedPrivateKey []byte) error
	DeleteUser(ctx context.Context, id string) error

	CreateInvite(ctx context.Context, inv *Invite) error
	GetInviteByTokenHash(ctx context.Context, hash []byte) (*Invite, error)
	ListInvites(ctx context.Context) ([]Invite, error)
	DeleteInvite(ctx context.Context, id string) error

	UpsertDevice(ctx context.Context, d *Device) (created bool, err error)
	ListDevices(ctx context.Context, userID string) ([]Device, error)
	DeleteDevice(ctx context.Context, userID, id string) error

	CreateSession(ctx context.Context, s *Session) error
	GetSessionByTokenHash(ctx context.Context, hash []byte) (*Session, error)
	TouchSession(ctx context.Context, id string, lastSeen time.Time) error
	// PromoteSession replaces the token of an MFA-pending session, marks it
	// fully authenticated and extends it to expiresAt.
	PromoteSession(ctx context.Context, id string, newTokenHash []byte, at, expiresAt time.Time) error
	MarkSessionAuthenticated(ctx context.Context, id string, at time.Time) error
	ListSessions(ctx context.Context, userID string) ([]Session, error)
	DeleteSession(ctx context.Context, userID, id string) error
	DeleteOtherSessions(ctx context.Context, userID, keepID string) (int, error)
	DeleteUserSessions(ctx context.Context, userID string) error
	DeleteExpiredSessions(ctx context.Context, now time.Time, idle time.Duration) (int, error)

	AddWebAuthnCredential(ctx context.Context, c *WebAuthnCredential) error
	ListWebAuthnCredentials(ctx context.Context, userID string) ([]WebAuthnCredential, error)
	UpdateWebAuthnCredentialUse(ctx context.Context, userID, id string, signCount uint32, record []byte, at time.Time) error
	// SetWebAuthnPRF replaces a credential's wrapped keys; nil clears one.
	SetWebAuthnPRF(ctx context.Context, userID, id string, prfWrappedKey, prfWrappedSecretKey []byte) error
	DeleteWebAuthnCredential(ctx context.Context, userID, id string) error
	DeleteAllWebAuthnCredentials(ctx context.Context, userID string) error

	// SetTOTP adds or replaces the user's authenticator app.
	SetTOTP(ctx context.Context, t *TOTP) error
	GetTOTP(ctx context.Context, userID string) (*TOTP, error)
	// UseTOTPStep records step as used. It fails with ErrExists when step is
	// not newer than the last used step (a replayed code), ErrNotFound when
	// the user has no authenticator app.
	UseTOTPStep(ctx context.Context, userID string, step int64) error
	DeleteTOTP(ctx context.Context, userID string) error

	CreateItems(ctx context.Context, userID string, items []NewItem, maxItems int) ([]ItemView, error)
	GetItem(ctx context.Context, userID, itemID string) (*ItemView, error)
	UpdateItem(ctx context.Context, userID, itemID string, baseVersion int64, ciphertext, nonce []byte) (*ItemView, error)
	DeleteItem(ctx context.Context, userID, itemID string, baseVersion int64) error
	Sync(ctx context.Context, userID string, since int64) (*SyncResult, error)
	PurgeDeletedItems(ctx context.Context, before time.Time) (int, error)

	ListAccess(ctx context.Context, userID, itemID string) ([]ItemAccess, error)
	GrantAccess(ctx context.Context, ownerID string, a ItemAccess) error
	SetPermission(ctx context.Context, ownerID, itemID, userID, permission string) error
	// RevokeAccess removes a user's access. The owner may revoke anyone but
	// themselves; any other user may revoke only their own access.
	RevokeAccess(ctx context.Context, actorID, itemID, userID string) error
	// RotateItemKey replaces the blob and the full set of access rows in one
	// transaction. Users not listed lose access. The owner must be listed.
	RotateItemKey(ctx context.Context, ownerID, itemID string, baseVersion int64, ciphertext, nonce []byte, access []ItemAccess) (*ItemView, error)

	AppendAudit(ctx context.Context, e *AuditEvent) error
	ListAudit(ctx context.Context, f AuditFilter) ([]AuditEvent, error)
}
