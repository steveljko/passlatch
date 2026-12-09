package httpapi

import (
	"encoding/json"
	"errors"
	"net/mail"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/steveljko/passlatch/internal/auth"
	"github.com/steveljko/passlatch/internal/store"
)

// Binary fields travel as standard base64 strings ([]byte in encoding/json).

// kdfParams describe how the client derives its unlock key. The server
// stores and returns them; it never runs the KDF.
type kdfParams struct {
	Algorithm   string `json:"algorithm"`
	Memory      uint32 `json:"memory"`
	Iterations  uint32 `json:"iterations"`
	Parallelism uint32 `json:"parallelism"`
	Salt        []byte `json:"salt,omitempty"`
}

func (k *kdfParams) validate() error {
	if k == nil {
		return errors.New("kdfParams is required")
	}
	if k.Algorithm != "argon2id" {
		return errors.New("kdfParams.algorithm must be argon2id")
	}
	if k.Memory < 19456 || k.Memory > 4<<20 {
		return errors.New("kdfParams.memory must be between 19456 and 4194304 KiB")
	}
	if k.Iterations < 1 || k.Iterations > 100 {
		return errors.New("kdfParams.iterations must be between 1 and 100")
	}
	if k.Parallelism < 1 || k.Parallelism > 64 {
		return errors.New("kdfParams.parallelism must be between 1 and 64")
	}
	if len(k.Salt) > 0 && (len(k.Salt) < 16 || len(k.Salt) > 64) {
		return errors.New("kdfParams.salt must be 16 to 64 bytes")
	}
	return nil
}

// keyMaterial is the wrapped key bundle created by the client at sign-up.
type keyMaterial struct {
	KDFParams         *kdfParams `json:"kdfParams"`
	WrappedVaultKey   []byte     `json:"wrappedVaultKey"`
	PublicKey         []byte     `json:"publicKey"`
	WrappedPrivateKey []byte     `json:"wrappedPrivateKey"`
}

func (k *keyMaterial) validate(requirePublic bool) error {
	if err := k.KDFParams.validate(); err != nil {
		return err
	}
	if err := sized("wrappedVaultKey", k.WrappedVaultKey, 16, 1024); err != nil {
		return err
	}
	if requirePublic || k.PublicKey != nil {
		if err := sized("publicKey", k.PublicKey, 16, 4096); err != nil {
			return err
		}
	}
	if requirePublic || k.WrappedPrivateKey != nil {
		if err := sized("wrappedPrivateKey", k.WrappedPrivateKey, 16, 16384); err != nil {
			return err
		}
	}
	return nil
}

func sized(name string, b []byte, lo, hi int) error {
	if len(b) < lo || len(b) > hi {
		return errors.New(name + " has an invalid length")
	}
	return nil
}

func keysOf(u *store.User) *keyMaterial {
	var k kdfParams
	_ = json.Unmarshal(u.KDFParams, &k)
	return &keyMaterial{KDFParams: &k, WrappedVaultKey: u.WrappedVaultKey, PublicKey: u.PublicKey, WrappedPrivateKey: u.WrappedPrivateKey}
}

// normalizeEmail lower-cases and trims an address and checks its form.
func normalizeEmail(s string) (string, bool) {
	e := strings.ToLower(strings.TrimSpace(s))
	if len(e) < 3 || len(e) > 254 {
		return "", false
	}
	a, err := mail.ParseAddress(e)
	if err != nil || a.Address != e || a.Name != "" {
		return "", false
	}
	return e, true
}

type userJSON struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	Role      string    `json:"role"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"createdAt"`
}

func userOf(u *store.User) userJSON {
	return userJSON{ID: u.ID, Email: u.Email, Role: u.Role, Status: u.Status, CreatedAt: u.CreatedAt}
}

// Pending ceremony state, kept in memory between start and finish.

type pendingLogin struct {
	userID string // empty for unknown or disabled accounts
	email  string
	state  *auth.LoginState
}

type regPurpose int

const (
	regSetup regPurpose = iota + 1
	regSignup
	regPassword
)

type pendingRegistration struct {
	purpose   regPurpose
	userID    string
	email     string
	inviteID  string
	sessionID string
}

type ceremonyKind int

const (
	ceremonyRegister ceremonyKind = iota + 1
	ceremonyLogin
	ceremonySignIn // a passkey signing in on its own: no user or session yet
)

type pendingCeremony struct {
	kind      ceremonyKind
	userID    string
	sessionID string
	data      *webauthn.SessionData
}
