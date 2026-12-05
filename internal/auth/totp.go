package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6238 TOTP uses HMAC-SHA1; every authenticator app expects it
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"time"
)

// TOTP verifies authenticator-app codes (RFC 6238: HMAC-SHA1, 6 digits,
// 30-second steps) and seals their secrets. The server must know the
// secret to check codes, so unlike vault data it is not zero-knowledge;
// it is stored encrypted with a key derived from the cookie key.
type TOTP struct {
	aead cipher.AEAD
	now  func() time.Time
}

const (
	totpPeriod    = 30
	totpDigits    = 6
	totpSkew      = 1 // steps accepted either side, for clock drift
	totpSetupTTL  = 10 * time.Minute
	totpSecretLen = 20
)

var (
	// ErrTOTPCode means the code is wrong or outside the accepted window.
	ErrTOTPCode = errors.New("invalid code")
	// ErrTOTPSetup means the setup token is invalid, expired or not this
	// user's.
	ErrTOTPSetup = errors.New("invalid or expired setup")
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func NewTOTP(keys *Keys) *TOTP {
	block, err := aes.NewCipher(subkey(keys.CookieKey, "totp secret"))
	if err != nil {
		panic(err) // 32-byte key
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return &TOTP{aead: aead, now: time.Now}
}

// SetClock replaces the clock, for tests.
func (t *TOTP) SetClock(now func() time.Time) { t.now = now }

// NewSecret returns a fresh 160-bit secret.
func (t *TOTP) NewSecret() []byte {
	b := make([]byte, totpSecretLen)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// Encode formats a secret for manual entry: base32 without padding.
func Encode(secret []byte) string { return b32.EncodeToString(secret) }

// URI builds the otpauth:// URI shown as a QR code.
func URI(issuer, account string, secret []byte) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", Encode(secret))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", strconv.Itoa(totpDigits))
	q.Set("period", strconv.Itoa(totpPeriod))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// Seal encrypts a secret for storage, bound to the user.
func (t *TOTP) Seal(userID string, secret []byte) []byte {
	return t.seal([]byte("stored|"+userID), secret)
}

// Open decrypts a stored secret.
func (t *TOTP) Open(userID string, sealed []byte) ([]byte, error) {
	return t.open([]byte("stored|"+userID), sealed)
}

// SetupToken wraps a not-yet-confirmed secret for the client to send back
// with its first code. It is bound to the session and expires, so the
// server keeps no state between the two calls.
func (t *TOTP) SetupToken(userID, sessionID string, secret []byte) string {
	exp := make([]byte, 8)
	binary.BigEndian.PutUint64(exp, uint64(t.now().Add(totpSetupTTL).Unix())) // #nosec G115 -- a current Unix time is positive
	return b32.EncodeToString(t.seal(setupAAD(userID, sessionID), append(exp, secret...)))
}

// OpenSetupToken returns the secret inside a setup token.
func (t *TOTP) OpenSetupToken(userID, sessionID, token string) ([]byte, error) {
	raw, err := b32.DecodeString(token)
	if err != nil {
		return nil, ErrTOTPSetup
	}
	b, err := t.open(setupAAD(userID, sessionID), raw)
	if err != nil || len(b) != 8+totpSecretLen {
		return nil, ErrTOTPSetup
	}
	if t.now().Unix() > int64(binary.BigEndian.Uint64(b[:8])) { // #nosec G115 -- written from a positive int64
		return nil, ErrTOTPSetup
	}
	return b[8:], nil
}

func setupAAD(userID, sessionID string) []byte {
	return []byte("setup|" + userID + "|" + sessionID)
}

// Verify checks code against secret and returns the matched time step.
// The caller must reject steps not newer than the last one used.
func (t *TOTP) Verify(secret []byte, code string) (int64, error) {
	if len(code) != totpDigits {
		return 0, ErrTOTPCode
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return 0, ErrTOTPCode
		}
	}
	now := t.now().Unix() / totpPeriod
	var found int64 = -1
	for step := now - totpSkew; step <= now+totpSkew; step++ {
		// Compare every candidate so timing does not reveal which matched.
		if subtle.ConstantTimeCompare([]byte(Code(secret, step)), []byte(code)) == 1 && found < 0 {
			found = step
		}
	}
	if found < 0 {
		return 0, ErrTOTPCode
	}
	return found, nil
}

// Code computes the code for a time step (RFC 4226 dynamic truncation).
func Code(secret []byte, step int64) string {
	msg := make([]byte, 8)
	binary.BigEndian.PutUint64(msg, uint64(step)) // #nosec G115 -- steps are positive
	m := hmac.New(sha1.New, secret)
	m.Write(msg)
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, v%1_000_000)
}

func (t *TOTP) seal(aad, plain []byte) []byte {
	nonce := make([]byte, t.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		panic(err)
	}
	return t.aead.Seal(nonce, nonce, plain, aad)
}

func (t *TOTP) open(aad, sealed []byte) ([]byte, error) {
	n := t.aead.NonceSize()
	if len(sealed) < n+t.aead.Overhead() {
		return nil, errors.New("sealed value too short")
	}
	return t.aead.Open(nil, sealed[:n], sealed[n:], aad)
}
