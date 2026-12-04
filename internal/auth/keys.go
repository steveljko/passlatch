package auth

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/bytemare/opaque"
)

// Keys holds the server's long-term secrets. None of them can decrypt vault
// data: they authenticate the server to clients (OPAQUE) and bind CSRF
// tokens to sessions.
type Keys struct {
	OPAQUE    []byte // encoded opaque.ServerKeyMaterial
	CookieKey []byte
}

const (
	opaqueKeyFile = "opaque-server-key"
	cookieKeyFile = "cookie-key"
)

// LoadOrCreateKeys uses the provided keys when set (from _FILE secrets),
// otherwise loads them from dataDir/keys, generating them on first start.
func LoadOrCreateKeys(dataDir string, opaqueKey, cookieKey []byte) (*Keys, error) {
	dir := filepath.Join(dataDir, "keys")
	k := &Keys{OPAQUE: opaqueKey, CookieKey: cookieKey}
	var err error
	if k.OPAQUE == nil {
		k.OPAQUE, err = loadOrCreate(dir, opaqueKeyFile, func() ([]byte, error) { return NewOPAQUEServerKey(), nil })
		if err != nil {
			return nil, err
		}
	}
	if k.CookieKey == nil {
		k.CookieKey, err = loadOrCreate(dir, cookieKeyFile, func() ([]byte, error) {
			b := make([]byte, 32)
			_, err := rand.Read(b)
			return b, err
		})
		if err != nil {
			return nil, err
		}
	}
	if len(k.CookieKey) < 32 {
		return nil, errors.New("cookie key must be at least 32 bytes")
	}
	if _, err := opaque.DefaultConfiguration().DecodeServerKeyMaterial(k.OPAQUE); err != nil {
		return nil, fmt.Errorf("invalid OPAQUE server key: %w", err)
	}
	return k, nil
}

// NewOPAQUEServerKey generates encoded OPAQUE server key material.
func NewOPAQUEServerKey() []byte {
	conf := opaque.DefaultConfiguration()
	sk, pk := conf.KeyGen()
	pkb := pk.Encode()
	skm := &opaque.ServerKeyMaterial{
		PrivateKey:     sk,
		PublicKeyBytes: pkb,
		OPRFGlobalSeed: conf.GenerateOPRFSeed(),
		// RFC 9807 uses the public key when no identity is set; spelling it
		// out keeps the encoding round-trippable. Clients pass no identity.
		Identity: pkb,
	}
	return skm.Encode()
}

func loadOrCreate(dir, name string, gen func() ([]byte, error)) ([]byte, error) {
	path := filepath.Join(dir, name)
	b, err := os.ReadFile(path) // #nosec G304 -- fixed name inside the data directory
	if err == nil {
		return base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	key, err := gen()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	// O_EXCL: if another process created it first, use theirs.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304
	if errors.Is(err, fs.ErrExist) {
		return loadOrCreate(dir, name, gen)
	}
	if err != nil {
		return nil, err
	}
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n"); err != nil {
		_ = f.Close()
		return nil, err
	}
	return key, f.Close()
}

// subkey derives a purpose-specific key from the cookie key.
func subkey(master []byte, purpose string) []byte {
	k, err := hkdf.Key(sha256.New, master, nil, "passlatch "+purpose, 32)
	if err != nil {
		panic(err) // only fails for invalid lengths
	}
	return k
}
