// Package setup manages the first-run state: whether the server still needs
// setup, and the one-time setup token that protects it.
package setup

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/steveljko/passlatch/internal/store"
)

// TokenFile is the name of the token file in the data directory.
const TokenFile = "setup-token"

// Manager tracks setup state. It is safe for concurrent use.
type Manager struct {
	store    store.Store
	dataDir  string
	log      *slog.Logger
	complete atomic.Bool
}

func New(s store.Store, dataDir string, log *slog.Logger) *Manager {
	return &Manager{store: s, dataDir: dataDir, log: log}
}

// Init loads the setup state. While setup is pending it makes sure a token
// exists, writes it to the data directory and prints it to the log so the
// operator can claim the server. A preset token (from a secret) is used
// instead of a generated one.
func (m *Manager) Init(ctx context.Context, preset string) error {
	done, err := m.loadComplete(ctx)
	if err != nil {
		return err
	}
	if done {
		_ = os.Remove(m.TokenPath())
		return nil
	}
	if preset != "" {
		if len(preset) < 16 {
			return errors.New("PASSLATCH_SETUP_TOKEN must be at least 16 characters")
		}
		if err := m.store.SetSetting(ctx, store.SettingSetupTokenHash, hashToken(preset)); err != nil {
			return err
		}
		m.log.Warn("server needs setup: use the setup token from PASSLATCH_SETUP_TOKEN to claim it")
		return nil
	}
	token, err := m.readTokenFile()
	if err == nil && m.matches(ctx, token) {
		m.announce(token)
		return nil
	}
	token, err = m.Rotate(ctx)
	if err != nil {
		return err
	}
	m.announce(token)
	return nil
}

func (m *Manager) announce(token string) {
	// Printing the token is the documented way to claim a fresh server. It
	// stops working the moment setup completes.
	m.log.Warn("server needs setup: open the web app and enter this one-time setup token",
		"setup_token", token, "token_file", m.TokenPath())
}

func (m *Manager) loadComplete(ctx context.Context) (bool, error) {
	if m.complete.Load() {
		return true, nil
	}
	_, err := m.store.GetSetting(ctx, store.SettingSetupComplete)
	switch {
	case err == nil:
		m.complete.Store(true)
		return true, nil
	case errors.Is(err, store.ErrNotFound):
		return false, nil
	default:
		return false, err
	}
}

// NeedsSetup reports whether setup is still pending. Once complete the
// answer is cached for the life of the process.
func (m *Manager) NeedsSetup(ctx context.Context) (bool, error) {
	done, err := m.loadComplete(ctx)
	return !done, err
}

// Verify checks a setup token in constant time.
func (m *Manager) Verify(ctx context.Context, token string) bool {
	if token == "" {
		return false
	}
	return m.matches(ctx, token)
}

func (m *Manager) matches(ctx context.Context, token string) bool {
	want, err := m.store.GetSetting(ctx, store.SettingSetupTokenHash)
	if err != nil {
		return false
	}
	got := hashToken(strings.TrimSpace(token))
	return subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}

// Rotate generates a new token, stores its hash and writes the file.
func (m *Manager) Rotate(ctx context.Context) (string, error) {
	if done, err := m.loadComplete(ctx); err != nil {
		return "", err
	} else if done {
		return "", ErrComplete
	}
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))
	if err := m.store.SetSetting(ctx, store.SettingSetupTokenHash, hashToken(token)); err != nil {
		return "", err
	}
	if err := m.writeTokenFile(token); err != nil {
		return "", err
	}
	return token, nil
}

// ErrComplete is returned for token operations after setup.
var ErrComplete = errors.New("setup already completed")

// Token returns the current token from the token file.
func (m *Manager) Token(ctx context.Context) (string, error) {
	if done, err := m.loadComplete(ctx); err != nil {
		return "", err
	} else if done {
		return "", ErrComplete
	}
	t, err := m.readTokenFile()
	if err != nil {
		return "", fmt.Errorf("no setup token file (rotate to create one): %w", err)
	}
	return t, nil
}

// MarkComplete records that setup finished and destroys the token file.
func (m *Manager) MarkComplete() {
	m.complete.Store(true)
	if err := os.Remove(m.TokenPath()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		m.log.Error("could not remove setup token file", "error", err)
	}
}

func (m *Manager) TokenPath() string { return filepath.Join(m.dataDir, TokenFile) }

func (m *Manager) readTokenFile() (string, error) {
	b, err := os.ReadFile(m.TokenPath())
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func (m *Manager) writeTokenFile(token string) error {
	if err := os.MkdirAll(m.dataDir, 0o700); err != nil {
		return err
	}
	tmp := m.TokenPath() + ".tmp"
	if err := os.WriteFile(tmp, []byte(token+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.TokenPath())
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}
