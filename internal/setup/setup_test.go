package setup

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/steveljko/passlatch/internal/store"
	"github.com/steveljko/passlatch/internal/store/sqlite"
)

func newManager(t *testing.T) (*Manager, store.Store, *bytes.Buffer) {
	dir := t.TempDir()
	s, err := sqlite.Open(context.Background(), filepath.Join(dir, "db"), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	var buf bytes.Buffer
	return New(s, dir, slog.New(slog.NewTextHandler(&buf, nil))), s, &buf
}

func TestFirstRunCreatesToken(t *testing.T) {
	m, _, logs := newManager(t)
	ctx := context.Background()
	if err := m.Init(ctx, ""); err != nil {
		t.Fatal(err)
	}
	need, err := m.NeedsSetup(ctx)
	if err != nil || !need {
		t.Fatal("expected setup state")
	}
	fi, err := os.Stat(m.TokenPath())
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file mode %v", fi.Mode().Perm())
	}
	tok, err := m.Token(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), tok) {
		t.Fatal("token must be printed on first start")
	}
	if !m.Verify(ctx, tok) || m.Verify(ctx, tok+"x") || m.Verify(ctx, "") {
		t.Fatal("verify")
	}
	// Restart keeps the same token.
	if err := m.Init(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if tok2, _ := m.Token(ctx); tok2 != tok {
		t.Fatal("token changed on restart")
	}
	// Rotation invalidates the old token.
	tok3, err := m.Rotate(ctx)
	if err != nil || tok3 == tok || m.Verify(ctx, tok) || !m.Verify(ctx, tok3) {
		t.Fatal("rotate")
	}
}

func TestPresetToken(t *testing.T) {
	m, _, _ := newManager(t)
	ctx := context.Background()
	if err := m.Init(ctx, "short"); err == nil {
		t.Fatal("short preset must fail")
	}
	if err := m.Init(ctx, "a-long-preset-token-value"); err != nil {
		t.Fatal(err)
	}
	if !m.Verify(ctx, "a-long-preset-token-value") {
		t.Fatal("preset not accepted")
	}
}

func TestComplete(t *testing.T) {
	m, s, _ := newManager(t)
	ctx := context.Background()
	if err := m.Init(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting(ctx, store.SettingSetupComplete, "true"); err != nil {
		t.Fatal(err)
	}
	m.MarkComplete()
	if need, _ := m.NeedsSetup(ctx); need {
		t.Fatal("still needs setup")
	}
	if _, err := os.Stat(m.TokenPath()); !os.IsNotExist(err) {
		t.Fatal("token file must be removed")
	}
	if _, err := m.Rotate(ctx); !errors.Is(err, ErrComplete) {
		t.Fatal(err)
	}
	// A new manager sees the completed state from the database.
	m2 := New(s, t.TempDir(), slog.New(slog.DiscardHandler))
	if err := m2.Init(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if need, _ := m2.NeedsSetup(ctx); need {
		t.Fatal("restart lost completion")
	}
}
