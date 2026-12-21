//go:build fakes

package rules

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/fakes/biometric"
	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/spec/manifest"
)

func keyedStore(t *testing.T, dir string, k *statemac.Keyring) *Store {
	t.Helper()
	clk := func() time.Time { return time.Date(2026, 12, 19, 0, 51, 0, 0, time.UTC) }
	lg, err := audit.Open(filepath.Join(dir, "audit"), audit.WithClock(clk))
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(dir, "rules"), biometric.New(), func(string) (*audit.Log, error) { return lg, nil }, WithClock(clk), WithKeys(k))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestRulesMACRefusesEditAndKeepsOwnWrites(t *testing.T) {
	dir := t.TempDir()
	master := []byte("0123456789abcdef0123456789abcdef")
	k := statemac.New()
	_ = k.SetMaster(master)
	k.SetAdopted(true)
	s := keyedStore(t, dir, k)
	m, err := manifest.Parse([]byte(fixedYAML))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyInstall("prod", m, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Block("prod", "github.com:443"); err != nil {
		t.Fatal(err)
	}
	if err := s.Verify("prod"); err != nil {
		t.Fatalf("own writes: %v", err)
	}

	// After a restart, without the key: shown, not used.
	k2 := statemac.New()
	k2.SetAdopted(true)
	unwraps := 0
	k2.SetUnlocker(func(context.Context, string) error { unwraps++; return k2.SetMaster(master) })
	s2 := keyedStore(t, t.TempDir(), k2)
	s2.dir = s.dir
	if list, err := s2.List("prod"); err != nil || len(list) != 1 {
		t.Fatalf("list without key: %v %v", list, err)
	}
	if _, err := s2.Allowed("prod", "fixed", "d", "github.com", 443); !errors.Is(err, statemac.ErrNoKey) {
		t.Fatalf("allowed without key: %v", err)
	}
	// A change while the key is missing fetches it first (one Touch ID).
	// The fake approver has nothing scripted, so the unblock itself is then
	// refused.
	_ = s2.Unblock(context.Background(), "prod", "github.com:443")
	if unwraps != 1 {
		t.Fatalf("unwraps: %d", unwraps)
	}

	path := filepath.Join(s.dir, "prod.json")
	raw, _ := os.ReadFile(path)
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), `"blocked": true`, `"blocked": false`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Allowed("prod", "fixed", "d", "github.com", 443); !statemac.IsRefused(err) {
		t.Fatalf("allowed after an edit: %v", err)
	}
	if err := s.Block("prod", "github.com:443"); !statemac.IsRefused(err) {
		t.Fatalf("a write on top of an edited file: %v", err)
	}
}
