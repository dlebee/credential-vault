package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
)

type stubEngine struct {
	vaults   []engine.Vault
	locked   []string
	unlocked []string
}

func (s *stubEngine) ListVaults() ([]engine.Vault, error) {
	return append([]engine.Vault(nil), s.vaults...), nil
}

func (s *stubEngine) Lock(vault string) error {
	s.locked = append(s.locked, vault)
	for i := range s.vaults {
		if s.vaults[i].Name == vault {
			s.vaults[i].State = "locked"
		}
	}
	return nil
}

func (s *stubEngine) Unlock(ctx context.Context, vault, reason string, d time.Duration) error {
	s.unlocked = append(s.unlocked, vault)
	for i := range s.vaults {
		if s.vaults[i].Name == vault {
			s.vaults[i].State = "open"
		}
	}
	return nil
}

func (s *stubEngine) Close() error { return nil }

func TestHandlerStatus(t *testing.T) {
	h := &Handler{
		Version: "dev",
		Engine: &stubEngine{vaults: []engine.Vault{
			{Name: "prod", State: "open"},
			{Name: "dev", State: "locked"},
		}},
	}
	st, err := h.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != "dev" {
		t.Fatalf("version %q", st.Version)
	}
	if len(st.Vaults) != 2 || st.Vaults[0].Name != "prod" || st.Vaults[0].State != "open" {
		t.Fatalf("vaults %+v", st.Vaults)
	}
}

func TestHandlerUnlockAndLockVault(t *testing.T) {
	eng := &stubEngine{vaults: []engine.Vault{
		{Name: "prod", State: "locked"},
	}}
	h := &Handler{Engine: eng}
	if err := h.Unlock(context.Background(), "prod", ""); err != nil {
		t.Fatal(err)
	}
	if len(eng.unlocked) != 1 || eng.unlocked[0] != "prod" {
		t.Fatalf("unlocked %v", eng.unlocked)
	}
	if err := h.LockVault("prod"); err != nil {
		t.Fatal(err)
	}
	if len(eng.locked) != 1 || eng.locked[0] != "prod" {
		t.Fatalf("locked %v", eng.locked)
	}
}

func TestHandlerLockAll(t *testing.T) {
	eng := &stubEngine{vaults: []engine.Vault{
		{Name: "prod", State: "open"},
		{Name: "dev", State: "locked"},
	}}
	h := &Handler{Engine: eng}
	if err := h.LockAll(); err != nil {
		t.Fatal(err)
	}
	if len(eng.locked) != 1 || eng.locked[0] != "prod" {
		t.Fatalf("locked %v", eng.locked)
	}
}

func TestHandlerSSHAgentForMissing(t *testing.T) {
	h := &Handler{
		Root: t.TempDir(),
		Engine: &stubEngine{vaults: []engine.Vault{
			{Name: "prod", State: "locked"},
		}},
	}
	_, err := h.SSHAgentFor(context.Background(), "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJustATestKeyForTheHandlerXXXX comment")
	if err == nil {
		t.Fatal("expected error when no open vault holds the key")
	}
}

func TestHandlerSSHAgentForBadKey(t *testing.T) {
	h := &Handler{Root: t.TempDir(), Engine: &stubEngine{}}
	_, err := h.SSHAgentFor(context.Background(), "not-a-key")
	if err == nil {
		t.Fatal("expected parse error")
	}
}

func TestGitSSHSocket(t *testing.T) {
	got := GitSSHSocket("/tmp/cvroot", "prod")
	want := "/tmp/cvroot/sockets/prod/git/ssh.sock"
	if got != want {
		t.Fatalf("socket %q want %q", got, want)
	}
}

func TestParsePublicKeyEmpty(t *testing.T) {
	if _, err := parsePublicKey("  "); err == nil {
		t.Fatal(errors.New("empty key accepted"))
	}
}
