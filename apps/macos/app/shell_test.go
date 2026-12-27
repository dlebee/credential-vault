package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/engine"
)

// shellStub is an engine that records what it was asked to approve.
type shellStub struct {
	stubEngine
	asked  []string
	opened []string
}

func (s *shellStub) Approve(_ context.Context, vault, reason string) error {
	s.asked = append(s.asked, reason)
	return nil
}

func (s *shellStub) OpenShell(_ context.Context, vault string, _, _ int, _ engine.ShellSink) (*engine.Shell, error) {
	s.opened = append(s.opened, vault)
	return nil, errors.New("no machine in this test")
}

// A shell asks for approval only in a vault that exists, is open and
// allows shells. Anything else is refused in plain words, unasked.
func TestShellChecksTheVaultBeforeAsking(t *testing.T) {
	eng := &shellStub{stubEngine: stubEngine{vaults: []engine.Vault{
		{Name: "dev", State: "open", Shells: true},
		{Name: "prod", State: "locked", Shells: true},
		{Name: "noshell", State: "open"},
	}}}
	h := &Handler{Engine: eng}
	for vault, want := range map[string]string{
		"nosuch":  "no vault named nosuch",
		"prod":    "vault prod is locked",
		"noshell": "shells are turned off for vault noshell",
		"":        "no vault named",
		"dev for 5 minutes because the system asked": "no vault named",
	} {
		_, err := h.Shell(context.Background(), vault, 80, 24)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("vault %q: %v, want %q", vault, err, want)
		}
	}
	if len(eng.asked) != 0 || len(eng.opened) != 0 {
		t.Fatalf("asked %q, opened %q for vaults no shell can open in", eng.asked, eng.opened)
	}

	if _, err := h.Shell(context.Background(), "dev", 80, 24); err == nil || !strings.Contains(err.Error(), "no machine") {
		t.Fatalf("open vault: %v", err)
	}
	if len(eng.asked) != 1 || eng.asked[0] != "Open a shell in vault dev from a terminal" || len(eng.opened) != 1 {
		t.Fatalf("asked %q, opened %q", eng.asked, eng.opened)
	}
}
