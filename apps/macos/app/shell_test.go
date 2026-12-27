package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/appsock"
	"github.com/dlebee/credential-vault/core/engine"
)

// shellStub is an engine that records what it was asked to approve.
type shellStub struct {
	stubEngine
	asked  []string
	opened []string
	refuse error // what Approve answers
}

func (s *shellStub) Approve(_ context.Context, vault, reason string) error {
	s.asked = append(s.asked, reason)
	return s.refuse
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

// A shell that was asked for and not approved is told apart from every
// other refusal, so the socket can count it towards its pause.
func TestShellNotApprovedIsTheSocketsError(t *testing.T) {
	eng := &shellStub{refuse: errors.New("engine: not approved"), stubEngine: stubEngine{vaults: []engine.Vault{
		{Name: "dev", State: "open", Shells: true},
		{Name: "prod", State: "locked", Shells: true},
	}}}
	h := &Handler{Engine: eng}
	if _, err := h.Shell(context.Background(), "dev", 80, 24); !errors.Is(err, appsock.ErrNotApproved) {
		t.Fatalf("refused prompt: %v", err)
	}
	if len(eng.opened) != 0 {
		t.Fatal("a shell opened without approval")
	}
	// A refusal that showed no prompt is not that error.
	if _, err := h.Shell(context.Background(), "prod", 80, 24); err == nil || errors.Is(err, appsock.ErrNotApproved) {
		t.Fatalf("locked vault: %v", err)
	}
}
