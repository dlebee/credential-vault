package main

import (
	"strings"
	"testing"
	"time"
)

// Extending an open vault asks for Touch ID and moves its lock time; a
// cancelled touch or a locked vault changes nothing.
func TestExtendWindow(t *testing.T) {
	s, fs := start(t)
	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})
	if r := s.do(request{Op: "create", Vault: "dev"}); !r.OK {
		t.Fatalf("create: %+v", r)
	}
	if r := s.do(request{Op: "extend", Vault: "dev"}); r.OK || r.Kind != "locked" {
		t.Fatalf("extended a locked vault: %+v", r)
	}
	u := s.do(request{Op: "unlock", Vault: "dev"})
	if !u.OK {
		t.Fatalf("unlock: %+v", u)
	}
	time.Sleep(1100 * time.Millisecond)

	fs.Deny = true
	if r := s.do(request{Op: "extend", Vault: "dev"}); r.OK || r.Kind != "denied" {
		t.Fatalf("extended without a touch: %+v", r)
	}
	fs.Deny = false
	if st := s.do(request{Op: "status"}); !st.Vaults[0].OpenUntil.Equal(u.Until) {
		t.Fatalf("a cancelled touch moved the lock time: %v vs %v", st.Vaults[0].OpenUntil, u.Until)
	}

	e := s.do(request{Op: "extend", Vault: "dev"})
	if !e.OK || !e.Until.After(u.Until) {
		t.Fatalf("extend: %+v (was %v)", e, u.Until)
	}
	last := fs.Prompts[len(fs.Prompts)-1]
	if last != "keep vault “dev” open for another 10 minutes" {
		t.Fatalf("prompt: %q", last)
	}
}

// Every Touch ID prompt names the vault it is for.
func TestEveryPromptNamesTheVault(t *testing.T) {
	s, fs := start(t)
	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})
	s.do(request{Op: "create", Vault: "dev"})
	s.do(request{Op: "unlock", Vault: "dev"})
	s.do(request{Op: "set-window", Vault: "dev", Minutes: 15})
	s.do(request{Op: "set-providers", Vault: "dev", Providers: []string{"kube-context"}})
	s.do(request{Op: "extend", Vault: "dev"})
	if len(fs.Prompts) < 4 {
		t.Fatalf("expected prompts, got %q", fs.Prompts)
	}
	for _, p := range fs.Prompts {
		if !strings.Contains(p, "vault “dev”") {
			t.Errorf("prompt without the vault's name: %q", p)
		}
	}
}

// A vault can be created with, or changed to, a 1-4 minute window, and every
// prompt and audit line says "1 minute", never "1 minutes".
func TestShortWindowWording(t *testing.T) {
	s, fs := start(t)
	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})
	if r := s.do(request{Op: "create", Vault: "dev", Minutes: 1}); !r.OK {
		t.Fatalf("create with 1 minute: %+v", r)
	}
	if st := s.do(request{Op: "status"}); st.Vaults[0].Window != 1 {
		t.Fatalf("window %d, want 1", st.Vaults[0].Window)
	}
	u := s.do(request{Op: "unlock", Vault: "dev"})
	if !u.OK {
		t.Fatalf("unlock: %+v", u)
	}
	if got := fs.Last(); !strings.HasPrefix(got, "unlock vault “dev” for 1 minute (asked by") {
		t.Fatalf("unlock prompt: %q", got)
	}
	if left := time.Until(u.Until); left > time.Minute || left < 50*time.Second {
		t.Fatalf("open for %v, want about a minute", left)
	}
	if e := s.do(request{Op: "extend", Vault: "dev"}); !e.OK || fs.Last() != "keep vault “dev” open for another 1 minute" {
		t.Fatalf("extend: %+v, prompt %q", e, fs.Last())
	}
	for m := 1; m <= 4; m++ {
		if r := s.do(request{Op: "set-window", Vault: "dev", Minutes: m}); !r.OK {
			t.Fatalf("set-window %d: %+v", m, r)
		}
		if st := s.do(request{Op: "status"}); st.Vaults[0].Window != m {
			t.Fatalf("window %d, want %d", st.Vaults[0].Window, m)
		}
	}
	if r := s.do(request{Op: "set-window", Vault: "dev", Minutes: 0}); r.OK {
		t.Fatal("accepted a 0-minute window")
	}
	if r := s.do(request{Op: "set-window", Vault: "dev", Minutes: 1}); !r.OK {
		t.Fatalf("set-window 1: %+v", r)
	}
	ev := s.do(request{Op: "audit"})
	found := false
	for _, e := range ev.Audit {
		if e.Detail["window"] == "1 minute" {
			found = true
		}
		if strings.Contains(e.Detail["window"], "1 minutes") {
			t.Errorf("audit says %q", e.Detail["window"])
		}
	}
	if !found {
		t.Error("no audit line with window \"1 minute\"")
	}
}
