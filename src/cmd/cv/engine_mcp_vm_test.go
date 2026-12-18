//go:build darwin && integration

package main

import (
	"bufio"
	"io"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/src/core/keystore/fake"
	"github.com/dlebee/credential-vault/src/core/vault"
	"github.com/dlebee/credential-vault/src/platform"
)

// unlock_vault over MCP boots a real vault VM (only Touch ID is faked), and
// lock_vault powers it off: the same unlock path as the app's.
func TestMCPUnlockBootsRealVault(t *testing.T) {
	vaultImages(t)
	t.Setenv("CV_HOME", shortDir(t)) // unix socket paths are limited to 104 bytes
	fs := &fake.Store{}
	vault.Use(fs)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	goEngine(t, inR, inW, outR, outW, platform.StartVault)
	s := &session{t: t, in: inW, out: bufio.NewScanner(outR)}

	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})
	if r := s.do(request{Op: "create", Vault: "dev"}); !r.OK {
		t.Fatal(r.Error)
	}
	if r := s.do(request{Op: "mcp-pair-begin", Client: "Claude"}); !r.OK {
		t.Fatal(r.Error)
	}
	tok := readTokenFile(t, mcpDir()+"/claude.token")
	m, hello := dialMCP(t, tok)
	if !strings.Contains(hello, "paired as Claude") {
		t.Fatalf("hello %q", hello)
	}
	text, isErr := m.call("unlock_vault", map[string]any{"vault": "dev", "reason": "e2e: boot a real vault"})
	if isErr || !strings.Contains(text, `"result":"unlocked"`) {
		t.Fatalf("unlock_vault: %s", text)
	}
	if got := fs.Last(); got != "unlock vault “dev” for 10 minutes because Claude asked: “e2e: boot a real vault”" {
		t.Errorf("prompt %q", got)
	}
	st := s.do(request{Op: "status"})
	if len(st.Vaults) != 1 || !st.Vaults[0].Open || !st.Vaults[0].Running {
		t.Fatalf("after unlock_vault: %+v", st.Vaults)
	}
	t.Logf("unlock_vault → %s", text)
	text, isErr = m.call("lock_vault", map[string]any{"vault": "dev"})
	if isErr || !strings.Contains(text, `"result":"locked"`) {
		t.Fatalf("lock_vault: %s", text)
	}
	st = s.do(request{Op: "status"})
	if st.Vaults[0].Open || st.Vaults[0].Running {
		t.Fatalf("after lock_vault: %+v", st.Vaults)
	}
	var unlock, lock bool
	for _, e := range auditOf(t) {
		unlock = unlock || (e.Event == "vault.unlock" && e.Actor == "agent:Claude" && e.Result == "ok" && e.Detail["boot"] != "")
		lock = lock || (e.Event == "vault.lock" && e.Actor == "agent:Claude" && e.Result == "ok")
	}
	if !unlock || !lock {
		t.Errorf("audit: unlock %v lock %v", unlock, lock)
	}
}
