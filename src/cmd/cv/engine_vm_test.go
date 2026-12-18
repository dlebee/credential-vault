//go:build darwin && integration

package main

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/src/core/audit"
	"github.com/dlebee/credential-vault/src/core/keystore/fake"
	"github.com/dlebee/credential-vault/src/core/vault"
	"github.com/dlebee/credential-vault/src/platform"
)

// The real engine with a real vault VM; only Touch ID is faked.
func TestEngineWithRealVault(t *testing.T) {
	imgs, _ := filepath.Abs("../../../build/images")
	if _, err := os.Stat(imgs + "/base.ext4"); err != nil {
		t.Skip("no vault images")
	}
	t.Setenv("CV_IMAGES", imgs)
	t.Setenv("CV_HOME", t.TempDir())
	vault.Use(&fake.Store{})
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go runEngine(inR, outW, audit.Log{Path: filepath.Join(vault.Home(), "audit.log")}, platform.StartVault)
	s := &session{t: t, in: inW, out: bufio.NewScanner(outR)}

	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})
	if r := s.do(request{Op: "create", Vault: "dev", Providers: []string{"azure-cli", "kube-context"}}); !r.OK {
		t.Fatal(r.Error)
	}
	if r := s.do(request{Op: "unlock", Vault: "dev"}); !r.OK {
		t.Fatalf("unlock: %s", r.Error)
	}
	r = s.do(request{Op: "azure-account", Vault: "dev"})
	t.Logf("az account show before login: ok=%v kind=%s err=%q lines=%q", r.OK, r.Kind, r.Error, strings.Join(s.lines, " | "))
	if r.Kind == "locked" {
		a := s.do(request{Op: "audit"})
		for _, e := range a.Audit {
			t.Logf("audit: %s %s %s %v", e.Event, e.Vault, e.Result, e.Detail)
		}
	}
	if !strings.Contains(strings.Join(s.lines, " "), "az login") {
		t.Fatal("expected az to ask for a login")
	}
	r = s.do(request{Op: "run", Vault: "dev", Argv: []string{"curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "https://management.azure.com/"}})
	t.Logf("curl management.azure.com: %v", s.lines)
	r = s.do(request{Op: "run", Vault: "dev", Argv: []string{"curl", "-sS", "https://example.com/"}})
	if r.OK {
		t.Fatal("example.com reachable")
	}
	if r := s.do(request{Op: "lock", Vault: "dev"}); !r.OK {
		t.Fatal("lock")
	}
	if r := s.do(request{Op: "azure-account", Vault: "dev"}); r.Kind != "locked" {
		t.Fatal("ran after lock")
	}
	r = s.do(request{Op: "audit"})
	var net []string
	for _, e := range r.Audit {
		if e.Event == "vault.network" {
			net = append(net, e.Result+" "+e.Detail["target"])
		}
	}
	t.Logf("network log: %v", net)
	if len(net) < 2 {
		t.Fatal("network connections not in the audit log")
	}
}
