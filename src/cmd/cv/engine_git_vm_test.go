//go:build darwin && integration

package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/src/core/audit"
	"github.com/dlebee/credential-vault/src/core/keystore/fake"
	"github.com/dlebee/credential-vault/src/core/vault"
	"github.com/dlebee/credential-vault/src/platform"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Git and GitHub CLI in a real vault; only Touch ID is faked.
func TestGitAndGitHubInRealVault(t *testing.T) {
	imgs, _ := filepath.Abs("../../../build/images")
	if _, err := os.Stat(imgs + "/base.ext4"); err != nil {
		t.Skip("no vault images")
	}
	t.Setenv("CV_IMAGES", imgs)
	home, _ := os.MkdirTemp("/tmp", "cvg") // short path: unix socket names are limited to 104 bytes
	defer os.RemoveAll(home)
	t.Setenv("CV_HOME", home)
	testAllowRun = true
	vault.Use(&fake.Store{})
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go runEngine(inR, outW, audit.Log{Path: filepath.Join(vault.Home(), "audit.log")}, platform.StartVault)
	s := &session{t: t, in: inW, out: bufio.NewScanner(outR)}

	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})
	if r := s.do(request{Op: "create", Vault: "code", Providers: []string{"git", "github-cli", "digitalocean"}}); !r.OK {
		t.Fatal(r.Error)
	}
	if r := s.do(request{Op: "unlock", Vault: "code"}); !r.OK {
		t.Fatal(r.Error)
	}
	servePins(t, "github-cli", "digitalocean")
	for _, id := range []string{"github-cli", "digitalocean"} {
		if r := s.do(request{Op: "plugin-update", Vault: "code", Provider: id}); !r.OK {
			t.Fatalf("install %s: %+v", id, r)
		}
	}

	// Git: create a key inside the vault; only the public key comes out.
	r = s.do(request{Op: "git-keygen", Vault: "code"})
	if !r.OK || len(r.Output) != 1 || !strings.HasPrefix(r.Output[0], "ssh-ed25519 ") {
		t.Fatalf("keygen: %+v", r)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(r.Output[0]))
	if err != nil {
		t.Fatal(err)
	}
	if r2 := s.do(request{Op: "git-keygen", Vault: "code"}); r2.OK {
		t.Fatal("a second key with the same name was created")
	}
	sock := r.Agent

	// The real ssh-add sees the key through the agent socket.
	cmd := exec.Command("ssh-add", "-L")
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
	out, err := cmd.CombinedOutput()
	t.Logf("ssh-add -L: %s", strings.TrimSpace(string(out)))
	if err != nil || !strings.Contains(string(out), strings.Fields(r.Output[0])[1]) {
		t.Fatalf("ssh-add -L through the vault: %v %s", err, out)
	}

	// Signing works and verifies; adding a key is refused.
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ag := agent.NewClient(c)
	sig, err := ag.Sign(pub, []byte("hello"))
	if err != nil || pub.Verify([]byte("hello"), sig) != nil {
		t.Fatalf("sign/verify: %v", err)
	}
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	if err := ag.Add(agent.AddedKey{PrivateKey: k}); err == nil {
		t.Fatal("the vault agent accepted a key from the Mac")
	}
	c.Close()

	// GitHub CLI is inside the vault and not signed in yet.
	r = s.do(request{Op: "github-status", Vault: "code"})
	t.Logf("gh auth status: %q", s.lines)
	if !strings.Contains(strings.Join(s.lines, " "), "not logged") {
		t.Fatalf("gh status: %+v %q", r, s.lines)
	}
	r = s.do(request{Op: "run", Vault: "code", Argv: []string{"gh", "auth", "token"}})
	if r.Kind != "refused" {
		t.Fatalf("gh auth token not refused: %+v", r)
	}

	// DigitalOcean CLI is inside the vault and not signed in yet.
	r = s.do(request{Op: "run", Vault: "code", Argv: []string{"doctl", "version"}})
	t.Logf("doctl version: %q", s.lines)
	if !r.OK || !strings.Contains(strings.Join(s.lines, " "), "doctl version") {
		t.Fatalf("doctl missing: %+v", r)
	}
	if r := s.do(request{Op: "do-account", Vault: "code"}); r.OK {
		t.Fatal("doctl reports an account without a sign-in")
	}

	// Locked: the agent socket answers nothing.
	s.do(request{Op: "lock", Vault: "code"})
	cmd = exec.Command("ssh-add", "-L")
	cmd.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("keys listed while locked: %s", out)
	}

	var gitEvents []string
	for _, e := range s.do(request{Op: "audit"}).Audit {
		if e.Event == "vault.git" {
			gitEvents = append(gitEvents, e.Detail["event"])
		}
	}
	t.Logf("git audit: %q", gitEvents)
	if len(gitEvents) < 3 {
		t.Fatal("git activity missing from the audit log")
	}
}
