//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dlebee/credential-vault/core/engine"
	opfake "github.com/dlebee/credential-vault/core/fakes/op"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/fakes/sshd"
	"github.com/dlebee/credential-vault/core/onepassword"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// The computer's own ssh and git log in to a real sshd with a key that only a
// real vault has, and cannot while it is locked. The sshd is on loopback, and
// ssh gets a home folder of the test's. A second key is picked from 1Password,
// from a stand-in for op.
func TestHostSSHThroughVault(t *testing.T) {
	if out, err := exec.Command("make", "-C", filepath.Join(repoRoot(), "plugins", "ssh"), "dist").CombinedOutput(); err != nil {
		t.Fatalf("make ssh dist: %v\n%s", err, out)
	}
	srv, err := sshd.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	const vault = "vssh"
	home := t.TempDir()
	t.Setenv("HOME", home)
	config := filepath.Join(home, ".ssh", "config")
	mine := srv.Aliases(home, "one", "other", "fromop")
	if err := os.MkdirAll(filepath.Dir(config), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte(mine), 0o600); err != nil {
		t.Fatal(err)
	}
	op, opKey := opWithKey(t, "Lab server")
	h := NewHarness(t, func(cfg *engine.Config) {
		cfg.SecretBridge = onepassword.NewWithOp(func() onepassword.Settings { return onepassword.Settings{On: true} }, op.Path)
	})
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	h.InstallPlugin(vault, "ssh")

	event := func(ev protocol.UIParams, values map[string]string) string {
		t.Helper()
		if values != nil {
			ev.Values = map[string]protocol.UIValue{}
			for k, s := range values {
				v, err := protocol.NewStringValue(s)
				if err != nil {
					t.Fatal(err)
				}
				ev.Values[k] = v
			}
		}
		v, err := h.Engine.PluginEvent(context.Background(), vault, "ssh", ev)
		if err != nil || strings.Contains(string(v), `"level":"error"`) {
			t.Fatalf("%s: %v %s", ev.ID, err, v)
		}
		return string(v)
	}
	v := event(protocol.UIParams{Kind: protocol.UISubmit, ID: "ssh-make"}, map[string]string{"ssh-make-name": "work"})
	_, rest, _ := strings.Cut(v, `"value":"ssh-ed25519 `)
	public, _, _ := strings.Cut(rest, `"`)
	if err := srv.Authorize("ssh-ed25519 " + public); err != nil {
		t.Fatal(err)
	}
	event(protocol.UIParams{Kind: protocol.UISubmit, ID: "ssh-add-host"}, map[string]string{"ssh-host-name": "one", "ssh-host-key": "work"})
	h.Approve(1)
	on := true
	event(protocol.UIParams{Kind: protocol.UIToggle, ID: "ssh-terminal", On: &on}, nil)

	login := func(host string) (string, error) { return srv.Run(home, nil, "ssh", host, "echo in") }
	works := func(when string) {
		t.Helper()
		start := time.Now()
		if out, err := login("one"); err != nil || out != "in\n" {
			t.Fatalf("%s: ssh: %v %s", when, err, out)
		}
		t.Logf("%s: ssh took %s", when, time.Since(start).Round(time.Millisecond))
	}
	works("on")
	if out, err := login("other"); err == nil {
		t.Fatalf("a server that was not chosen: %s", out)
	}

	if err := srv.Authorize("ssh-ed25519 "+public, opKey); err != nil {
		t.Fatal(err)
	}
	if err := h.Prompt.Script(promptfake.Answer{Choose: true}); err != nil {
		t.Fatal(err)
	}
	if err := h.Prompt.ScriptPick(promptfake.PickAnswer{Row: "Lab server"}); err != nil {
		t.Fatal(err)
	}
	h.Approve(1)
	event(protocol.UIParams{Kind: protocol.UISubmit, ID: "ssh-bring"}, map[string]string{"ssh-bring-name": "server"})
	event(protocol.UIParams{Kind: protocol.UISubmit, ID: "ssh-add-host"}, map[string]string{"ssh-host-name": "fromop", "ssh-host-key": "server"})
	if out, err := login("fromop"); err != nil || out != "in\n" {
		t.Fatalf("with the key from 1Password: %v %s", err, out)
	}
	if err := os.Remove(op.Path); err != nil { // the vault does not need op again
		t.Fatal(err)
	}
	if out, err := srv.Run(home, nil, "git", "init", "-q", "--bare", "repo.git"); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}
	if out, err := srv.Run(home, nil, "git", "clone", "-q", "one:"+home+"/repo.git", "copy"); err != nil {
		t.Fatalf("git clone: %v %s", err, out)
	}
	h.Lock(vault)
	start := time.Now()
	if out, err := login("one"); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("locked, after %s: %s", time.Since(start), out)
	}
	h.Unlock(vault, "unlock "+vault+" again")
	works("right after an unlock") // the key is on the vault's own disk
	if out, err := login("fromop"); err != nil || out != "in\n" {
		t.Fatalf("with the key from 1Password after an unlock: %v %s", err, out)
	}
	h.Lock(vault)
	h.Destroy(vault)
	if got, _ := os.ReadFile(config); string(got) != mine {
		t.Errorf("destroying the vault left ssh's config as\n%s", got)
	}
	if out, err := login("one"); err == nil {
		t.Errorf("logged in without the vault: %s", out)
	}
}

// opWithKey is a stand-in for 1Password's op with one SSH Key item called
// title, which holds a new private key in OpenSSH's format, and the public key.
func opWithKey(t *testing.T, title string) (op *opfake.Op, public string) {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(private, "")
	if err != nil {
		t.Fatal(err)
	}
	line, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	op = opfake.New(t, map[string]string{"team.example": strings.Repeat("A", 26)},
		opfake.Item{ID: strings.Repeat("i", 26), VaultID: strings.Repeat("v", 26), Title: title, Vault: "Lab", Category: "SSH_KEY", Key: pem.EncodeToMemory(block)})
	return op, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(line)))
}
