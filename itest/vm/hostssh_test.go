//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/fakes/sshd"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// The computer's own ssh and git log in to a real sshd with a key that only a
// real vault has, and cannot while it is locked. The sshd is on loopback, and
// ssh gets a home folder of the test's.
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
	mine := srv.Aliases(home, "one", "other")
	if err := os.MkdirAll(filepath.Dir(config), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte(mine), 0o600); err != nil {
		t.Fatal(err)
	}
	h := NewHarness(t)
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
	h.Lock(vault)
	h.Destroy(vault)
	if got, _ := os.ReadFile(config); string(got) != mine {
		t.Errorf("destroying the vault left ssh's config as\n%s", got)
	}
	if out, err := login("one"); err == nil {
		t.Errorf("logged in without the vault: %s", out)
	}
}
