//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/fakes/kevaso"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// kvoadm on the computer goes through a real vault to a cluster on a home
// network, from a cluster folder without a credential, and only until the vault
// locks. The cluster is a stand-in on loopback, put at that address by the
// test's dialer. CV_KVOADM names a real kvoadm to run as well.
func TestHostKvoadmThroughVault(t *testing.T) {
	const id = "kevaso-admin"
	if out, err := exec.Command("make", "-C", filepath.Join(repoRoot(), "plugins", id), "dist").CombinedOutput(); err != nil {
		t.Fatalf("make %s dist: %v\n%s", id, err, out)
	}
	const host, addr, vault = "192.168.7.20", "192.168.7.20:6443", "vka"
	kev, err := kevaso.Start(host)
	if err != nil {
		t.Fatal(err)
	}
	defer kev.Close()
	home := t.TempDir()
	t.Setenv("HOME", home) // the switch writes in ~/.kevaso/clusters.d
	dir := filepath.Join(home, ".kevaso", "clusters", "home")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	folder := "cluster: home\nserver: https://" + addr + "\nca: |\n    " + strings.ReplaceAll(strings.TrimSpace(string(kev.CA())), "\n", "\n    ") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "cluster.yaml"), []byte(folder), 0o600); err != nil {
		t.Fatal(err)
	}
	h := NewHarness(t, func(c *engine.Config) {
		dial := c.DialContext
		c.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			if address == addr {
				address = kev.Addr()
			}
			return dial(ctx, network, address)
		}
	})
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	h.InstallPlugin(vault, id)

	ctx := context.Background()
	text := func(s string) protocol.UIValue {
		v, err := protocol.NewStringValue(s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	h.Approve(1)
	if err := h.Prompt.Script(promptfake.Answer{Value: []byte(kev.Invite("root", true))}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Engine.PluginEvent(ctx, vault, id, protocol.UIParams{Kind: protocol.UISubmit, ID: "kevaso-admin-sign-in",
		Values: map[string]protocol.UIValue{"kevaso-admin-line": text(kev.Login(addr)), "kevaso-admin-name": text("home")}}); err != nil {
		t.Fatal(err)
	}
	wait := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("timed out waiting for %s", what)
	}
	var view []byte
	wait("the sign-in", func() bool {
		view, _ = h.Engine.PluginView(ctx, vault, id)
		return strings.Contains(string(view), "Signed in as root") || strings.Contains(string(view), `"level":"error"`)
	})
	if strings.Contains(string(view), `"level":"error"`) {
		t.Fatalf("sign-in: %s", view)
	}
	left := func() []string {
		found, _ := filepath.Glob(filepath.Join(home, ".kevaso", "clusters.d", "*"))
		return found
	}
	real := func(args ...string) (string, error) {
		c := exec.Command(os.Getenv("CV_KVOADM"), args...)
		c.Dir = home
		c.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
		out, err := c.CombinedOutput()
		return string(out), err
	}
	works := func(when string) *kevaso.Kvo {
		t.Helper()
		if len(left()) != 0 {
			t.Fatalf("%s: on before it was switched on: %v", when, left())
		}
		h.Approve(1)
		on := true
		if v, err := h.Engine.PluginEvent(ctx, vault, id, protocol.UIParams{Kind: protocol.UIToggle, ID: "kevaso-admin-terminal:home", On: &on}); err != nil || strings.Contains(string(v), `"level":"error"`) {
			t.Fatalf("%s: switch on: %v %s", when, err, v)
		}
		kvoadm, err := kevaso.OpenKvoadm(home, dir)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := kvoadm.Get("/admin/users")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if b, _ := io.ReadAll(resp.Body); !strings.Contains(string(b), `"root"`) {
			t.Fatalf("%s: %s", when, b)
		}
		big := strings.Repeat("0123456789abcdef", 4096)
		if got, err := kvoadm.Exec("demo", "web", big); err != nil || got != big {
			t.Fatalf("%s: exec: %d bytes, %v", when, len(got), err)
		}
		if os.Getenv("CV_KVOADM") != "" {
			for want, args := range map[string]string{"home1": "host list --cluster home", "root": "users list --cluster home", "web": "kvo --cluster home get silos -n demo"} {
				if out, err := real(strings.Fields(args)...); err != nil || !strings.Contains(out, want) {
					t.Fatalf("%s: kvoadm %s: %v\n%s", when, args, err, out)
				}
			}
		}
		return kvoadm
	}
	kvoadm := works("on")
	h.Lock(vault)
	if resp, err := kvoadm.Get("/admin/users"); err != nil || resp.Header.Get("Kevaso-Proxy-Answer") != "ProxyLocked" || len(left()) != 0 {
		t.Fatalf("locked: %v %v, left %v", resp, err, left())
	}
	h.Unlock(vault, "unlock "+vault+" again")
	works("after a lock") // the sign-in is on the vault's own disk, the switch is not
	h.Lock(vault)
	h.Destroy(vault)
	if len(left()) != 0 {
		t.Errorf("destroying the vault left %v", left())
	}
}
