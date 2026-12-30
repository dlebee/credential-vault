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

// kvo on the computer goes through a real vault to a cluster on a home
// network, by address, with only the proxied context the Kevaso tab's switch gives it.
// The cluster is a stand-in on loopback, put at that address by the test's
// dialer. CV_KVO names a real kvo to run as well.
func TestHostKvoThroughVault(t *testing.T) {
	if out, err := exec.Command("make", "-C", filepath.Join(repoRoot(), "plugins", "kevaso"), "dist").CombinedOutput(); err != nil {
		t.Fatalf("make kevaso dist: %v\n%s", err, out)
	}
	const host, addr, vault = "192.168.7.20", "192.168.7.20:6443", "vkv"
	kev, err := kevaso.Start(host)
	if err != nil {
		t.Fatal(err)
	}
	defer kev.Close()
	home := t.TempDir()
	t.Setenv("HOME", home) // the switch writes in ~/.kevaso/config.d
	config := filepath.Join(home, ".kevaso", "config.yaml")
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
	h.InstallPlugin(vault, "kevaso")

	ctx := context.Background()
	text := func(s string) protocol.UIValue {
		v, err := protocol.NewStringValue(s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	h.Approve(1)
	if err := h.Prompt.Script(promptfake.Answer{Value: []byte(kev.Invite("dev", false))}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Engine.PluginEvent(ctx, vault, "kevaso", protocol.UIParams{Kind: protocol.UISubmit, ID: "kevaso-sign-in",
		Values: map[string]protocol.UIValue{"kevaso-line": text(kev.Login(addr)), "kevaso-name": text("home")}}); err != nil {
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
		view, _ = h.Engine.PluginView(ctx, vault, "kevaso")
		return strings.Contains(string(view), `"state":"Signed in","user":"dev"`) || strings.Contains(string(view), `"level":"error"`)
	})
	if strings.Contains(string(view), `"level":"error"`) {
		t.Fatalf("sign-in: %s", view)
	}
	h.Approve(1)
	on := true
	if v, err := h.Engine.PluginEvent(ctx, vault, "kevaso", protocol.UIParams{Kind: protocol.UIToggle, ID: "kevaso-terminal", On: &on}); err != nil || strings.Contains(string(v), `"level":"error"`) {
		t.Fatalf("switch on: %v %s", err, v)
	}
	get := func() string {
		kvo, err := kevaso.OpenKvo(config, vault+"/home")
		if err != nil {
			return err.Error()
		}
		resp, err := kvo.Get("/apis/kevaso/v1/namespaces/demo/silos")
		if err != nil {
			return err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	real := func(args ...string) (string, error) {
		c := exec.Command(os.Getenv("CV_KVO"), args...)
		c.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH")}
		out, err := c.CombinedOutput()
		return string(out), err
	}
	works := func(when string) {
		t.Helper()
		wait(when, func() bool { return strings.Contains(get(), `"web"`) })
		kvo, err := kevaso.OpenKvo(config, vault+"/home")
		if err != nil {
			t.Fatal(err)
		}
		big := strings.Repeat("0123456789abcdef", 4096)
		if got, err := kvo.Exec("demo", "web", big); err != nil || got != big {
			t.Fatalf("%s: exec: %d bytes, %v", when, len(got), err)
		}
		if os.Getenv("CV_KVO") != "" {
			if out, err := real("get", "silos", "-n", "demo", "--context", vault+"/home"); err != nil || !strings.Contains(out, "web") {
				t.Fatalf("%s: kvo get silos: %v\n%s", when, err, out)
			}
		}
	}
	works("on")
	h.Lock(vault)
	if got := get(); !strings.Contains(got, `"ProxyLocked"`) {
		t.Fatalf("locked: %s", got)
	}
	h.Unlock(vault, "unlock "+vault+" again")
	works("after a lock") // the sign-in is on the vault's own disk
	h.Lock(vault)
	h.Destroy(vault)
	if left, _ := filepath.Glob(filepath.Join(home, ".kevaso", "*", "*")); len(left) != 0 {
		t.Errorf("destroying the vault left %v", left)
	}
}
