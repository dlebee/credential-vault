//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/fakes/kevaso"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// Kevaso signs in with an invite Kevaso Admin makes in the same real vault: the
// code goes through the vault's own supervisor. The cluster is a stand-in, as in
// TestHostKvoadmThroughVault.
func TestHostKevasoLinkThroughVault(t *testing.T) {
	for _, id := range []string{"kevaso", "kevaso-admin"} {
		if out, err := exec.Command("make", "-C", filepath.Join(repoRoot(), "plugins", id), "dist").CombinedOutput(); err != nil {
			t.Fatalf("make %s dist: %v\n%s", id, err, out)
		}
	}
	const host, addr, vault = "192.168.7.20", "192.168.7.20:6443", "vkl"
	kev, err := kevaso.Start(host)
	if err != nil {
		t.Fatal(err)
	}
	defer kev.Close()
	t.Setenv("HOME", t.TempDir())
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
	h.InstallPlugin(vault, "kevaso-admin")

	ctx := context.Background()
	submit := func(plugin, form string, values map[string]string) {
		t.Helper()
		in := map[string]protocol.UIValue{}
		for k, s := range values {
			v, err := protocol.NewStringValue(s)
			if err != nil {
				t.Fatal(err)
			}
			in[k] = v
		}
		if _, err := h.Engine.PluginEvent(ctx, vault, plugin, protocol.UIParams{Kind: protocol.UISubmit, ID: form, Values: in}); err != nil {
			t.Fatal(err)
		}
	}
	signedIn := func(plugin, user string) {
		t.Helper()
		var view []byte
		for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
			view, _ = h.Engine.PluginView(ctx, vault, plugin)
			if strings.Contains(string(view), "kvi_") {
				t.Fatal("an invite code in the view")
			}
			if strings.Contains(string(view), "Signed in as "+user) {
				return
			}
		}
		t.Fatalf("%s is not signed in: %s", plugin, view)
	}
	h.Approve(1)
	if err := h.Prompt.Script(promptfake.Answer{Value: []byte(kev.Invite("root", true))}); err != nil {
		t.Fatal(err)
	}
	submit("kevaso-admin", "kevaso-admin-sign-in", map[string]string{"kevaso-admin-line": kev.Login(addr), "kevaso-admin-name": "home"})
	signedIn("kevaso-admin", "root")

	if _, err := h.Engine.PluginView(ctx, vault, "kevaso"); err != nil {
		t.Fatal(err)
	}
	h.Approve(1)
	submit("kevaso", "kevaso-link", map[string]string{"kevaso-link-cluster": "home", "kevaso-link-user": "ann", "kevaso-link-role": "editor"})
	signedIn("kevaso", "ann")
	if b := kev.Bindings(); len(b) != 1 || b["clusterrolebindings/ann-clusterrole-editor"].User != "ann" || len(kev.Invites()) != 0 {
		t.Fatalf("%v, %d invites left", b, len(kev.Invites()))
	}
	// The vault's report of the call reaches the activity, without the code.
	entries, err := h.Engine.Audit(vault, audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	for _, e := range entries {
		if e.Kind == "integration.call" && strings.HasPrefix(e.Fields["call"], "cv/kevaso/v1/invite") && e.Fields["ok"] == "true" {
			calls++
		}
		for _, v := range e.Fields {
			if strings.Contains(v, "kvi_") {
				t.Fatal("an invite code in the activity")
			}
		}
	}
	if calls != 2 {
		t.Errorf("%d calls between the plugins in the activity", calls)
	}
	h.Lock(vault)
	h.Destroy(vault)
}
