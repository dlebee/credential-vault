//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"encoding/json"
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

// kevasoCluster is a stand-in cluster and its control plane, put at an address
// of a home network by the test's dialer.
type kevasoCluster struct {
	*kevaso.Server
	box *kevaso.Machine
}

const kevasoHost, kevasoAddr = "192.168.7.20", "192.168.7.20:6443"

func startKevaso(t *testing.T) *kevasoCluster {
	t.Helper()
	kev, err := kevaso.Start(kevasoHost)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = kev.Close() })
	box, err := kevaso.StartMachine(kev, kevasoHost)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = box.Close() })
	return &kevasoCluster{kev, box}
}

func (k *kevasoCluster) dial(c *engine.Config) {
	dial := c.DialContext
	c.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		switch address {
		case kevasoAddr:
			address = k.Addr()
		case kevasoHost + ":22":
			address = k.box.Addr()
		}
		return dial(ctx, network, address)
	}
}

// signInKevasoAdmin makes a key in the SSH plugin and signs Kevaso Admin in
// with it, as home. The user there has sudo.
func signInKevasoAdmin(t *testing.T, h *Harness, vault string) {
	t.Helper()
	submitTab(t, h, vault, "ssh", "ssh-make", map[string]string{"ssh-make-name": "work"})
	h.Approve(1)
	submitTab(t, h, vault, "kevaso-admin", "kevaso-admin-ssh", map[string]string{"kevaso-admin-ssh-address": "ubuntu@" + kevasoHost, "kevaso-admin-ssh-key": "work", "kevaso-admin-ssh-name": "home"})
	waitTab(t, h, vault, "kevaso-admin", `"state":"Signed in"`)
}

// signInKevaso signs Kevaso in with an administrator's invite, as home.
func signInKevaso(t *testing.T, h *Harness, vault string, kev *kevasoCluster) {
	t.Helper()
	h.Approve(1)
	if err := h.Prompt.Script(promptfake.Answer{Value: []byte(kev.Invite("dev", false))}); err != nil {
		t.Fatal(err)
	}
	submitTab(t, h, vault, "kevaso", "kevaso-sign-in", map[string]string{"kevaso-line": kev.Login(kevasoAddr), "kevaso-name": "home"})
	waitTab(t, h, vault, "kevaso", `"state":"Signed in","user":"dev"`)
}

func submitTab(t *testing.T, h *Harness, vault, plugin, form string, values map[string]string) {
	t.Helper()
	in := map[string]protocol.UIValue{}
	for k, s := range values {
		v, err := protocol.NewStringValue(s)
		if err != nil {
			t.Fatal(err)
		}
		in[k] = v
	}
	if v, err := h.Engine.PluginEvent(context.Background(), vault, plugin, protocol.UIParams{Kind: protocol.UISubmit, ID: form, Values: in}); err != nil || strings.Contains(string(v), `"level":"error"`) {
		t.Fatalf("%s: %v %s", form, err, v)
	}
}

func waitTab(t *testing.T, h *Harness, vault, plugin, text string) {
	t.Helper()
	var view []byte
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		view, _ = h.Engine.PluginView(context.Background(), vault, plugin)
		if strings.Contains(string(view), "kvi_") {
			t.Fatal("an invite code in the view")
		}
		if strings.Contains(string(view), text) {
			return
		}
	}
	t.Fatalf("%s does not say %q: %s", plugin, text, view)
}

// Kevaso Admin signs in over SSH in a real vault, with a key that the SSH plugin
// there keeps, and Kevaso with an invite Kevaso Admin makes. The signature and
// the code go through the vault's own supervisor. The cluster is a stand-in.
func TestHostKevasoLinkThroughVault(t *testing.T) {
	for _, id := range []string{"ssh", "kevaso", "kevaso-admin"} {
		if out, err := exec.Command("make", "-C", filepath.Join(repoRoot(), "plugins", id), "dist").CombinedOutput(); err != nil {
			t.Fatalf("make %s dist: %v\n%s", id, err, out)
		}
	}
	const vault = "vkl"
	kev := startKevaso(t)
	t.Setenv("HOME", t.TempDir())
	h := NewHarness(t, kev.dial)
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	h.InstallPlugin(vault, "ssh")
	h.InstallPlugin(vault, "kevaso")
	h.InstallPlugin(vault, "kevaso-admin")

	ctx := context.Background()
	signInKevasoAdmin(t, h, vault)
	if l := kev.box.Logins(); len(l) != 1 || !strings.HasPrefix(l[0], "ubuntu SHA256:") || kev.box.Open() != 0 {
		t.Fatalf("logins %v, %d open", l, kev.box.Open())
	}
	if c := kev.Certificates(); len(c) != 2 || c[0].Used && !c[0].Ended || c[1].Used && !c[1].Ended {
		t.Fatalf("certificates %+v", c)
	}
	rules, err := h.Engine.Rules(vault)
	if raw, _ := json.Marshal(rules); err != nil || !strings.Contains(string(raw), kevasoAddr) || strings.Contains(string(raw), kevasoHost+":22") {
		t.Fatalf("rules %s, %v", raw, err)
	}

	if _, err := h.Engine.PluginView(ctx, vault, "kevaso"); err != nil {
		t.Fatal(err)
	}
	h.Approve(1)
	submitTab(t, h, vault, "kevaso", "kevaso-link", map[string]string{"kevaso-link-cluster": "home", "kevaso-link-user": "ann", "kevaso-link-role": "editor"})
	waitTab(t, h, vault, "kevaso", `"state":"Signed in","user":"ann"`)
	if b := kev.Bindings(); len(b) != 1 || b["clusterrolebindings/ann-clusterrole-editor"].User != "ann" || len(kev.Invites()) != 0 {
		t.Fatalf("%v, %d invites left", b, len(kev.Invites()))
	}
	// The vault's report of the calls reaches the activity, without the code.
	// The last call, invite-done, follows the sign-in, so wait for it.
	calls, logins := 0, 0
	for end := time.Now().Add(15 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		entries, err := h.Engine.Audit(vault, audit.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		calls, logins = 0, 0
		for _, e := range entries {
			if e.Kind == "integration.call" && strings.HasPrefix(e.Fields["call"], "cv/kevaso/v1/invite") && e.Fields["ok"] == "true" {
				calls++
			}
			if e.Kind == "integration.call" && e.Fields["call"] == "cv/kevaso-admin/v1/login" && e.Fields["ok"] == "true" {
				logins++
			}
			for _, v := range e.Fields {
				if strings.Contains(v, "kvi_") {
					t.Fatal("an invite code in the activity")
				}
			}
		}
		if calls >= 2 && logins >= 1 || time.Now().After(end) {
			break
		}
	}
	if calls != 2 || logins != 1 {
		t.Errorf("%d and %d calls between the plugins in the activity", calls, logins)
	}
	h.Lock(vault)
	h.Destroy(vault)
}
