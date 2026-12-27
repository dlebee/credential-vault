//go:build fakes

package engine_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/channels"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/releases"
)

// helloAddr is the loopback address of Hello's channel.
func helloAddr(h *harness) string {
	url, _, _, _ := channelFiles(h.root)
	return strings.TrimPrefix(url, "https://")
}

func portTaken(addr string) bool {
	ln, err := net.Listen("tcp", addr)
	if err == nil {
		ln.Close()
		return false
	}
	return true
}

// helloAnswers reports whether a client with Hello's certificate gets an
// answer on its channel.
func helloAnswers(t *testing.T, h *harness) bool {
	t.Helper()
	url, ca, cert, key := channelFiles(h.root)
	client := tlsClient(t, ca, cert, key, true)
	client.Timeout = 3 * time.Second
	resp, err := client.Get(url + "/ping")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return true
}

// failingStartSource is a plugin whose start always fails.
const failingStartSource = `//go:build wasip1

package main

import pdk "github.com/extism/go-pdk"

func main() {}

//go:wasmexport start
func start() int32 {
	pdk.SetErrorString("this plugin does not start")
	return 1
}

//go:wasmexport stop
func stop() int32 {
	_ = pdk.OutputJSON(map[string]any{})
	return 0
}

//go:wasmexport ui
func ui() int32 {
	_ = pdk.OutputJSON(map[string]any{})
	return 0
}

//go:wasmexport merge
func merge() int32 {
	_ = pdk.OutputJSON(map[string]any{})
	return 0
}
`

// A plugin whose start fails, after its channel's port was bound for it,
// keeps the port: no other program can bind it while the vault is open or
// after it locks, and the port goes when the plugin is removed.
func TestFailedStartKeepsPortBound(t *testing.T) {
	h := newHarness(t)
	dist := buildWasmPluginSrc(t, "failer", "plugins/failer", nil, map[string][]string{"noopd": {"git"}}, failingStartSource)
	h.createAndUnlock()
	src := installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/failer"},
		Folder: &releases.LocalFolder{Dir: dist},
	}
	plan, err := h.eng.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Install(context.Background(), plan, installer.Choices{}, ""); err == nil {
		t.Fatal("a plugin whose start fails was installed without an error")
	}
	raw, err := os.ReadFile(filepath.Join(h.root, "channels", "prod", "failer", "git", "port"))
	if err != nil {
		t.Fatalf("the plugin's port was never bound: %v", err)
	}
	addr := "127.0.0.1:" + strings.TrimSpace(string(raw))
	if !portTaken(addr) {
		t.Fatalf("after a failed start, %s could be bound by another program", addr)
	}
	// Nothing is served on it: a client is closed at once.
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("hello\n"))
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil {
		t.Fatalf("a plugin that did not start is served: n=%d err=%v", n, err)
	}
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	if !portTaken(addr) {
		t.Fatalf("after the lock, %s could be bound by another program", addr)
	}
	h.approve(1)
	if err := h.eng.Remove(context.Background(), "prod", "failer", ""); err != nil {
		t.Fatal(err)
	}
	if portTaken(addr) {
		t.Fatalf("%s is still bound after its plugin was removed", addr)
	}
}

// A plugin whose files were changed on disk is not started at the next
// unlock, and its port, still bound from before, serves nothing: the
// daemon in the vault is not reachable through it.
func TestRefusedPluginIsNotServedAfterUnlock(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	addr := helloAddr(h)
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	wasms, err := filepath.Glob(filepath.Join(h.root, "plugins", "prod", "hello", "*", "plugin.wasm"))
	if err != nil || len(wasms) != 1 {
		t.Fatalf("installed plugin.wasm: %v %v", wasms, err)
	}
	if err := os.WriteFile(wasms[0], []byte("not wasm"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.unlockWith(1); err != nil {
		t.Fatal(err)
	}
	if !auditHas(t, h, "prod", "plugin.start.failed") {
		t.Fatal("the changed plugin was not refused")
	}
	if !portTaken(addr) {
		t.Fatalf("a refused plugin's port %s could be bound by another program", addr)
	}
	if helloAnswers(t, h) {
		t.Fatal("a refused plugin's port reaches its daemon")
	}
	rows, err := h.eng.Audit("prod", audit.Filter{Kind: channels.KindOpen})
	if err != nil || len(rows) != 0 {
		t.Fatalf("a connection was opened into the vault for a refused plugin: %v %v", rows, err)
	}
}

// While an update's files go into an open vault, the plugin's port stays
// bound: there is no moment another program can take it.
func TestUpdateKeepsPortBound(t *testing.T) {
	var addr atomic.Value
	var checks, free atomic.Int32
	h := newHarness(t, func(cfg *engine.Config) {
		hellod := cfg.DaemonFile
		cfg.DaemonFile = func(plugin, name, installed string) (string, error) {
			// Called while a plugin's files are pushed: at an update,
			// after the old version was stopped and before the new one
			// starts.
			if a, _ := addr.Load().(string); a != "" {
				checks.Add(1)
				if !portTaken(a) {
					free.Add(1)
				}
			}
			return hellod(plugin, name, installed)
		}
	})
	h.createAndUnlock()
	dir := copyDir(t, h.dist)
	if err := h.installHello(dir); err != nil {
		t.Fatal(err)
	}
	helloRuns(t, h, "0.1.0")
	addr.Store(helloAddr(h))
	publishHello(t, dir, "0.2.0", "")
	up, err := h.eng.Update(context.Background(), "prod", "hello")
	if err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Install(context.Background(), up.Plan, installer.Choices{}, "Update Hello in vault prod"); err != nil {
		t.Fatal(err)
	}
	if checks.Load() == 0 {
		t.Fatal("the update pushed no daemon: nothing was checked")
	}
	if n := free.Load(); n != 0 {
		t.Fatalf("during the update the port could be bound by another program (%d of %d looks)", n, checks.Load())
	}
	helloRuns(t, h, "0.2.0")
	if got := helloAddr(h); got != addr.Load().(string) {
		t.Fatalf("address moved from %s to %s", addr.Load(), got)
	}
	if !helloAnswers(t, h) {
		t.Fatal("hello does not answer after the update")
	}
}

// Removing a plugin from a locked vault lets its port go: nothing of a
// plugin that is gone stays bound until the app quits.
func TestRemoveFromLockedVaultReleasesPort(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	addr := helloAddr(h)
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	if !portTaken(addr) {
		t.Fatal("the port is not held while locked")
	}
	h.approve(1)
	if err := h.eng.Remove(context.Background(), "prod", "hello", ""); err != nil {
		t.Fatal(err)
	}
	if portTaken(addr) {
		t.Fatalf("%s is still bound after its plugin was removed", addr)
	}
}

// At the app's start, an installed manifest that names another plugin than
// the one whose folder it is in binds nothing under that other name.
func TestStartHoldsNoPortsForAnotherPluginsName(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	addr := helloAddr(h)
	if err := h.eng.Close(); err != nil {
		t.Fatal(err)
	}
	manifests, err := filepath.Glob(filepath.Join(h.root, "plugins", "prod", "hello", "*", "cvplugin.yaml"))
	if err != nil || len(manifests) != 1 {
		t.Fatalf("installed cvplugin.yaml: %v %v", manifests, err)
	}
	raw, err := os.ReadFile(manifests[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "\nid: hello\n") {
		t.Fatal("the manifest has no id line to change")
	}
	if err := os.WriteFile(manifests[0], []byte(strings.Replace(string(raw), "\nid: hello\n", "\nid: other\n", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	h.eng = h.newEngine()
	if _, err := os.Stat(filepath.Join(h.root, "channels", "prod", "other")); err == nil {
		t.Fatal("ports were bound for the plugin the changed manifest names")
	}
	if portTaken(addr) {
		t.Fatal("hello's port was bound from a manifest that is not hello's")
	}
}

// A port that another program took while the app was not running is said
// in the vault's activity log at the app's start, and the app does not
// move to another port.
func TestPortTakenAtStartIsRecorded(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	addr := helloAddr(h)
	if err := h.eng.Close(); err != nil {
		t.Fatal(err)
	}
	other, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	h.eng = h.newEngine()
	rows, err := h.eng.Audit("prod", audit.Filter{Kind: engine.KindPortsNotHeld})
	if err != nil || len(rows) != 1 || rows[0].Plugin != "hello" || rows[0].Fields["error"] == "" {
		t.Fatalf("activity log after a start with the port taken: %+v %v", rows, err)
	}
	said := false
	for _, l := range h.eng.Logs() {
		if l.Vault == "prod" && l.Plugin == "hello" && strings.Contains(l.Message, "ports not held") {
			said = true
		}
	}
	if !said {
		t.Fatal("the app's log does not say the port is not held")
	}
	if got := helloAddr(h); got != addr {
		t.Fatalf("address moved from %s to %s", addr, got)
	}
	// The vault's status says it, in words for the person, until the
	// port is the app's again.
	warnings := func() []string {
		t.Helper()
		list, err := h.eng.ListVaults()
		if err != nil || len(list) != 1 {
			t.Fatalf("vaults: %+v %v", list, err)
		}
		return list[0].PortWarnings
	}
	_, port, _ := net.SplitHostPort(addr)
	want := "Port " + port + " (Hello) is held by another program. Tools using it are not talking to this vault."
	if got := warnings(); len(got) != 1 || got[0] != want {
		t.Fatalf("warnings %q, want %q", got, want)
	}
	other.Close()
	if err := h.unlockWith(1); err != nil {
		t.Fatal(err)
	}
	if got := warnings(); len(got) != 0 {
		t.Fatalf("warnings after the plugin took its port back: %q", got)
	}
}
