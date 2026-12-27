//go:build fakes

package engine_test

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/fakes/testhome"
	vmfake "github.com/dlebee/credential-vault/core/fakes/vm"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/guest/supervisor"
)

// removalHarness is a vault whose disk is one folder at every boot, with a
// plugin called azure-cli whose daemon refuses "uninstall", so what is
// deleted is deleted by the vault's agent.
type removalHarness struct {
	*harness
	disk string
	dist string
}

func newRemovalHarness(t *testing.T) *removalHarness {
	t.Helper()
	daemon := filepath.Join(t.TempDir(), "refused")
	build := exec.Command("go", "build", "-o", daemon, "./testdata/refused")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the daemon: %v\n%s", err, out)
	}
	h := &removalHarness{harness: newHarness(t, func(cfg *engine.Config) {
		files := cfg.DaemonFile
		cfg.DaemonFile = func(plugin, name, installed string) (string, error) {
			if plugin == "azure-cli" {
				return daemon, nil
			}
			return files(plugin, name, installed)
		}
	})}
	disk, err := os.MkdirTemp(testhome.TempRoot(), "cvd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(disk) })
	h.disk = disk
	if err := h.hyper.SetGuest(h.keptGuest); err != nil {
		t.Fatal(err)
	}
	h.dist = buildWasmPlugin(t, "azure-cli", "plugins/azure-cli", nil, map[string][]string{"cli": nil}, "", "", "", "")
	h.createAndUnlock()
	h.add()
	return h
}

func (h *removalHarness) keptGuest(g vmfake.GuestEnv) {
	run, err := os.MkdirTemp(testhome.TempRoot(), "cvr")
	if err != nil {
		return
	}
	defer os.RemoveAll(run)
	sup, err := supervisor.New(supervisor.Config{
		Vault: g.Vault(), Dir: filepath.Join(run, "run"), DataDir: filepath.Join(h.disk, "data"),
		KillWait: 200 * time.Millisecond, ListenWait: 3 * time.Second,
	})
	if err != nil {
		return
	}
	ag, err := agent.New(agent.Config{
		Vault: g.Vault(), ToolsDir: filepath.Join(h.disk, "tools"), DaemonsDir: filepath.Join(h.disk, "daemons"),
		Supervisor: sup, Unlocker: nopUnlock{}, DialHost: func() (net.Conn, error) { return g.DialHost(3128) },
	})
	if err != nil {
		return
	}
	ln, err := g.ListenVsock(agent.DefaultVsockPort)
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ag.Serve(ctx, ln) }()
	<-g.Stopping()
	cancel()
	_ = ln.Close()
	shut, done := context.WithTimeout(context.Background(), 2*time.Second)
	_ = sup.Shutdown(shut)
	done()
}

func (h *removalHarness) add() {
	h.t.Helper()
	plan, err := h.eng.Plan(context.Background(), installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/azure-cli"},
		Folder: &releases.LocalFolder{Dir: h.dist},
	}, "prod", nil)
	if err != nil {
		h.t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Install(context.Background(), plan, installer.Choices{}, ""); err != nil {
		h.t.Fatal(err)
	}
}

func (h *removalHarness) remove() {
	h.t.Helper()
	h.approve(1)
	if err := h.eng.Remove(context.Background(), "prod", "azure-cli", ""); err != nil {
		h.t.Fatalf("remove: %v", err)
	}
}

func (h *removalHarness) lock() {
	h.t.Helper()
	if err := h.eng.Lock("prod"); err != nil {
		h.t.Fatal(err)
	}
}

func (h *removalHarness) unlock() {
	h.t.Helper()
	h.approve(1)
	if err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		h.t.Fatal(err)
	}
}

func (h *removalHarness) write(name, body string) {
	h.t.Helper()
	path := filepath.Join(h.disk, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		h.t.Fatal(err)
	}
}

func (h *removalHarness) has(name string) bool {
	_, err := os.Stat(filepath.Join(h.disk, name))
	return err == nil
}

func (h *removalHarness) warnings() string {
	h.t.Helper()
	list, err := h.eng.ListVaults()
	if err != nil || len(list) != 1 {
		h.t.Fatalf("vaults: %+v %v", list, err)
	}
	return strings.Join(list[0].PortWarnings, "\n")
}

func (h *removalHarness) causes(kind string) string {
	h.t.Helper()
	rows, err := h.eng.Audit("prod", audit.Filter{Kind: kind})
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.Plugin+" "+r.Fields["cause"])
	}
	return strings.Join(out, ",")
}

const (
	azTokens  = "home/.azure/msal_token_cache.json"
	azProfile = "home/.azure/azureProfile.json"
	azConfig  = "home/.azure/config"
	azData    = "data/azure-cli/cli/state"
	ghHosts   = "home/.config/gh/hosts.yml"
)

// Removing a plugin from an open vault deletes its sign-in and its data
// also when the plugin itself signs nothing out, and nothing else.
func TestRemoveDeletesTheSignIn(t *testing.T) {
	h := newRemovalHarness(t)
	for _, name := range []string{azTokens, azProfile, azConfig, azData, ghHosts} {
		h.write(name, "x")
	}
	h.remove()
	if h.has(azTokens) || h.has(azProfile) || h.has(azData) {
		t.Fatal("the removed plugin's sign-in is still on the vault's disk")
	}
	if !h.has(azConfig) || !h.has(ghHosts) {
		t.Fatal("files that are not the plugin's sign-in were deleted")
	}
	if got := h.causes(engine.KindDataDeleted); got != "azure-cli removed" {
		t.Fatalf("activity log: %q", got)
	}
	if w := h.warnings(); w != "" {
		t.Fatalf("warning after a removal that was done: %s", w)
	}
}

// A plugin removed while the vault is locked loses its sign-in at the next
// unlock, once.
func TestRemoveFromALockedVault(t *testing.T) {
	h := newRemovalHarness(t)
	h.write(azTokens, "x")
	h.write(azData, "x")
	h.lock()
	h.remove()
	if got := h.causes(engine.KindDataPending); got != "azure-cli locked" {
		t.Fatalf("activity log: %q", got)
	}
	if w := h.warnings(); !strings.Contains(w, "next unlocked") {
		t.Fatalf("warning: %q", w)
	}
	h.unlock()
	if h.has(azTokens) || h.has(azData) {
		t.Fatal("the removed plugin's sign-in is still there after the next unlock")
	}
	if got := h.causes(engine.KindDataDeleted); got != "azure-cli unlock" {
		t.Fatalf("activity log: %q", got)
	}
	if w := h.warnings(); w != "" {
		t.Fatalf("warning after the unlock: %s", w)
	}
	h.lock()
	h.write(azTokens, "x")
	h.unlock()
	if !h.has(azTokens) {
		t.Fatal("a removal that was done was done again")
	}
}

// A plugin added again before the vault was unlocked starts without the old
// sign-in and keeps the new one.
func TestAddedAgainBeforeTheUnlock(t *testing.T) {
	h := newRemovalHarness(t)
	h.write(azTokens, "old")
	h.lock()
	h.remove()
	h.add()
	h.unlock()
	if h.has(azTokens) {
		t.Fatal("the new copy started with the removed one's sign-in")
	}
	h.write(azTokens, "new")
	h.lock()
	h.unlock()
	if !h.has(azTokens) {
		t.Fatal("the new sign-in was deleted")
	}
}

// When the sign-in cannot be deleted from an open vault the plugin is still
// removed, the person is told, and the next unlock tries again.
func TestRemoveThatCouldNotFinish(t *testing.T) {
	h := newRemovalHarness(t)
	outside := t.TempDir()
	token := filepath.Join(outside, "msal_token_cache.json")
	if err := os.WriteFile(token, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(h.disk, "home", ".azure")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	h.remove()
	if recs, err := h.eng.Installed("prod"); err != nil || len(recs) != 0 {
		t.Fatalf("still installed: %+v %v", recs, err)
	}
	if _, err := os.Stat(token); err != nil {
		t.Fatalf("a link out of the home was followed: %v", err)
	}
	if w := h.warnings(); !strings.Contains(w, "could not all be deleted") {
		t.Fatalf("warning: %q", w)
	}
	if got := h.causes(engine.KindDataPending); got != "azure-cli failed" {
		t.Fatalf("activity log: %q", got)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	h.write(azTokens, "x")
	h.lock()
	h.unlock()
	if h.has(azTokens) || h.warnings() != "" {
		t.Fatalf("after the next unlock: token there %v, warning %q", h.has(azTokens), h.warnings())
	}
}

// A copy added to the open vault after such a removal keeps its sign-in.
func TestAddedAgainAfterARemovalThatCouldNotFinish(t *testing.T) {
	h := newRemovalHarness(t)
	link := filepath.Join(h.disk, "home", ".azure")
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "azureProfile.json"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	h.remove()
	h.add()
	if w := h.warnings(); !strings.Contains(w, "added again") {
		t.Fatalf("warning: %q", w)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	h.write(azTokens, "new")
	h.lock()
	h.unlock()
	if !h.has(azTokens) {
		t.Fatal("the new sign-in was deleted")
	}
}

// failRemoval makes the next approved removal return an error once the
// person has approved it: spoil runs while the prompt is up.
func (h *removalHarness) failRemoval(spoil func()) error {
	h.t.Helper()
	if err := h.bio.SetOnPrompt(func(req biometric.Request) {
		if strings.HasPrefix(req.Reason, "Remove ") {
			spoil()
		}
	}); err != nil {
		h.t.Fatal(err)
	}
	h.approve(1)
	err := h.eng.Remove(context.Background(), "prod", "azure-cli", "")
	if serr := h.bio.SetOnPrompt(nil); serr != nil {
		h.t.Fatal(serr)
	}
	if err == nil {
		h.t.Fatal("the removal did not fail")
	}
	return err
}

// unreadableList puts a folder where the vault's installed list is, and
// returns what puts the list back.
func (h *removalHarness) unreadableList() (spoil, restore func()) {
	idx := filepath.Join(h.root, "plugins", "prod", "installed.json")
	spoil = func() {
		_ = os.Rename(idx, idx+".aside")
		_ = os.Mkdir(idx, 0o700)
	}
	restore = func() {
		h.t.Helper()
		_ = os.Remove(idx)
		if err := os.Rename(idx+".aside", idx); err != nil {
			h.t.Fatal(err)
		}
	}
	return spoil, restore
}

func (h *removalHarness) installedIDs() []string {
	h.t.Helper()
	recs, err := h.eng.Installed("prod")
	if err != nil {
		h.t.Fatal(err)
	}
	ids := []string{}
	for _, r := range recs {
		ids = append(ids, r.ID)
	}
	return ids
}

// A removal from a locked vault that is approved and then fails leaves the
// plugin installed with its sign-in and data: the next unlock deletes
// nothing of it, and the header does not say it was removed.
func TestFailedRemoveFromALockedVaultKeepsTheSignIn(t *testing.T) {
	h := newRemovalHarness(t)
	h.write(azTokens, "x")
	h.write(azData, "x")
	h.lock()
	spoil, restore := h.unreadableList()
	h.failRemoval(spoil)
	restore()
	if got := h.installedIDs(); !slices.Equal(got, []string{"azure-cli"}) {
		t.Fatalf("installed after the failed removal: %v", got)
	}
	if w := h.warnings(); w != "" {
		t.Fatalf("warning after a removal that failed: %q", w)
	}
	h.unlock()
	if !h.has(azTokens) || !h.has(azData) {
		t.Fatal("the next unlock deleted the sign-in or data of a plugin that is still installed")
	}
	if got := h.causes(engine.KindDataDeleted); got != "" {
		t.Fatalf("activity log: %q", got)
	}
}

// A failed removal does not cross out an earlier one: the copy removed
// before still loses its sign-in at the next unlock.
func TestFailedRemoveKeepsAnEarlierRemoval(t *testing.T) {
	h := newRemovalHarness(t)
	h.write(azTokens, "old")
	h.lock()
	h.remove()
	h.add()
	spoil, restore := h.unreadableList()
	h.failRemoval(spoil)
	restore()
	h.unlock()
	if h.has(azTokens) {
		t.Fatal("the copy added again started with the removed one's sign-in")
	}
	if got := h.causes(engine.KindDataDeleted); got != "azure-cli added again" {
		t.Fatalf("activity log: %q", got)
	}
}

// A removal that returns an error after the plugin left the installed list
// is still a removal: its sign-in is deleted at the next unlock.
func TestRemoveThatFailsAfterThePluginIsGoneIsNotForgotten(t *testing.T) {
	h := newRemovalHarness(t)
	h.write(azTokens, "x")
	h.lock()
	held := filepath.Join(h.root, "plugins", "prod", "azure-cli", "held")
	t.Cleanup(func() { _ = os.Chmod(held, 0o700) })
	h.failRemoval(func() {
		// The plugin's folder on this computer cannot be deleted.
		_ = os.Mkdir(held, 0o700)
		_ = os.WriteFile(filepath.Join(held, "file"), []byte("x"), 0o600)
		_ = os.Chmod(held, 0o500)
	})
	if got := h.installedIDs(); len(got) != 0 {
		t.Skipf("the removal failed before the plugin left the list: %v", got)
	}
	h.unlock()
	if h.has(azTokens) {
		t.Fatal("a removed plugin's sign-in is still there after the next unlock")
	}
	if got := h.causes(engine.KindDataDeleted); got != "azure-cli unlock" {
		t.Fatalf("activity log: %q", got)
	}
}

// Without a record that can be believed, the next unlock clears what every
// plugin that is not installed left, and leaves the installed ones alone.
func TestLostRemovalRecord(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, path string){
		"deleted": func(t *testing.T, path string) {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		},
		"changed": func(t *testing.T, path string) {
			raw, err := os.ReadFile(path)
			if err != nil || !strings.Contains(string(raw), `["azure-cli"]`) {
				t.Fatalf("record: %s %v", raw, err)
			}
			if err := os.WriteFile(path, []byte(strings.Replace(string(raw), `["azure-cli"]`, `[]`, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRemovalHarness(t)
			if err := h.installHello(h.harness.dist); err != nil {
				t.Fatal(err)
			}
			h.write(azTokens, "x")
			h.write("data/hello/hellod/kept", "x")
			h.lock()
			h.remove()
			spoil(t, filepath.Join(h.root, "vaults", "prod", "removals.json"))
			h.unlock()
			if h.has(azTokens) {
				t.Fatal("the removed plugin's sign-in stayed after its record was lost")
			}
			if !h.has("data/hello/hellod/kept") {
				t.Fatal("an installed plugin's data was deleted")
			}
			if got := auditHas(t, h.harness, "prod", engine.KindRemovalsReset); got != (name == "changed") {
				t.Fatalf("record set aside in the activity log: %v", got)
			}
		})
	}
}

// A vault from before the record: what plugins removed back then left goes
// at the first unlock, and an installed plugin's sign-in stays.
func TestFirstUnlockWithTheRemovalRecord(t *testing.T) {
	h := newRemovalHarness(t)
	h.write(azTokens, "x")
	h.write(ghHosts, "x")
	h.lock()
	if err := os.Remove(filepath.Join(h.root, "vaults", "prod", "removals.json")); err != nil {
		t.Fatal(err)
	}
	h.unlock()
	if !h.has(azTokens) {
		t.Fatal("an installed plugin's sign-in was deleted")
	}
	if h.has(ghHosts) {
		t.Fatal("the sign-in of a plugin that is not installed stayed")
	}
}

// Updating a plugin of an open vault keeps what it stored there: its data
// folder and its sign-in.
func TestUpdateKeepsThePluginsData(t *testing.T) {
	h := newRemovalHarness(t)
	h.write(azTokens, "x")
	h.write(azData, "x")
	publishHello(t, h.dist, "9.0.0", "")
	up, err := h.eng.Update(context.Background(), "prod", "azure-cli")
	if err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Install(context.Background(), up.Plan, installer.Choices{}, ""); err != nil {
		t.Fatal(err)
	}
	recs, err := h.eng.Installed("prod")
	if err != nil || len(recs) != 1 || recs[0].Version != "9.0.0" {
		t.Fatalf("installed %+v, %v", recs, err)
	}
	if !h.has(azData) || !h.has(azTokens) {
		t.Fatal("an update deleted the plugin's data")
	}
}
