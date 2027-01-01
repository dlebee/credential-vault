//go:build fakes

package kevasoadmin_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/engine"
	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	"github.com/dlebee/credential-vault/core/fakes/kevaso"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	vmfake "github.com/dlebee/credential-vault/core/fakes/vm"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/guest/supervisor"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// The cluster is on a home network, by address.
const clusterHost, clusterAddr, sshAddr = "192.168.7.20", "192.168.7.20:6443", "192.168.7.20:22"

const id = "kevaso-admin"

func TestEngineFlow(t *testing.T) {
	requireWasip1(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	h := newEngineHarness(t)
	ctx := context.Background()
	vault := "prod"

	// The person's cluster folders, as kvoadm made them.
	folder := func(name, cluster string, ca []byte) string {
		t.Helper()
		dir := filepath.Join(home, ".kevaso", "clusters", name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		text := "cluster: " + cluster + "\nserver: https://" + clusterAddr + "\nca: |\n    " + strings.ReplaceAll(strings.TrimSpace(string(ca)), "\n", "\n    ") + "\n"
		if err := os.WriteFile(filepath.Join(dir, "cluster.yaml"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	other, err := kevaso.Start(clusterHost)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	dir := folder("home", "home", h.kev.CA())
	folder("elsewhere", "elsewhere", other.CA())
	secondDir := filepath.Join(home, ".kevaso", "clusters", "second") // the app makes it

	h.approve(1)
	if err := h.eng.Setup(ctx); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if _, err := h.eng.CreateVault(ctx, vault, vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	unlock := func() {
		t.Helper()
		h.approve(1)
		if err := h.eng.Unlock(ctx, vault, "unlock "+vault, 0); err != nil {
			t.Fatal(err)
		}
	}
	install := func() {
		t.Helper()
		h.install(vault, id)
	}
	unlock()
	install()
	h.withKey(vault)
	event := func(ev protocol.UIParams) string {
		t.Helper()
		v, err := h.eng.PluginEvent(ctx, vault, id, ev)
		if err != nil {
			t.Fatal(err)
		}
		assertNoSecret(t, h, vault, v)
		return string(v)
	}
	view := func() string {
		t.Helper()
		v, err := h.eng.PluginView(ctx, vault, id)
		if err != nil {
			t.Fatal(err)
		}
		assertNoSecret(t, h, vault, v)
		return string(v)
	}
	toggle := func(name string, on bool) string {
		return event(protocol.UIParams{Kind: protocol.UIToggle, ID: "kevaso-admin-terminal:" + name, On: &on})
	}
	text := func(s string) protocol.UIValue {
		v, err := protocol.NewStringValue(s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	choose := func(name, folder string) string {
		event(protocol.UIParams{Kind: protocol.UIClick, ID: "kevaso-admin-change:" + name})
		return event(protocol.UIParams{Kind: protocol.UISubmit, ID: "kevaso-admin-save:" + name, Values: map[string]protocol.UIValue{"kevaso-admin-folder": text(folder)}})
	}
	signedIn := func(name string) {
		t.Helper()
		h.signIn(vault, name)
	}
	rules := func() string {
		t.Helper()
		list, err := h.eng.Rules(vault)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(list)
		return string(raw)
	}
	gone := func(after string) {
		t.Helper()
		for _, pattern := range []string{filepath.Join(home, ".kevaso", "clusters.d", "*"), filepath.Join(h.root, "kevaso-admin", "*")} {
			if left, _ := filepath.Glob(pattern); len(left) != 0 {
				t.Fatalf("after %s: %v", after, left)
			}
		}
	}

	if v := view(); !strings.Contains(v, "Not signed in as an administrator") {
		t.Fatalf("signed-out view %s", v)
	}
	signedIn("home")
	if v := view(); strings.Contains(v, `"level":"error"`) || !strings.Contains(v, `"state":"Signed in"`) || !strings.Contains(v, "~/.kevaso/clusters/home") || !strings.Contains(v, `"value":false`) {
		t.Fatalf("signed-in view %s", v)
	}
	gone("signing in")

	// Turned down, and a folder of another cluster: off.
	if err := h.bio.Script(biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	if v := toggle("home", true); !strings.Contains(v, "not approved") || !strings.Contains(v, `"value":false`) {
		t.Fatalf("turned down: %s", v)
	}
	choose("home", "~/.kevaso/clusters/elsewhere")
	if v := toggle("home", true); !strings.Contains(v, "another cluster's folder") {
		t.Fatalf("another cluster's folder: %s", v)
	}
	gone("refusals")
	if v := choose("home", dir); !strings.Contains(v, dir) {
		t.Fatalf("the folder: %s", v)
	}

	on := func() {
		t.Helper()
		h.approve(1)
		if v := toggle("home", true); !strings.Contains(v, `"value":true`) || strings.Contains(v, `"level":"error"`) {
			t.Fatalf("switched on: %s", v)
		}
	}
	on()
	kvoadm, err := kevaso.OpenKvoadm(home, dir)
	if err != nil {
		t.Fatal(err)
	}
	get := func() string {
		t.Helper()
		resp, err := kvoadm.Get("/admin/users")
		if err != nil {
			return err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.Status + " " + string(b)
	}
	if got := get(); !strings.HasPrefix(got, "200") || !strings.Contains(got, `"root"`) {
		t.Fatalf("through the vault: %s", got)
	}
	if resp, err := kvoadm.Post("/admin/join-tokens", `{"host":"x"}`); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("a join token: %v %v", resp, err)
	}
	real := realKvoadm(t, home)
	if real != nil {
		for want, args := range map[string]string{
			"home1":     "host list",
			"root":      "users list",
			"kvo login": "users invite ann --group kevaso:cluster-admins",
			"web":       "kvo get silos -n demo",
		} {
			if out, err := real(dir, strings.Fields(args)...); err != nil || !strings.Contains(out, want) {
				if strings.Contains(args, "invite") {
					out = "" // it can have the code
				}
				t.Errorf("kvoadm %s: %v\n%s", args, err, out)
			}
		}
		if out, err := real(dir, "reset", "home1", "--yes"); err == nil || !strings.Contains(out, "prox") {
			t.Errorf("kvoadm reset: %v\n%s", err, out)
		}
	}

	// A second cluster of the vault is another switch.
	signedIn("second")
	if _, err := kevaso.OpenKvoadm(home, secondDir); err == nil {
		t.Fatal("the switch is on for a cluster nobody asked for")
	}
	h.approve(1)
	toggle("second", true)
	if _, err := kevaso.OpenKvoadm(home, secondDir); err != nil || !strings.HasPrefix(get(), "200") {
		t.Fatalf("both on: %v", err)
	}
	if real != nil { // in the folder that the app made
		if out, err := real(secondDir, "host", "list"); err != nil || !strings.Contains(out, "home1") {
			t.Errorf("kvoadm host list in a new folder: %v\n%s", err, out)
		}
	}
	out := func(name string) string {
		return event(protocol.UIParams{Kind: protocol.UIClick, ID: "kevaso-admin-out:" + name})
	}
	if v := out("second"); strings.Contains(v, `"level":"error"`) || !strings.Contains(rules(), clusterHost) {
		t.Fatalf("signed out of one: %s", v)
	}
	if _, err := kevaso.OpenKvoadm(home, secondDir); err == nil || !strings.HasPrefix(get(), "200") {
		t.Fatalf("signed out of one: %v, %s", err, get())
	}

	if v := toggle("home", false); strings.Contains(v, `"level":"error"`) || !strings.Contains(get(), "switched off for vault prod") {
		t.Fatalf("switched off: %s", v)
	}
	gone("switching off")

	// Every way a vault locks ends it, and an unlock does not bring it back.
	opened := func(how string) {
		t.Helper()
		gone(how)
		unlock()
		gone(how + " and an unlock")
		waitUntil(t, func() bool { return strings.Contains(get(), "switched off") })
		if v := view(); !strings.Contains(v, `"value":false`) || strings.Contains(v, `"value":true`) || !strings.Contains(v, dir) {
			t.Fatalf("after %s: %s", how, v)
		}
	}
	on()
	watch, err := kvoadm.Get("/apis/kevaso/v1/namespaces/demo/silos?watch=true")
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, watch.Body); close(ended) }()
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("a watch outlived the lock")
	}
	if got := get(); !strings.HasPrefix(got, "503") || !strings.Contains(got, `"ProxyLocked"`) {
		t.Fatalf("locked: %s", got)
	}
	opened("a lock")

	on()
	h.clock.skip(16 * time.Minute)
	waitUntil(t, func() bool { return len(clustersD(home)) == 0 })
	opened("its time running out")

	on()
	h.crash()
	waitUntil(t, func() bool { return strings.Contains(get(), "ProxyLocked") })
	waitUntil(t, func() bool { return len(clustersD(home)) == 0 })
	opened("the machine stopping")

	on()
	if err := h.eng.Close(); err != nil {
		t.Fatal(err)
	}
	gone("quitting the app")
	h.start()
	opened("quitting the app")

	// The app is killed: its files stay until it starts again.
	on()
	record := filepath.Join(h.root, "kevaso-admin", "prod.json")
	file := clustersD(home)[0]
	rec, _ := os.ReadFile(record)
	raw, _ := os.ReadFile(file)
	if err := h.eng.Close(); err != nil {
		t.Fatal(err)
	}
	put := func() {
		t.Helper()
		for path, body := range map[string][]byte{record: rec, file: raw} {
			if err := os.WriteFile(path, body, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	put()
	h.start()
	opened("a crash")
	// The same files, put back by another program, switch nothing on.
	put()
	if v := view(); strings.Contains(v, `"value":true`) || !strings.Contains(get(), "switched off") {
		t.Fatalf("a record that was put back switched it on: %s", v)
	}
	gone("a look at the tab")

	// The daemon stops and starts again: it is told what is on, without a look
	// at the tab.
	on()
	h.killDaemon()
	for end := time.Now().Add(time.Minute); !strings.HasPrefix(get(), "200"); time.Sleep(time.Second) {
		if time.Now().After(end) {
			t.Fatal("a daemon that started again was not told that the switch is on")
		}
	}
	if v := view(); !strings.Contains(v, `"value":true`) {
		t.Fatalf("a daemon that started again: %s", v)
	}
	if v := toggle("home", false); strings.Contains(v, `"level":"error"`) {
		t.Fatal(v)
	}

	// Signing out, and removing the plugin, end it too.
	on()
	if v := out("home"); strings.Contains(v, `"level":"error"`) || h.kev.Sessions() != 0 || strings.Contains(rules(), clusterHost) {
		t.Fatalf("signed out: %d sessions, %s", h.kev.Sessions(), v)
	}
	gone("signing out")
	signedIn("home")
	on()
	h.approve(1)
	if err := h.eng.Remove(ctx, "prod", id, "Remove Kevaso Admin."); err != nil {
		t.Fatal(err)
	}
	gone("removal")
	if n := h.kev.Sessions(); n != 0 || strings.Contains(rules(), clusterHost) {
		t.Fatalf("after removal: %d sessions, rules %s", n, rules())
	}

	// And so does removing the vault.
	install()
	signedIn("home")
	on()
	h.approve(1)
	if err := h.eng.Destroy(ctx, "prod", "Remove vault prod."); err != nil {
		t.Fatal(err)
	}
	gone("the vault's removal")

	// And removing them all.
	vault = "lab"
	h.approve(1)
	if _, err := h.eng.CreateVault(ctx, vault, vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	unlock()
	install()
	h.withKey(vault)
	signedIn("home")
	on()
	h.approve(1)
	if err := h.eng.DestroyAll(ctx, "Remove all vaults."); err != nil {
		t.Fatal(err)
	}
	gone("the removal of all vaults")
	h.mu.Lock()
	defer h.mu.Unlock()
	if slices.ContainsFunc(h.dials, func(a string) bool { return a != clusterAddr && a != sshAddr }) {
		t.Fatalf("the vault went to %v", h.dials)
	}
}

func clustersD(home string) []string {
	files, _ := filepath.Glob(filepath.Join(home, ".kevaso", "clusters.d", "*"))
	return files
}

// realKvoadm runs the kvoadm that CV_KVOADM names on a cluster folder, with
// home as its home.
// Without CV_KVOADM it is nil.
func realKvoadm(t *testing.T, home string) func(string, ...string) (string, error) {
	t.Helper()
	bin := os.Getenv("CV_KVOADM")
	if bin == "" {
		t.Log("CV_KVOADM is not set: the real kvoadm is not run")
		return nil
	}
	return func(dir string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		c := exec.CommandContext(ctx, bin, args...)
		c.Dir = home
		c.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "KVOADM_CLUSTER_DIR=" + dir}
		out, err := c.CombinedOutput()
		return string(out), err
	}
}

type engineHarness struct {
	t       *testing.T
	root    string
	eng     *engine.Engine
	bio     *biofake.Approver
	prompt  *promptfake.Prompter
	hyper   *vmfake.Hypervisor
	kev     *kevaso.Server
	box     *kevaso.Machine // the cluster's control plane, over SSH
	dials   []string        // where the vault went
	hold    chan struct{}   // when set, connections wait until it is closed
	mu      sync.Mutex
	dists   map[string]string
	daemons map[string]string // each plugin's daemon, built for this computer
	start   func()            // the app starting: a new engine on the same folder
	invites []string
	machine vm.Machine
	sup     *supervisor.Supervisor // of the vault that opened last
	clock   *skipClock
	disks   string // each vault's disk outlives a lock
}

// skipClock is the time, and can be put forward.
type skipClock struct {
	mu     sync.Mutex
	ahead  time.Duration
	timers []*skipTimer
}

type skipTimer struct {
	*time.Timer
	due time.Time
	f   func()
}

func (c *skipClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(c.ahead)
}

func (c *skipClock) AfterFunc(d time.Duration, f func()) vaults.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &skipTimer{time.AfterFunc(d, f), time.Now().Add(c.ahead + d), f}
	c.timers = append(c.timers, t)
	return t
}

func (c *skipClock) skip(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ahead += d
	for _, t := range c.timers {
		if !t.due.After(time.Now().Add(c.ahead)) && t.Stop() {
			go t.f()
		}
	}
}

type bridge struct{ a biometric.Approver }

func (b bridge) Approve(ctx context.Context, req sealer.Request) (sealer.Result, error) {
	res, err := b.a.Approve(ctx, biometric.Request{Vault: req.Vault, Reason: req.Reason})
	if err != nil {
		return sealer.Result{}, err
	}
	switch res {
	case biometric.Approved:
		return sealer.Result{Decision: sealer.Approved}, nil
	case biometric.TimedOut:
		return sealer.Result{Decision: sealer.TimedOut}, nil
	default:
		return sealer.Result{Decision: sealer.Cancelled}, nil
	}
}

type pubDNS struct{}

func (pubDNS) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("1.2.3.4")}}, nil
}

type nopUnlock struct{}

func (nopUnlock) Unlock(context.Context, []byte) error { return nil }

func newEngineHarness(t *testing.T) *engineHarness {
	t.Helper()
	dists, daemons := map[string]string{}, map[string]string{}
	for plugin, daemon := range map[string]string{id: "kvod", "ssh": "agent"} {
		dir := filepath.Join(filepath.Dir(pluginRoot(t)), plugin)
		dists[plugin] = t.TempDir()
		runMakeDist(t, dir, dists[plugin])
		daemons[plugin] = buildDaemon(t, dir, daemon)
	}

	root, err := os.MkdirTemp("/tmp", "cvkv")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	bio := biofake.New()
	pr := promptfake.New()
	enc := sealfake.New(bridge{a: bio})
	hyper := vmfake.New()
	kev, err := kevaso.Start(clusterHost)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = kev.Close() })

	kev.AddUser("root", false, "kevaso:cluster-admins") // the owner's own
	box, err := kevaso.StartMachine(kev, clusterHost)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = box.Close() })

	h := &engineHarness{t: t, box: box, root: root, bio: bio, prompt: pr, hyper: hyper, kev: kev, clock: &skipClock{}, dists: dists, daemons: daemons, disks: t.TempDir()}
	if err := errors.Join(hyper.SetGuest(h.guest), hyper.SetOnStart(func(m vm.Machine) {
		h.mu.Lock()
		h.machine = m
		h.mu.Unlock()
	})); err != nil {
		t.Fatal(err)
	}
	tools, err := kevaso.Releases()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tools.Close)
	h.start = func() {
		t.Helper()
		eng, err := engine.New(engine.Config{
			Root:        root,
			Approver:    bio,
			Clock:       h.clock,
			Sealer:      enc,
			Hypervisor:  hyper,
			Prompt:      pr,
			DialContext: h.dial,
			Resolver:    pubDNS{},
			Arch:        runtime.GOARCH,
			Sources:     &toolsrc.Resolver{GitHubAPI: tools.URL, Client: tools.Client()},
			DaemonFile: func(plugin, _, installed string) (string, error) {
				if h.daemons[plugin] != "" {
					return h.daemons[plugin], nil
				}
				return installed, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = eng.Close() })
		h.eng = eng
	}
	h.start()
	return h
}

// killDaemon ends Kevaso Admin's daemon, which the vault then starts again.
func (h *engineHarness) killDaemon() {
	h.t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, d := range h.sup.Status() {
		if d.Plugin == id && d.PID > 0 {
			p, err := os.FindProcess(d.PID)
			if err == nil {
				err = p.Kill()
			}
			if err != nil {
				h.t.Fatal(err)
			}
			return
		}
	}
	h.t.Fatal("no daemon to stop")
}

func buildDaemon(t *testing.T, plugin, name string) string {
	t.Helper()
	daemon := filepath.Join(t.TempDir(), name)
	build := exec.Command("go", "build", "-trimpath", "-tags", "fakes", "-o", daemon, "./"+name)
	build.Dir = plugin
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", name, err, b)
	}
	return daemon
}

// crash stops the vault's machine on its own.
func (h *engineHarness) crash() {
	h.t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.machine.(*vmfake.Machine).Crash(); err != nil {
		h.t.Fatal(err)
	}
}

// dial is the way out of the app: the cluster is the only thing there.
func (h *engineHarness) dial(ctx context.Context, network, address string) (net.Conn, error) {
	h.mu.Lock()
	h.dials = append(h.dials, address)
	hold := h.hold
	h.mu.Unlock()
	if hold != nil {
		<-hold
	}
	to := h.kev.Addr()
	if strings.HasSuffix(address, ":22") {
		to = h.box.Addr()
	}
	return (&net.Dialer{}).DialContext(ctx, network, to)
}

// install adds an official plugin to an open vault.
func (h *engineHarness) install(vault, plugin string) {
	h.t.Helper()
	ctx := context.Background()
	plan, err := h.eng.Plan(ctx, installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/" + plugin},
		Folder: &releases.LocalFolder{Dir: h.dists[plugin]},
	}, vault, nil)
	if err != nil {
		h.t.Fatalf("plan: %v", err)
	}
	h.approve(1)
	if err := h.eng.Install(ctx, plan, installer.Choices{}, "Add "+plugin+" to vault "+vault+"."); err != nil {
		h.t.Fatalf("install: %v", err)
	}
}

// submit fills in a form of a tab.
func (h *engineHarness) submit(vault, plugin, form string, values map[string]string) string {
	h.t.Helper()
	in := map[string]protocol.UIValue{}
	for k, s := range values {
		v, err := protocol.NewStringValue(s)
		if err != nil {
			h.t.Fatal(err)
		}
		in[k] = v
	}
	v, err := h.eng.PluginEvent(context.Background(), vault, plugin, protocol.UIParams{Kind: protocol.UISubmit, ID: form, Values: in})
	if err != nil {
		h.t.Fatal(err)
	}
	assertNoSecret(h.t, h, vault, v)
	return string(v)
}

func (h *engineHarness) view(vault, plugin string) string {
	h.t.Helper()
	v, err := h.eng.PluginView(context.Background(), vault, plugin)
	if err != nil {
		h.t.Fatal(err)
	}
	assertNoSecret(h.t, h, vault, v)
	return string(v)
}

// withKey adds the SSH plugin, and makes the key work in it.
func (h *engineHarness) withKey(vault string) {
	h.t.Helper()
	h.install(vault, "ssh")
	if v := h.submit(vault, "ssh", "ssh-make", map[string]string{"ssh-make-name": "work"}); strings.Contains(v, `"level":"error"`) {
		h.t.Fatal(v)
	}
}

// over asks for a sign-in over SSH.
func (h *engineHarness) over(vault, address, key, name string) string {
	h.t.Helper()
	return h.submit(vault, id, "kevaso-admin-ssh", map[string]string{"kevaso-admin-ssh-address": address, "kevaso-admin-ssh-key": key, "kevaso-admin-ssh-name": name})
}

func (h *engineHarness) submitOut(vault, name string) string {
	h.t.Helper()
	if _, err := h.eng.PluginEvent(context.Background(), vault, id, protocol.UIParams{Kind: protocol.UIClick, ID: "kevaso-admin-out:" + name}); err != nil {
		h.t.Fatal(err)
	}
	return h.view(vault, id)
}

// signIn signs in to the cluster under name, with one approval.
func (h *engineHarness) signIn(vault, name string) {
	h.t.Helper()
	h.approve(1)
	if v := h.over(vault, clusterHost, "work", name); strings.Contains(v, `"level":"error"`) {
		h.t.Fatal(v)
	}
	waitUntil(h.t, func() bool { return strings.Contains(h.view(vault, id), "kevaso-admin-out:"+name) })
}

func (h *engineHarness) guest(g vmfake.GuestEnv) {
	dir, err := os.MkdirTemp("", "cvg")
	if err != nil {
		return
	}
	defer os.RemoveAll(dir)
	sup, err := supervisor.New(supervisor.Config{
		Vault:      g.Vault(),
		Dir:        filepath.Join(dir, "run"),
		DataDir:    filepath.Join(h.disks, g.Vault(), "data"),
		KillWait:   200 * time.Millisecond,
		ListenWait: 3 * time.Second,
	})
	if err != nil {
		return
	}
	h.mu.Lock()
	h.sup = sup
	h.mu.Unlock()
	ag, err := agent.New(agent.Config{
		Vault:      g.Vault(),
		ToolsDir:   filepath.Join(dir, "tools"),
		DaemonsDir: filepath.Join(dir, "daemons"),
		Supervisor: sup,
		Unlocker:   nopUnlock{},
		DialHost:   func() (net.Conn, error) { return g.DialHost(3128) },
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

func (h *engineHarness) approve(n int) {
	h.t.Helper()
	seq := make([]biometric.Result, n)
	for i := range seq {
		seq[i] = biometric.Approved
	}
	if err := h.bio.Script(seq...); err != nil {
		h.t.Fatal(err)
	}
}

func waitUntil(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for the Kevaso Admin view")
}

func pluginRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(1)
	if !ok {
		t.Fatal("runtime.Caller")
	}
	return filepath.Dir(file)
}

func assertNoSecret(t *testing.T, h *engineHarness, vault string, view json.RawMessage) {
	t.Helper()
	text := string(view)
	for _, line := range h.eng.Logs() {
		text += line.Message
	}
	entries, err := h.eng.Audit(vault, audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		raw, _ := json.Marshal(e)
		text += string(raw)
	}
	for _, s := range append(h.kev.Secrets(), h.invites...) {
		if strings.Contains(text, s) {
			t.Fatal("a token or an invite code in a view, the log or the audit log")
		}
	}
}
