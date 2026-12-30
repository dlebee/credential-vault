//go:build fakes

package kevaso_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/guest/supervisor"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// The cluster is on a home network, by address.
const clusterHost, clusterAddr = "192.168.7.20", "192.168.7.20:6443"

const mine = "current-context: mine\ncontexts:\n    mine:\n        server: https://192.0.2.1:6443 # the everyday one\n"

func TestEngineFlow(t *testing.T) {
	requireWasip1(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	config := filepath.Join(home, ".kevaso", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(config), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte(mine), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newEngineHarness(t)
	ctx := context.Background()

	h.approve(1)
	if err := h.eng.Setup(ctx); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if _, err := h.eng.CreateVault(ctx, "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	unlock := func() {
		t.Helper()
		h.approve(1)
		if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
			t.Fatal(err)
		}
	}
	unlock()
	plan, err := h.eng.Plan(ctx, installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/kevaso"},
		Folder: &releases.LocalFolder{Dir: h.dist},
	}, "prod", nil)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if len(plan.Tools) != 1 || plan.Tools[0].Name != "kvo" || plan.Tools[0].Version != kevaso.Version {
		t.Fatalf("tools %+v", plan.Tools)
	}
	h.approve(1)
	if err := h.eng.Install(ctx, plan, installer.Choices{}, "Add Kevaso to vault prod."); err != nil {
		t.Fatalf("install: %v", err)
	}
	event := func(ev protocol.UIParams) string {
		t.Helper()
		v, err := h.eng.PluginEvent(ctx, "prod", "kevaso", ev)
		if err != nil {
			t.Fatal(err)
		}
		assertNoSecret(t, h, v)
		return string(v)
	}
	view := func() string {
		t.Helper()
		v, err := h.eng.PluginView(ctx, "prod", "kevaso")
		if err != nil {
			t.Fatal(err)
		}
		assertNoSecret(t, h, v)
		return string(v)
	}
	toggle := func(on bool) string {
		return event(protocol.UIParams{Kind: protocol.UIToggle, ID: "kevaso-terminal", On: &on})
	}
	text := func(s string) protocol.UIValue {
		v, err := protocol.NewStringValue(s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	submit := func(line, name string) string {
		return event(protocol.UIParams{Kind: protocol.UISubmit, ID: "kevaso-sign-in", Values: map[string]protocol.UIValue{
			"kevaso-line": text(line), "kevaso-name": text(name)}})
	}
	invite := func(admin bool) {
		t.Helper()
		code := h.kev.Invite("dev", admin)
		h.invites = append(h.invites, code)
		if err := h.prompt.Script(promptfake.Answer{Value: []byte(code)}); err != nil {
			t.Fatal(err)
		}
	}
	rules := func() string {
		t.Helper()
		list, err := h.eng.Rules("prod")
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(list)
		return string(raw)
	}

	gone := func(after string) {
		t.Helper()
		if left, _ := filepath.Glob(filepath.Join(home, ".kevaso", "config.d", "*")); len(left) != 0 {
			t.Fatalf("after %s: %v", after, left)
		}
	}

	signedIn := func() {
		t.Helper()
		waitUntil(t, func() bool {
			v := view()
			return strings.Contains(v, `"role":"–","state":"Signed in","user":"dev"`) && !strings.Contains(v, "Signing in…")
		})
	}
	if v := view(); !strings.Contains(v, "Not signed in to a Kevaso cluster") {
		t.Fatalf("signed-out view %s", v)
	}
	if v := submit("kvo login somewhere", ""); !strings.Contains(v, "fingerprint") {
		t.Fatalf("a bad line: %s", v)
	}
	// Turned down: the address is asked for, and stays closed.
	if err := h.bio.Script(biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	if v := submit(h.kev.Login(clusterAddr), "home"); !strings.Contains(v, `"level":"error"`) {
		t.Fatalf("turned down: %s", v)
	}
	// An administrator's invite: refused, and the address closed again.
	h.approve(1)
	invite(true)
	submit(h.kev.Login(clusterAddr), "home")
	waitUntil(t, func() bool { return strings.Contains(view(), "cluster administrator") })
	if r := rules(); strings.Contains(r, clusterHost) {
		t.Fatalf("the address stayed: %s", r)
	}

	h.approve(1)
	invite(false)
	submit(h.kev.Login(clusterAddr), "home")
	signedIn()
	if v := view(); strings.Contains(v, `"level":"error"`) || !strings.Contains(v, clusterAddr) {
		t.Fatalf("signed-in view %s", v)
	}
	if r := rules(); !strings.Contains(r, clusterHost) {
		t.Fatalf("no rule: %s", r)
	}

	// The vault's shell has it already: the switch is for the computer.
	inVault := filepath.Join(h.disks, "prod", "home", ".kevaso")
	shell, err := kevaso.OpenKvo(filepath.Join(inVault, "config.yaml"), "home")
	if err != nil {
		t.Fatal(err)
	}
	inShell := func() string {
		t.Helper()
		resp, err := shell.Get("/apis/kevaso/v1/namespaces/demo/silos")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.Status + " " + string(b)
	}
	if got := inShell(); !strings.HasPrefix(got, "200") || !strings.Contains(got, `"web"`) {
		t.Fatalf("in the vault's shell: %s", got)
	}

	h.approve(1)
	if v := toggle(true); !strings.Contains(v, `"value":true`) || !strings.Contains(v, "prod/home") {
		t.Fatalf("switched on: %s", v)
	}
	kvo, err := kevaso.OpenKvo(config, "prod/home")
	if err != nil {
		t.Fatal(err)
	}
	get := func() string {
		t.Helper()
		resp, err := kvo.Get("/apis/kevaso/v1/namespaces/demo/silos")
		if err != nil {
			return err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.Status + " " + string(b)
	}
	if got := get(); !strings.HasPrefix(got, "200") || !strings.Contains(got, `"web"`) {
		t.Fatalf("through the vault: %s", got)
	}
	if got, err := kvo.Exec("demo", "web", "hello"); err != nil || got != "hello" {
		t.Fatalf("exec: %q %v", got, err)
	}
	if resp, err := kvo.Get("/renew"); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("renew: %v %v", resp, err)
	}
	real := realKvo(t, home)
	if real != nil {
		if out, err := real("ctx", "prod/home"); err != nil {
			t.Fatalf("kvo ctx: %v\n%s", err, out)
		}
		if out, err := real("auth", "whoami"); err != nil || !strings.Contains(out, "dev") {
			t.Fatalf("kvo auth whoami: %v\n%s", err, out)
		}
		if out, err := real("get", "silos", "-n", "demo"); err != nil || !strings.Contains(out, "web") {
			t.Fatalf("kvo get silos: %v\n%s", err, out)
		}
	}
	watch, err := kvo.Get("/apis/kevaso/v1/namespaces/demo/silos?watch=true")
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
	if real != nil {
		out, err := real("get", "silos", "-n", "demo")
		if err == nil || out != "kvo: credential-vault: vault prod is locked: unlock it in Credential Vault\n" {
			t.Fatalf("kvo, locked: %s", out)
		}
	}
	unlock()
	waitUntil(t, func() bool { return strings.HasPrefix(get(), "200") })

	if v := toggle(false); strings.Contains(v, `"level":"error"`) {
		t.Fatalf("switched off: %s", v)
	}
	if got := get(); !strings.Contains(got, "switched off for vault prod") {
		t.Fatalf("switched off: %s", got)
	}
	if real != nil {
		if out, err := real("get", "silos"); err == nil || !strings.Contains(out, `no context "prod/home"`) {
			t.Fatalf("kvo, switched off: %s", out)
		}
	}
	gone("switching off")
	forged := filepath.Join(h.root, "kevaso", "prod.json")
	if err := os.WriteFile(forged, []byte(`{"clusters":["home"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if v := view(); !strings.Contains(v, `"value":false`) || !strings.Contains(get(), "switched off") {
		t.Fatalf("a record another program wrote switched it on: %s", v)
	}
	h.approve(1)
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}
	if got := get(); !strings.Contains(got, "switched off") {
		t.Fatalf("the same at an unlock: %s", got)
	}
	h.approve(1)
	toggle(true)

	// A second cluster joins kvo's contexts by itself, and signing out of
	// both turns the switch off and closes the address.
	invite(false)
	submit(h.kev.Login(clusterAddr), "work")
	waitUntil(t, func() bool { view(); _, err := kevaso.OpenKvo(config, "prod/work"); return err == nil })
	out := func(name string) string {
		return event(protocol.UIParams{Kind: protocol.UIClick, ID: "kevaso-out:" + name})
	}
	if v := out("home"); strings.Contains(v, `"level":"error"`) || !strings.Contains(rules(), clusterHost) {
		t.Fatalf("signed out of one: %s", v)
	}
	if v := out("work"); strings.Contains(v, `"level":"error"`) {
		t.Fatalf("signed out: %s", v)
	}
	gone("signing out")
	if n := h.kev.Sessions(); n != 0 || strings.Contains(rules(), clusterHost) {
		t.Fatalf("%d sessions, rules %s", n, rules())
	}

	// Signing in again keeps the cluster's name, whatever the form sends: the
	// field for a new one takes no dots.
	h.approve(1)
	invite(false)
	submit(h.kev.Login(clusterAddr), "home.lab")
	signedIn()
	v := event(protocol.UIParams{Kind: protocol.UIClick, ID: "kevaso-again:home.lab"})
	if strings.Contains(v, `"kind":"name"`) || !strings.Contains(v, `"options":[{"label":"home.lab","value":"home.lab"}]`) {
		t.Fatalf("signing in again: %s", v)
	}
	invite(false)
	submit(h.kev.Login(clusterAddr), "homelab")
	signedIn()
	if v := view(); !strings.Contains(v, "kevaso-out:home.lab") || strings.Contains(v, "homelab") {
		t.Fatalf("signed in again: %s", v)
	}
	if v := out("home.lab"); strings.Contains(v, `"level":"error"`) {
		t.Fatalf("signed out: %s", v)
	}

	// Removing the plugin ends the sign-in and takes the rest with it.
	h.approve(1)
	invite(false)
	submit(h.kev.Login(clusterAddr), "home")
	signedIn()
	h.approve(1)
	toggle(true)
	h.approve(1)
	if err := h.eng.Remove(ctx, "prod", "kevaso", "Remove Kevaso."); err != nil {
		t.Fatal(err)
	}
	gone("removal")
	if left, _ := filepath.Glob(filepath.Join(inVault, "config.d", "*")); len(left) != 0 {
		t.Fatalf("after removal, in the vault: %v", left)
	}
	if r := rules(); strings.Contains(r, clusterHost) {
		t.Fatalf("the address outlived the plugin: %s", r)
	}
	if n := h.kev.Sessions(); n != 0 {
		t.Fatalf("after removal: %d sessions", n)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if slices.ContainsFunc(h.dials, func(a string) bool { return a != clusterAddr }) {
		t.Fatalf("the vault went to %v", h.dials)
	}
}

// A vault that has the plugin from before it brought kvo gets it with an update,
// which names the new tool, and keeps its sign-in.
func TestUpdateBringsKvo(t *testing.T) {
	requireWasip1(t)
	t.Setenv("HOME", t.TempDir())
	h := newEngineHarness(t)
	ctx := context.Background()
	h.approve(1)
	if err := h.eng.Setup(ctx); err != nil {
		t.Fatal(err)
	}
	h.approve(2)
	if _, err := h.eng.CreateVault(ctx, "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}
	install := func(plan installer.InstallPlan) {
		t.Helper()
		h.approve(1)
		if err := h.eng.Install(ctx, plan, installer.Choices{}, "Kevaso in vault prod."); err != nil {
			t.Fatal(err)
		}
	}
	from := withoutTools(t, h.dist)
	plan, err := h.eng.Plan(ctx, installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/kevaso"},
		Folder: &releases.LocalFolder{Dir: from},
	}, "prod", nil)
	if err != nil || len(plan.Tools) != 0 {
		t.Fatalf("%v, tools %+v", err, plan.Tools)
	}
	install(plan)
	values := map[string]protocol.UIValue{}
	for id, s := range map[string]string{"kevaso-line": h.kev.Login(clusterAddr), "kevaso-name": "home"} {
		v, err := protocol.NewStringValue(s)
		if err != nil {
			t.Fatal(err)
		}
		values[id] = v
	}
	h.approve(1)
	if err := h.prompt.Script(promptfake.Answer{Value: []byte(h.kev.Invite("dev", false))}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.eng.PluginEvent(ctx, "prod", "kevaso", protocol.UIParams{Kind: protocol.UISubmit, ID: "kevaso-sign-in", Values: values}); err != nil {
		t.Fatal(err)
	}
	works := func() bool {
		shell, err := kevaso.OpenKvo(filepath.Join(h.disks, "prod", "home", ".kevaso", "config.yaml"), "home")
		if err != nil {
			return false
		}
		resp, err := shell.Get("/apis/kevaso/v1/namespaces/demo/silos")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}
	waitUntil(t, works)
	for _, name := range []string{"cvplugin.yaml", "SHA256SUMS"} { // the next release
		raw, err := os.ReadFile(filepath.Join(h.dist, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(from, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	up, err := h.eng.Update(ctx, "prod", "kevaso")
	if err != nil || !up.NeedsApproval || up.Plan.NewTools != 1 || up.Plan.NewHosts != 0 {
		t.Fatalf("the update: %v %+v", err, up)
	}
	install(up.Plan)
	waitUntil(t, works)
}

// withoutTools is the release folder dist without the tools in its manifest.
func withoutTools(t *testing.T, dist string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(dist)); err != nil {
		t.Fatal(err)
	}
	file, sums := filepath.Join(dir, "cvplugin.yaml"), filepath.Join(dir, "SHA256SUMS")
	was, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	from, to := strings.Index(string(was), "\ntools:\n"), strings.Index(string(was), "\ndaemons:\n")
	if from < 0 || to < from {
		t.Fatalf("no tools in %s", was)
	}
	now := string(was[:from]) + string(was[to:])
	list, err := os.ReadFile(sums)
	if err != nil {
		t.Fatal(err)
	}
	list = bytes.Replace(list, fmt.Appendf(nil, "%x", sha256.Sum256(was)), fmt.Appendf(nil, "%x", sha256.Sum256([]byte(now))), 1)
	if err := errors.Join(os.WriteFile(file, []byte(now), 0o600), os.WriteFile(sums, list, 0o600)); err != nil {
		t.Fatal(err)
	}
	return dir
}

// realKvo runs the kvo that CV_KVO names with home as its home. Without
// CV_KVO it is nil.
func realKvo(t *testing.T, home string) func(...string) (string, error) {
	t.Helper()
	bin := os.Getenv("CV_KVO")
	if bin == "" {
		t.Log("CV_KVO is not set: the real kvo is not run")
		return nil
	}
	return func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		c := exec.CommandContext(ctx, bin, args...)
		c.Dir = home
		c.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home}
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
	dials   []string // where the vault went
	mu      sync.Mutex
	dist    string
	daemon  string
	start   func() // the app starting: a new engine on the same folder
	invites []string
	disks   string // each vault's disk outlives a lock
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
	rootDir := pluginRoot(t)
	dist := t.TempDir()
	runMakeDist(t, rootDir, dist)

	daemon := filepath.Join(t.TempDir(), "kvod")
	build := exec.Command("go", "build", "-trimpath", "-tags", "fakes", "-o", daemon, "./kvod")
	build.Dir = rootDir
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build kvod: %v\n%s", err, b)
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

	h := &engineHarness{t: t, root: root, bio: bio, prompt: pr, hyper: hyper, kev: kev, dist: dist, daemon: daemon, disks: t.TempDir()}
	if err := hyper.SetGuest(h.guest); err != nil {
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
			Sealer:      enc,
			Hypervisor:  hyper,
			Prompt:      pr,
			DialContext: h.dial,
			Resolver:    pubDNS{},
			Arch:        runtime.GOARCH,
			Sources:     &toolsrc.Resolver{GitHubAPI: tools.URL, Client: tools.Client()},
			DaemonFile: func(plugin, daemonName, installed string) (string, error) {
				if plugin == "kevaso" && daemonName == "kvod" {
					return daemon, nil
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

// dial is the way out of the app: the cluster is the only thing there.
func (h *engineHarness) dial(ctx context.Context, network, address string) (net.Conn, error) {
	h.mu.Lock()
	h.dials = append(h.dials, address)
	h.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, network, h.kev.Addr())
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
	t.Fatal("timed out waiting for the Kevaso view")
}

func pluginRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(1)
	if !ok {
		t.Fatal("runtime.Caller")
	}
	return filepath.Dir(file)
}

func assertNoSecret(t *testing.T, h *engineHarness, view json.RawMessage) {
	t.Helper()
	text := string(view)
	for _, line := range h.eng.Logs() {
		text += line.Message
	}
	entries, err := h.eng.Audit("prod", audit.Filter{})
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
