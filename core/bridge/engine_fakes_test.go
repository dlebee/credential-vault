//go:build fakes

package bridge_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/dlebee/credential-vault/core/fakes/testhome"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/bridge"
	"github.com/dlebee/credential-vault/core/egress"
	"github.com/dlebee/credential-vault/core/engine"
	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	keyfake "github.com/dlebee/credential-vault/core/fakes/fido2"
	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	pkfake "github.com/dlebee/credential-vault/core/fakes/passkey"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	vmfake "github.com/dlebee/credential-vault/core/fakes/vm"
	"github.com/dlebee/credential-vault/core/mcp"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/guest/supervisor"
)

type sealBridge struct{ a biometric.Approver }

func (b sealBridge) Approve(ctx context.Context, req sealer.Request) (sealer.Result, error) {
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

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	c    *fakeClock
	when time.Time
	fn   func()
	done bool
}

func newFakeClock(now time.Time) *fakeClock {
	return &fakeClock{now: now.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) AfterFunc(d time.Duration, fn func()) vaults.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{c: c, when: c.now.Add(d), fn: fn}
	c.timers = append(c.timers, t)
	return t
}

func (t *fakeTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	if t.done {
		return false
	}
	t.done = true
	return true
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []*fakeTimer
	for _, t := range c.timers {
		if !t.done && !t.when.After(c.now) {
			t.done = true
			due = append(due, t)
		}
	}
	c.mu.Unlock()
	for _, t := range due {
		t.fn()
	}
}

type pubDNS struct{}

func (pubDNS) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("1.2.3.4")}}, nil
}

type nopUnlock struct{}

func (nopUnlock) Unlock(context.Context, []byte) error { return nil }

type harness struct {
	t       *testing.T
	root    string
	eng     *engine.Engine
	bio     *biofake.Approver
	touch   *biofake.Checker
	enc     *sealfake.Enclave
	pk      *pkfake.Authenticator
	key     *keyfake.Key
	key2    *keyfake.Key // a second key, unplugged
	hyper   *vmfake.Hypervisor
	inet    *inetfake.Internet
	clock   *fakeClock
	dist    string
	hellod  string
	bridge  *bridge.Bridge
	mem     *bridge.Memory
	set     *bridge.MemorySettings
	prompt  *promptfake.Prompter
	claude  *fakeClaude
	desktop *fakeDesktop
}

// fakeDesktop records Claude Desktop installs.
type fakeDesktop struct {
	mu        sync.Mutex
	installs  int
	installed bool
}

func (f *fakeDesktop) Install(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.installs++
	f.installed = true
	return nil
}

func (f *fakeDesktop) Installed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.installed
}

// fakeClaude records which code file Add to Claude Code was given.
type fakeClaude struct {
	mu    sync.Mutex
	files []string
}

func (f *fakeClaude) Installed(tokenFile string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, x := range f.files {
		if x == tokenFile {
			return true
		}
	}
	return false
}

func (f *fakeClaude) Add(_ context.Context, tokenFile string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files = append(f.files, tokenFile)
	return nil
}

var (
	helloOnce sync.Once
	helloDist string
	helloErr  error
	hellodBin string
)

func requireHello(t *testing.T) (dist, daemon string) {
	t.Helper()
	helloOnce.Do(func() {
		out, err := exec.Command("go", "tool", "dist", "list").Output()
		if err != nil {
			helloErr = fmt.Errorf("GOOS=wasip1 GOARCH=wasm builds are unavailable: go tool dist list: %v", err)
			return
		}
		if !strings.Contains(string(out), "wasip1/wasm") {
			helloErr = fmt.Errorf("GOOS=wasip1 GOARCH=wasm builds are unavailable")
			return
		}
		root := repoRoot(t)
		helloDist = filepath.Join(root, "plugins", "hello", "dist")
		cmd := exec.Command("make", "dist")
		cmd.Dir = filepath.Join(root, "plugins", "hello")
		if b, err := cmd.CombinedOutput(); err != nil {
			helloErr = fmt.Errorf("make dist: %v\n%s", err, b)
			return
		}
		dir, err := os.MkdirTemp("", "cv-hellod")
		if err != nil {
			helloErr = err
			return
		}
		hellodBin = filepath.Join(dir, "hellod")
		build := exec.Command("go", "build", "-tags", "fakes", "-o", hellodBin, "./hellod")
		build.Dir = filepath.Join(root, "plugins", "hello")
		if b, err := build.CombinedOutput(); err != nil {
			helloErr = fmt.Errorf("build hellod: %v\n%s", err, b)
		}
	})
	if helloErr != nil {
		if os.Getenv("CI") != "" { // there, a skip would hide that nothing ran
			t.Fatal(helloErr)
		}
		t.Skip(helloErr.Error())
	}
	return helloDist, hellodBin
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(1)
	if !ok {
		t.Fatal("runtime.Caller")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

// noKeysOrPasskeys is a build without the security-key and passkey
// methods, for tests about what such a build offers.
func noKeysOrPasskeys(cfg *engine.Config) {
	cfg.SecurityKeys, cfg.Passkey, cfg.PasskeyRP = nil, nil, ""
}

func newHarness(t *testing.T, opts ...func(*engine.Config)) *harness {
	t.Helper()
	dist, daemon := requireHello(t)
	root, err := os.MkdirTemp(testhome.TempRoot(), "cvb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	bio := biofake.New()
	pr := promptfake.New()
	enc := sealfake.New(sealBridge{a: bio})
	pk := pkfake.New()
	// One fake security key, plugged in. Nothing here talks to real keys.
	key := keyfake.NewKey()
	key2 := keyfake.NewKey()
	key2.Plugged = false
	hyper := vmfake.New()
	inet, err := inetfake.Start(inetfake.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inet.Close() })
	caFile := filepath.Join(root, "fake-ca.pem")
	if err := os.WriteFile(caFile, inet.CACertPEM(), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", caFile)
	clock := newFakeClock(time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC))
	h := &harness{t: t, pk: pk, key: key, key2: key2, root: root, bio: bio, touch: &biofake.Checker{}, enc: enc, hyper: hyper, inet: inet, clock: clock, dist: dist, hellod: daemon, prompt: pr}
	if err := hyper.SetGuest(h.guest); err != nil {
		t.Fatal(err)
	}
	cfg := engine.Config{
		Root:     root,
		Approver: bio,
		TouchID:  h.touch,
		Sealer:   enc,
		// The fake enclave makes Mac password keys too, as the app's does.
		MacPassword: enc,
		Passkey:     pk,
		PasskeyRP:   "keys.example.test",
		// No SecurityKeyPIN: the engine asks the fake prompt's PIN window,
		// as the app asks the native one.
		SecurityKeys: keyfake.New(key, key2),
		Hypervisor:   hyper,
		Prompt:       pr,
		DialContext:  h.dial,
		Resolver:     pubDNS{},
		// Not the public sites: nothing here may download a runtime.
		Sources: &toolsrc.Resolver{KubeBase: "http://127.0.0.1:1"},
		Clock:   clock,
		Arch:    runtime.GOARCH,
		DaemonFile: func(plugin, daemonName, installed string) (string, error) {
			if plugin == "hello" && daemonName == "hellod" {
				return daemon, nil
			}
			return installed, nil
		},
	}
	for _, opt := range opts {
		opt(&cfg)
	}
	eng, err := engine.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	h.eng = eng
	set := bridge.NewMemorySettings()
	st, _ := set.Get()
	st.Catalog.DeveloperFolder = true
	if err := set.Put(st); err != nil {
		t.Fatal(err)
	}
	h.set = set
	pairs, err := mcp.OpenPairings(mcp.PairingsConfig{Root: root, Approver: bio, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	h.claude = &fakeClaude{}
	h.desktop = &fakeDesktop{}
	b, err := bridge.New(bridge.Config{Core: eng, Settings: set, ActivityEvery: -1, Clock: clock, Pairings: pairs, Prompt: pr,
		ClaudeCode:    h.claude,
		ClaudeDesktop: h.desktop,
		ClaudeCodeCommand: func(f string) string {
			return "claude mcp add --scope user credential-vault -- /Apps/cv mcp --token-file " + f
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	mem := bridge.NewMemory()
	t.Cleanup(mem.Close)
	if err := b.Attach(mem); err != nil {
		t.Fatal(err)
	}
	h.bridge = b
	h.mem = mem
	return h
}

func (h *harness) dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, ok := egress.DialHost(ctx)
	if !ok {
		return nil, fmt.Errorf("missing dial host for %s", address)
	}
	return h.inet.DialContext(ctx, network, net.JoinHostPort(host, "443"))
}

func (h *harness) guest(g vmfake.GuestEnv) {
	dir, err := os.MkdirTemp("", "cvg")
	if err != nil {
		return
	}
	defer os.RemoveAll(dir)
	sup, err := supervisor.New(supervisor.Config{
		Vault:      g.Vault(),
		Dir:        filepath.Join(dir, "run"),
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

func (h *harness) approve(n int) {
	h.t.Helper()
	seq := make([]biometric.Result, n)
	for i := range seq {
		seq[i] = biometric.Approved
	}
	if err := h.bio.Script(seq...); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) call(id, cmd, args string) map[string]any {
	h.t.Helper()
	return callWait(h.t, h.mem, id, cmd, args, 30*time.Second)
}

func waitEvent(t *testing.T, mem *bridge.Memory, name string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, raw := range mem.Sent() {
			if strings.Contains(string(raw), `"event":"`+name+`"`) {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("event %s missing", name)
}

func TestEngineListCreateUnlock(t *testing.T) {
	h := newHarness(t)
	got := h.call("l1", "vault.list", "{}")
	if got["ok"] != true {
		t.Fatalf("%v", got)
	}
	got = h.call("c0", "vault.create", `{"name":"prod","unlockFor":"15m"}`)
	if got["ok"] != false || got["error"] != "Finish setup first" {
		t.Fatalf("create before setup: %v", got)
	}
	h.approve(1)
	got = h.call("s1", "setup.start", "{}")
	if got["ok"] != true {
		t.Fatalf("setup.start %v", got)
	}
	if got["result"].(map[string]any)["done"] != true {
		t.Fatalf("setup result %v", got["result"])
	}
	codes := h.prompt.ShownCodes()
	if len(codes) == 0 {
		t.Fatal("recovery code was not shown")
	}
	for _, raw := range h.mem.Sent() {
		if strings.Contains(string(raw), string(codes[0])) {
			t.Fatalf("recovery code appeared in a bridge message: %s", raw)
		}
	}
	h.approve(1)
	got = h.call("c1", "vault.create", `{"name":"prod","unlockFor":"15m"}`)
	if got["ok"] != true {
		t.Fatalf("create %v", got)
	}
	res := got["result"].(map[string]any)
	if _, ok := res["recoveryCode"]; ok {
		t.Fatal("recovery code crossed the bridge")
	}
	list := h.call("l2", "vault.list", "{}")
	vaults := list["result"].(map[string]any)["vaults"].([]any)
	if len(vaults) != 1 || vaults[0].(map[string]any)["unlockFor"] != "15m" {
		t.Fatalf("unlockFor %v", vaults)
	}
	if strings.Contains(fmt.Sprint(vaults[0]), "15m0s") {
		t.Fatalf("duration used Go's long form: %v", vaults[0])
	}
	if got := h.prompt.ShownCodes(); len(got) != 1 {
		t.Fatalf("create showed a recovery code: %q", got)
	}

	h.approve(1)
	got = h.call("u1", "vault.unlock", `{"vault":"prod","reason":"unlock prod"}`)
	if got["ok"] != true {
		t.Fatalf("unlock %v", got)
	}
	waitEvent(t, h.mem, "vault.changed")

	got = h.call("k1", "vault.lock", `{"vault":"prod"}`)
	if got["ok"] != true {
		t.Fatalf("lock %v", got)
	}

	if err := h.bio.Script(biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	got = h.call("u2", "vault.unlock", `{"vault":"prod","reason":"unlock prod"}`)
	if got["ok"] != false {
		t.Fatalf("cancelled unlock succeeded: %v", got)
	}
	if got["error"] != "Not approved. Nothing was changed." {
		t.Fatalf("cancel error %v", got["error"])
	}
}

func TestEngineHelloViewEventBlockActivity(t *testing.T) {
	h := newHarness(t)
	h.approve(1)
	if got := h.call("s1", "setup.start", "{}"); got["ok"] != true {
		t.Fatalf("setup %v", got)
	}
	h.approve(1)
	if got := h.call("c1", "vault.create", `{"name":"prod","unlockFor":"15m"}`); got["ok"] != true {
		t.Fatalf("create %v", got)
	}
	h.approve(1)
	if got := h.call("u1", "vault.unlock", `{"vault":"prod"}`); got["ok"] != true {
		t.Fatalf("unlock %v", got)
	}

	args := fmt.Sprintf(`{"vault":"prod","owner":"dlebee","repo":"credential-vault","path":"plugins/hello","folder":%q}`, h.dist)
	got := h.call("p1", "plugin.plan", args)
	if got["ok"] != true {
		t.Fatalf("plan %v", got)
	}
	planID := got["result"].(map[string]any)["planId"].(string)
	h.approve(1)
	got = h.call("i1", "plugin.install", fmt.Sprintf(`{"planId":%q,"reason":"Add Hello to vault prod."}`, planID))
	if got["ok"] != true {
		t.Fatalf("install %v", got)
	}

	got = h.call("v1", "plugin.view", `{"vault":"prod","plugin":"hello"}`)
	if got["ok"] != true {
		t.Fatalf("view %v", got)
	}
	view := fmt.Sprint(got["result"])
	if !strings.Contains(view, "ready") && !strings.Contains(view, "pong") {
		t.Fatalf("view %v", got["result"])
	}

	got = h.call("e1", "plugin.event", `{"vault":"prod","plugin":"hello","event":{"kind":"click","id":"check"}}`)
	if got["ok"] != true {
		t.Fatalf("event %v", got)
	}
	waitEvent(t, h.mem, "plugin.view")

	got = h.call("f1", "plugin.event", `{"vault":"prod","plugin":"hello","event":{"kind":"click","id":"fetch"}}`)
	if got["ok"] != true {
		t.Fatalf("fetch %v", got)
	}

	got = h.call("r1", "rules.list", `{"vault":"prod"}`)
	if got["ok"] != true {
		t.Fatalf("rules %v", got)
	}
	got = h.call("b1", "rules.block", `{"vault":"prod","host":"api.github.com:443"}`)
	if got["ok"] != true {
		t.Fatalf("block %v", got)
	}
	h.approve(1)
	got = h.call("ub1", "rules.unblock", `{"vault":"prod","host":"api.github.com:443"}`)
	if got["ok"] != true {
		t.Fatalf("unblock %v", got)
	}

	h.approve(1)
	got = h.call("ra1", "rules.add", `{"vault":"prod","host":"kv.example.com:443","minutes":30}`)
	if got["ok"] != true || got["result"].(map[string]any)["rule"].(map[string]any)["expiresAt"] == nil {
		t.Fatalf("add %v", got)
	}
	if got = h.call("ra2", "rules.add", `{"vault":"prod","host":"10.0.0.1:443","minutes":30}`); got["ok"] != false {
		t.Fatalf("add an IP %v", got)
	}
	if got = h.call("ra3", "rules.add", `{"vault":"prod","host":"kv.example.com:443","minutes":2000}`); got["ok"] != false {
		t.Fatalf("add for too long %v", got)
	}
	if got = h.call("rr1", "rules.remove", `{"vault":"prod","host":"kv.example.com:443"}`); got["ok"] != true {
		t.Fatalf("remove %v", got)
	}

	got = h.call("n1", "activity.network", `{"vault":"prod"}`)
	if got["ok"] != true {
		t.Fatalf("network %v", got)
	}
	got = h.call("a1", "activity.audit", `{"vault":"prod","kind":"vault.created"}`)
	if got["ok"] != true {
		t.Fatalf("audit %v", got)
	}
	entries := got["result"].(map[string]any)["entries"].([]any)
	if len(entries) == 0 {
		t.Fatal("audit empty")
	}
}

func TestEngineReminderEvent(t *testing.T) {
	h := newHarness(t)
	h.approve(1)
	if got := h.call("s1", "setup.start", "{}"); got["ok"] != true {
		t.Fatalf("setup %v", got)
	}
	h.approve(1)
	if got := h.call("c1", "vault.create", `{"name":"prod","unlockFor":"15m"}`); got["ok"] != true {
		t.Fatalf("create %v", got)
	}
	h.approve(1)
	if got := h.call("u1", "vault.unlock", `{"vault":"prod"}`); got["ok"] != true {
		t.Fatalf("unlock %v", got)
	}
	h.clock.Advance(13 * time.Minute)
	waitEvent(t, h.mem, "vault.reminder")
}

func TestEngineConfigureMCPAndSettings(t *testing.T) {
	h := newHarness(t)
	h.approve(1)
	if got := h.call("s1", "setup.start", "{}"); got["ok"] != true {
		t.Fatalf("setup %v", got)
	}
	h.approve(1)
	if got := h.call("c1", "vault.create", `{"name":"prod","unlockFor":"15m"}`); got["ok"] != true {
		t.Fatalf("create %v", got)
	}

	got := h.call("cfg1", "vault.configure", `{"vault":"prod","memoryMB":4096,"cpus":4}`)
	if got["ok"] != true {
		t.Fatalf("configure resources %v", got)
	}
	list := h.call("l1", "vault.list", "{}")
	vaults := list["result"].(map[string]any)["vaults"].([]any)
	v := vaults[0].(map[string]any)
	if v["memoryMB"] != float64(4096) || v["cpus"] != float64(4) {
		t.Fatalf("resources %+v", v)
	}

	h.approve(1)
	got = h.call("cfg2", "vault.configure", `{"vault":"prod","unlockFor":"1h"}`)
	if got["ok"] != true {
		t.Fatalf("configure window %v", got)
	}

	got = h.call("g1", "settings.general", `{"lockOnSleep":true,"maxUnlock":"1h","startAtLogin":true,"appearance":"dark","menuBar":true}`)
	if got["ok"] != true {
		t.Fatalf("settings.general %v", got)
	}

	h.approve(1)
	got = h.call("m1", "mcp.setEnabled", `{"enabled":true}`)
	if got["ok"] != true {
		t.Fatalf("mcp.setEnabled %v", got)
	}
	h.approve(1)
	got = h.call("m2", "mcp.pair", `{"name":"Cursor"}`)
	if got["ok"] != true {
		t.Fatalf("mcp.pair %v", got)
	}
	res := got["result"].(map[string]any)
	if res["shown"] != true {
		t.Fatalf("pair result %v", res)
	}
	raw, _ := json.Marshal(got)
	codes := h.prompt.ShownPairingCodes()
	if len(codes) != 1 || len(codes[0]) == 0 {
		t.Fatal("pairing code was not shown")
	}
	if strings.Contains(string(raw), string(codes[0])) {
		t.Fatalf("pairing code crossed the bridge: %s", raw)
	}
	if _, ok := res["code"]; ok {
		t.Fatal("mcp.pair returned the code")
	}

	got = h.call("m3", "mcp.state", "{}")
	if got["ok"] != true {
		t.Fatalf("mcp.state %v", got)
	}
	st := got["result"].(map[string]any)
	if st["enabled"] != true {
		t.Fatalf("state %v", st)
	}
	apps := st["apps"].([]any)
	if len(apps) != 1 || apps[0].(map[string]any)["name"] != "Cursor" {
		t.Fatalf("apps %v", apps)
	}
	cmd, _ := apps[0].(map[string]any)["command"].(string)
	if !strings.Contains(cmd, "--token-file ") || !strings.HasSuffix(cmd, "cursor.token") || strings.Contains(cmd, string(codes[0])) {
		t.Fatalf("Claude Code command %q", cmd)
	}

	// Add to Claude Code hands over the code file, never the code.
	got = h.call("m3c", "mcp.addClaudeCode", `{"name":"cursor"}`)
	if got["ok"] != true {
		t.Fatalf("mcp.addClaudeCode %v", got)
	}
	if len(h.claude.files) != 1 || !strings.HasSuffix(filepath.ToSlash(h.claude.files[0]), "/mcp/cursor.token") {
		t.Fatalf("Claude Code got %v", h.claude.files)
	}
	raw, _ = json.Marshal(got)
	if strings.Contains(string(raw), string(codes[0])) {
		t.Fatalf("code in addClaudeCode answer: %s", raw)
	}
	if apps[0].(map[string]any)["claudeCode"] != false {
		t.Fatal("installed before the click")
	}
	st = h.call("m3s", "mcp.state", "{}")["result"].(map[string]any)
	if st["apps"].([]any)[0].(map[string]any)["claudeCode"] != true {
		t.Fatalf("not shown as installed: %v", st)
	}

	// Reveal gives the same code to the MCP tab, after Touch ID.
	h.approve(1)
	got = h.call("m3r", "mcp.reveal", `{"name":"Cursor"}`)
	if got["ok"] != true {
		t.Fatalf("mcp.reveal %v", got)
	}
	if code, _ := got["result"].(map[string]any)["code"].(string); code != string(codes[0]) {
		t.Fatal("reveal returned another code")
	}
	if err := h.bio.Script(biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	if got = h.call("m3d", "mcp.reveal", `{"name":"Cursor"}`); got["ok"] == true {
		t.Fatalf("reveal without Touch ID %v", got)
	}
	if got["result"] != nil {
		t.Fatalf("code returned without Touch ID: %v", got)
	}

	// Install Claude Desktop extension: makes the Claude Desktop pairing
	// with Touch ID the first time, then hands the extension to Claude.
	h.approve(1)
	got = h.call("m3e", "mcp.installClaudeDesktop", "{}")
	if got["ok"] != true || h.desktop.installs != 1 {
		t.Fatalf("installClaudeDesktop %v", got)
	}
	st = h.call("m3f", "mcp.state", "{}")["result"].(map[string]any)
	if st["claudeDesktop"] != true {
		t.Fatalf("not installed: %v", st)
	}
	desk := false
	for _, a := range st["apps"].([]any) {
		if a.(map[string]any)["name"] == "Claude Desktop" && a.(map[string]any)["desktop"] == true {
			desk = true
		}
	}
	if !desk {
		t.Fatalf("no Claude Desktop pairing: %v", st["apps"])
	}
	// Reinstalling reuses the pairing: no Touch ID.
	got = h.call("m3g", "mcp.installClaudeDesktop", "{}")
	if got["ok"] != true || h.desktop.installs != 2 {
		t.Fatalf("reinstall %v", got)
	}
	if got = h.call("m3h", "mcp.unpair", `{"name":"Claude Desktop"}`); got["ok"] != true {
		t.Fatalf("unpair desktop %v", got)
	}

	got = h.call("m4", "mcp.setShowVaultNames", `{"show":false}`)
	if got["ok"] != true {
		t.Fatalf("show names %v", got)
	}
	got = h.call("m5", "mcp.unpair", `{"name":"Cursor"}`)
	if got["ok"] != true {
		t.Fatalf("unpair %v", got)
	}
	got = h.call("m6", "mcp.state", "{}")
	apps = got["result"].(map[string]any)["apps"].([]any)
	if len(apps) != 0 {
		t.Fatalf("apps after unpair %v", apps)
	}

	h.eng.ApprovalPending("prod", "Cursor", "unlock vault prod")
	waitEvent(t, h.mem, "approval.pending")
	h.eng.ApprovalDone("prod")
	waitEvent(t, h.mem, "approval.done")
}

// vault.create takes a display name, vault.list returns it beside the key,
// and vault.configure changes it without Touch ID.
func TestEngineVaultLabel(t *testing.T) {
	h := newHarness(t)
	h.approve(1)
	if got := h.call("s1", "setup.start", "{}"); got["ok"] != true {
		t.Fatalf("setup %v", got)
	}
	h.approve(1)
	if got := h.call("c1", "vault.create", `{"name":"prod","label":"Production","unlockFor":"15m"}`); got["ok"] != true {
		t.Fatalf("create %v", got)
	}
	n := 0
	label := func() string {
		n++
		got := h.call(fmt.Sprintf("l%d", n), "vault.list", "{}")
		list := got["result"].(map[string]any)["vaults"].([]any)
		v := list[0].(map[string]any)
		if v["name"] != "prod" {
			t.Fatalf("key changed: %v", v)
		}
		s, _ := v["label"].(string)
		return s
	}
	if got := label(); got != "Production" {
		t.Fatalf("label %q", got)
	}
	if got := h.call("g1", "vault.configure", `{"vault":"prod","label":"Work vault"}`); got["ok"] != true {
		t.Fatalf("configure %v", got)
	}
	if got := label(); got != "Work vault" {
		t.Fatalf("label after configure %q", got)
	}
	if got := h.call("g2", "vault.configure", `{"vault":"prod","label":" bad"}`); got["ok"] != false {
		t.Fatalf("bad label accepted %v", got)
	}
}

// Shells over the bridge: refused while off, on after Touch ID, output
// pushed as shell.output, exit as shell.exit, and the switch in vault.list.
func TestEngineShells(t *testing.T) {
	h := newHarness(t)
	h.approve(1)
	if got := h.call("s1", "setup.start", "{}"); got["ok"] != true {
		t.Fatalf("setup %v", got)
	}
	h.approve(1)
	if got := h.call("c1", "vault.create", `{"name":"prod","unlockFor":"15m"}`); got["ok"] != true {
		t.Fatalf("create %v", got)
	}
	h.approve(1)
	if got := h.call("u1", "vault.unlock", `{"vault":"prod"}`); got["ok"] != true {
		t.Fatalf("unlock %v", got)
	}
	got := h.call("o0", "shell.open", `{"vault":"prod","cols":80,"rows":24}`)
	if got["ok"] != false || !strings.Contains(got["error"].(string), "Shells are turned off") {
		t.Fatalf("open while off: %v", got)
	}
	h.approve(1)
	if got := h.call("e1", "vault.setShells", `{"vault":"prod","allow":true}`); got["ok"] != true {
		t.Fatalf("setShells %v", got)
	}
	list := h.call("l1", "vault.list", "{}")
	v := list["result"].(map[string]any)["vaults"].([]any)[0].(map[string]any)
	if v["shells"] != true {
		t.Fatalf("vault.list shells %+v", v)
	}
	got = h.call("o1", "shell.open", `{"vault":"prod","cols":80,"rows":24}`)
	if got["ok"] != true {
		t.Fatalf("open %v", got)
	}
	id := got["result"].(map[string]any)["id"].(string)
	waitEvent(t, h.mem, "shell.output")
	in := base64.StdEncoding.EncodeToString([]byte("whoami\r"))
	if got := h.call("i1", "shell.input", `{"vault":"prod","id":"`+id+`","data":"`+in+`"}`); got["ok"] != true {
		t.Fatalf("input %v", got)
	}
	want := base64.StdEncoding.EncodeToString([]byte("\r\nwhoami\r\n"))
	deadline := time.Now().Add(5 * time.Second)
	seen := false
	for !seen && time.Now().Before(deadline) {
		for _, raw := range h.mem.Sent() {
			if strings.Contains(string(raw), want) {
				seen = true
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !seen {
		t.Fatal("echoed line never arrived as shell.output")
	}
	if got := h.call("r1", "shell.resize", `{"vault":"prod","id":"`+id+`","cols":0,"rows":10}`); got["ok"] != false {
		t.Fatalf("bad resize accepted: %v", got)
	}
	if got := h.call("x1", "shell.close", `{"vault":"prod","id":"`+id+`"}`); got["ok"] != true {
		t.Fatalf("close %v", got)
	}
	waitEvent(t, h.mem, "shell.exit")
	if got := h.call("i2", "shell.input", `{"vault":"prod","id":"`+id+`","data":"`+in+`"}`); got["ok"] != false {
		t.Fatalf("input to an ended shell: %v", got)
	}
}

func TestEngineUnlockSettings(t *testing.T) {
	h := newHarness(t)
	if got := h.call("u0", "unlock.settings", "{}"); got["ok"] != false {
		t.Fatalf("settings before setup: %v", got)
	}
	h.approve(1)
	if got := h.call("s1", "setup.start", "{}"); got["ok"] != true {
		t.Fatalf("setup.start %v", got)
	}
	got := h.call("u1", "unlock.settings", "{}")
	if got["ok"] != true {
		t.Fatalf("settings: %v", got)
	}
	res := got["result"].(map[string]any)
	// A new installation starts on the global rule "Touch ID alone".
	if res["ruleFormat"] != true || res["moveOffered"] != false || res["k"] != float64(1) || res["otherMethods"] != false {
		t.Fatalf("settings after setup: %v", res)
	}
	slots := res["slots"].([]any)
	if len(slots) != 1 || slots[0].([]any)[0] != "touchid" {
		t.Fatalf("slots: %v", slots)
	}
	// Each method says whether it is in the rule and whether its key still
	// works on this Mac (the fake enclave's key does).
	ms := res["methods"].([]any)
	if len(ms) != 1 {
		t.Fatalf("methods: %v", ms)
	}
	if m := ms[0].(map[string]any); m["id"] != "touchid" || m["inRule"] != true || m["usable"] != true {
		t.Fatalf("touchid method: %v", m)
	}
	// Moving an installation already on the rule format asks nothing.
	if got := h.call("u2", "unlock.adopt", "{}"); got["ok"] != true {
		t.Fatalf("adopt on a new installation: %v", got)
	}
	t.Setenv("CV_NO_MIGRATE", "1")
	got = h.call("u3", "unlock.settings", "{}")
	if res := got["result"].(map[string]any); res["moveDisabled"] != true || res["moveOffered"] != false {
		t.Fatalf("settings with CV_NO_MIGRATE: %v", got)
	}
	got = h.call("u4", "unlock.adopt", "{}")
	if got["ok"] != false || !strings.Contains(fmt.Sprint(got["error"]), "turned off") {
		t.Fatalf("adopt with CV_NO_MIGRATE: %v", got)
	}
}

// A method that registers itself goes through the same commands as every
// other: unlock.add and unlock.remove, whatever the kind.
// The security key goes through the same app flow as the passkey: the
// settings offer it whether or not a key is plugged in, adding
// registers it with one touch and puts it in the rule after the current
// rule approves (one more touch to seal), and stopping takes it out again
// without touching it.
func TestEngineAddSecurityKeyMethod(t *testing.T) {
	h := newHarness(t)
	h.approve(1)
	if got := h.call("s1", "setup.start", "{}"); got["ok"] != true {
		t.Fatalf("setup.start %v", got)
	}
	enrollable := func(id string) map[string]any {
		res := h.call(id, "unlock.settings", "{}")["result"].(map[string]any)
		en, ok := res["enrollable"].(map[string]any)
		if !ok {
			t.Fatalf("enrollable: %v", res["enrollable"])
		}
		return en
	}
	h.key.Plugged = false
	if why, _ := enrollable("u1")["fido2"].(string); why != "" {
		t.Fatalf("no key plugged in: enrollable fido2 = %q, want it offered", why)
	}
	h.approve(1)
	if got := h.call("u2", "unlock.add", `{"kind":"fido2","label":"YubiKey"}`); got["ok"] != false {
		t.Fatalf("added a security key with none plugged in: %v", got)
	}
	h.key.Plugged = true
	if why, ok := enrollable("u3")["fido2"]; !ok || why != "" {
		t.Fatalf("key plugged in: enrollable fido2 = %v", why)
	}
	touches := h.key.Touches
	h.approve(1)
	got := h.call("u4", "unlock.add", `{"kind":"fido2","label":"YubiKey"}`)
	if got["ok"] != true {
		t.Fatalf("add: %v", got)
	}
	if n := h.key.Touches - touches; n != 2 {
		t.Fatalf("adding the key touched it %d times, want 2 (register, seal)", n)
	}
	res := got["result"].(map[string]any)
	ms := res["methods"].([]any)
	if len(ms) != 2 {
		t.Fatalf("methods: %v", ms)
	}
	if m := ms[1].(map[string]any); m["id"] != "fido2" || m["kind"] != "fido2" || m["inRule"] != true {
		t.Fatalf("security key method: %v", m)
	}
	if slots := res["slots"].([]any); len(slots) != 1 || len(slots[0].([]any)) != 2 {
		t.Fatalf("slots: %v", slots)
	}
	// Stop using it: Touch ID approves, the key is not touched, it stays
	// registered.
	touches = h.key.Touches
	h.approve(1)
	got = h.call("u5", "unlock.remove", `{"id":"fido2"}`)
	if got["ok"] != true {
		t.Fatalf("remove: %v", got)
	}
	if h.key.Touches != touches {
		t.Fatal("stopping the key touched it")
	}
	res = h.call("u6", "unlock.settings", "{}")["result"].(map[string]any)
	if ms := res["methods"].([]any); len(ms) != 1 {
		t.Fatalf("after remove: %v", ms)
	}
}

// A security key with a PIN asks for it in the prompt's PIN window (never
// the web view). Cancelling leaves nothing registered; a wrong PIN costs
// one of the key's tries and the window shows how many are left.
func TestEngineSecurityKeyPIN(t *testing.T) {
	h := newHarness(t)
	h.approve(1)
	if got := h.call("s1", "setup.start", "{}"); got["ok"] != true {
		t.Fatalf("setup.start %v", got)
	}
	h.key.SetPIN("4821")
	// Cancelled PIN window: refused, nothing registered.
	h.approve(1)
	if got := h.call("u1", "unlock.add", `{"kind":"fido2","label":"YubiKey"}`); got["ok"] != false {
		t.Fatalf("added with the PIN window cancelled: %v", got)
	}
	res := h.call("u2", "unlock.settings", "{}")["result"].(map[string]any)
	if len(res["methods"].([]any)) != 1 {
		t.Fatalf("a cancelled PIN registered a method: %v", res["methods"])
	}
	// Wrong PIN, then the right one; the PIN is asked once for the whole add
	// (registering and sealing share it).
	if err := h.prompt.ScriptPIN(
		promptfake.Answer{Value: []byte("0000")},
		promptfake.Answer{Value: []byte("4821")},
	); err != nil {
		t.Fatal(err)
	}
	asked := len(h.prompt.PINRequests())
	h.approve(1)
	got := h.call("u3", "unlock.add", `{"kind":"fido2","label":"YubiKey"}`)
	if got["ok"] != true {
		t.Fatalf("add with the PIN: %v", got)
	}
	reqs := h.prompt.PINRequests()[asked:]
	if len(reqs) != 2 || reqs[0].Retries != 8 || reqs[1].Retries != 7 {
		t.Fatalf("PIN windows: %+v", reqs)
	}
	if h.key.Retries() != 8 {
		t.Fatalf("the key's tries were not reset by the right PIN: %d", h.key.Retries())
	}
	for _, r := range reqs {
		if r.Reason == "" {
			t.Fatalf("a PIN window without a reason: %+v", r)
		}
	}
}

// The primary method and a backup chosen for one request, end to end: the
// security key becomes the primary (Touch ID approves the change), so the
// next approval asks the key, not Touch ID; useMethod picks Touch ID for one
// request; an unknown method is refused before any prompt.
func TestEnginePrimaryMethodAndUseMethod(t *testing.T) {
	h := newHarness(t)
	h.approve(1)
	if got := h.call("s1", "setup.start", "{}"); got["ok"] != true {
		t.Fatalf("setup.start %v", got)
	}
	h.approve(1)
	if got := h.call("u1", "unlock.add", `{"kind":"fido2","label":"YubiKey"}`); got["ok"] != true {
		t.Fatalf("add key: %v", got)
	}
	h.approve(1)
	before := h.call("u1b", "unlock.settings", "{}")["result"].(map[string]any)
	if before["asks"] != "Touch ID" {
		t.Fatalf("asks before: %v", before["asks"])
	}
	got := h.call("u2", "unlock.primary", `{"id":"fido2"}`)
	if got["ok"] != true || got["result"].(map[string]any)["primary"] != "fido2" {
		t.Fatalf("make the key primary: %v", got)
	}
	// The names come from the methods themselves.
	res := got["result"].(map[string]any)
	if res["asks"] != "security key" {
		t.Fatalf("asks with the key primary: %v", res["asks"])
	}
	if kn := res["kindNames"].(map[string]any); kn["macpassword"] != "Mac password" || kn["passkey"] != "iPhone passkey" || kn["touchid"] != "Touch ID" {
		t.Fatalf("kind names: %v", kn)
	}
	for _, m := range res["methods"].([]any) {
		if mm := m.(map[string]any); mm["name"] == "" || mm["name"] == nil {
			t.Fatalf("a method without a name: %v", mm)
		}
	}
	// Touch ID is not scripted: only the key may answer now.
	touches := h.key.Touches
	got = h.call("u3", "unlock.primary", `{"id":""}`)
	if got["ok"] != true {
		t.Fatalf("approval by the primary key: %v", got)
	}
	if h.key.Touches-touches != 1 {
		t.Fatalf("the primary key was touched %d times", h.key.Touches-touches)
	}
	if len(h.prompt.ConfirmRequests()) == 0 {
		t.Fatal("the key approved without showing the action")
	}
	// Back to fido2 as primary (the rule's order asks Touch ID first now),
	// then Touch ID chosen for one request.
	h.approve(1)
	got = h.call("u4", "unlock.primary", `{"id":"fido2"}`)
	if got["ok"] != true {
		t.Fatalf("primary again: %v", got)
	}
	touches = h.key.Touches
	h.approve(1)
	got = h.call("u5", "unlock.primary", `{"id":"fido2","useMethod":"touchid"}`)
	if got["ok"] != true {
		t.Fatalf("approval with Touch ID chosen: %v", got)
	}
	if h.key.Touches != touches {
		t.Fatal("the key was asked although Touch ID was chosen")
	}
	for _, bad := range []string{`"nope"`, `"bad id"`, `7`} {
		touches = h.key.Touches
		got = h.call("u6", "unlock.primary", `{"id":"fido2","useMethod":`+bad+`}`)
		if got["ok"] != false || h.key.Touches != touches {
			t.Fatalf("useMethod %s: %v (key touched %d)", bad, got, h.key.Touches-touches)
		}
	}
}

func TestEngineAddPasskeyMethod(t *testing.T) {
	h := newHarness(t)
	h.approve(1)
	if got := h.call("s1", "setup.start", "{}"); got["ok"] != true {
		t.Fatalf("setup.start %v", got)
	}
	res := h.call("u1", "unlock.settings", "{}")["result"].(map[string]any)
	if en, ok := res["enrollable"].(map[string]any); !ok || en["passkey"] != "" {
		t.Fatalf("enrollable: %v", res["enrollable"])
	}
	// A cancelled sheet changes nothing and does not say "Touch ID".
	h.approve(1)
	h.pk.SetApprove(false)
	got := h.call("u2", "unlock.add", `{"kind":"passkey","label":"Credential Vault"}`)
	if got["ok"] != false || strings.Contains(fmt.Sprint(got["error"]), "Touch ID") {
		t.Fatalf("cancelled add: %v", got)
	}
	res = h.call("u3", "unlock.settings", "{}")["result"].(map[string]any)
	if len(res["methods"].([]any)) != 1 {
		t.Fatalf("a cancelled add registered a method: %v", res["methods"])
	}
	h.pk.SetApprove(true)
	// The add asks the current rule once (Touch ID), then the passkey.
	h.approve(1)
	got = h.call("u4", "unlock.add", `{"kind":"passkey","label":"Credential Vault"}`)
	if got["ok"] != true {
		t.Fatalf("add: %v", got)
	}
	res = got["result"].(map[string]any)
	ms := res["methods"].([]any)
	if len(ms) != 2 {
		t.Fatalf("methods: %v", ms)
	}
	if m := ms[1].(map[string]any); m["id"] != "passkey" || m["kind"] != "passkey" || m["inRule"] != true || m["usable"] != true {
		t.Fatalf("passkey method: %v", m)
	}
	if slots := res["slots"].([]any); len(slots[0].([]any)) != 2 {
		t.Fatalf("slots: %v", slots)
	}
	// Remove it: forgotten, not just out of the rule.
	h.approve(1)
	got = h.call("u5", "unlock.remove", `{"id":"passkey"}`)
	if got["ok"] != true {
		t.Fatalf("remove: %v", got)
	}
	ms = got["result"].(map[string]any)["methods"].([]any)
	if len(ms) != 1 {
		t.Fatalf("after remove: %v", ms)
	}
	// Unknown kinds are refused without touching anything.
	if got = h.call("u7", "unlock.add", `{"kind":"nope"}`); got["ok"] != false {
		t.Fatalf("unknown kind: %v", got)
	}
}

// The wizard's backup key through the bridge: setup.finish keeps the
// installation in memory, unlock.add with afterSetup succeeds without
// describing a missing installation (the step view must reach Finish), and
// setup.commit writes it once.
func TestWizardBackupThroughTheBridge(t *testing.T) {
	h := newHarness(t)
	if got := h.call("w1", "setup.recovery", "{}"); got["ok"] != true {
		t.Fatalf("setup.recovery %v", got)
	}
	if got := h.call("w2", "setup.finish", `{"method":"fido2","deferred":true}`); got["ok"] != true {
		t.Fatalf("setup.finish %v", got)
	}
	if st := h.call("w3", "unlock.settings", "{}"); st["ok"] == true {
		if r, _ := st["result"].(map[string]any); r != nil && r["ruleFormat"] == true {
			t.Fatal("the installation was written before the wizard ended")
		}
	}
	h.key2.Plugged = true
	got := h.call("w4", "unlock.add", `{"kind":"fido2","label":"","afterSetup":true}`)
	if got["ok"] != true {
		t.Fatalf("the wizard's backup add failed after it succeeded: %v", got)
	}
	if got := h.call("w5", "setup.commit", "{}"); got["ok"] != true {
		t.Fatalf("setup.commit %v", got)
	}
	res := h.call("w6", "unlock.settings", "{}")["result"].(map[string]any)
	if res["ruleFormat"] != true {
		t.Fatalf("after commit: %v", res)
	}
}
