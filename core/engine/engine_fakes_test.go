//go:build fakes

package engine_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/egress"
	"github.com/dlebee/credential-vault/core/engine"
	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	loginboxfake "github.com/dlebee/credential-vault/core/fakes/loginbox"
	"github.com/dlebee/credential-vault/core/fakes/plugindist"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	"github.com/dlebee/credential-vault/core/fakes/testhome"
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

// diskGate is the fake guest's disk: it opens unless a test set refuse.
type diskGate struct {
	mu     sync.Mutex
	refuse error
}

func (d *diskGate) Unlock(context.Context, []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.refuse
}

func (d *diskGate) set(err error) {
	d.mu.Lock()
	d.refuse = err
	d.mu.Unlock()
}

type harness struct {
	disk      diskGate
	t         *testing.T
	root      string
	eng       *engine.Engine
	bio       *biofake.Approver
	prompt    *promptfake.Prompter
	hyper     *vmfake.Hypervisor
	inet      *inetfake.Internet
	clock     *fakeClock
	dist      string
	hellod    string
	noopd     string
	caFile    string
	secretOut string
	box       *loginboxfake.Box
	enc       *sealfake.Enclave
	daemon    func(plugin, daemonName, installed string) (string, error)
	opts      []func(*engine.Config)
	// guestDirs is, by vault, the folder its running fake guest keeps its
	// tools in (tools under it), and guestSups its supervisor.
	guestMu   sync.Mutex
	guestDirs map[string]string
	guestSups map[string]*supervisor.Supervisor
}

var (
	helloOnce sync.Once
	helloDist string
	helloErr  error
	hellodBin string
	noopdBin  string
)

func TestMain(m *testing.M) {
	removeHome, err := testhome.Use() // never the real ~/.zshrc, ~/.gitconfig or ~/.kube
	if err != nil {
		fmt.Fprintln(os.Stderr, "engine:", err)
		os.Exit(1)
	}
	code := m.Run()
	removeHome()
	os.Exit(code)
}

func requireHello(t *testing.T) (dist, daemon string) {
	t.Helper()
	helloOnce.Do(func() {
		out, err := exec.Command("go", "tool", "dist", "list").Output()
		if err != nil {
			helloErr = fmt.Errorf("GOOS=wasip1 GOARCH=wasm builds are unavailable: go tool dist list: %v", err)
			return
		}
		if !strings.Contains(string(out), "wasip1/wasm") {
			helloErr = errors.New("GOOS=wasip1 GOARCH=wasm builds are unavailable: this toolchain does not list wasip1/wasm")
			return
		}
		root := repoRoot(t)
		helloDist = filepath.Join(root, "plugins", "hello", "dist")
		if err := plugindist.Build(root, "hello", helloDist); err != nil {
			helloErr = err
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
			return
		}
		noopdBin = filepath.Join(dir, "noopd")
		noop := exec.Command("go", "build", "-o", noopdBin, "./testdata/noopd")
		noop.Dir = filepath.Join(root, "core", "engine")
		if b, err := noop.CombinedOutput(); err != nil {
			helloErr = fmt.Errorf("build noopd: %v\n%s", err, b)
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

func newHarness(t *testing.T, opts ...func(*engine.Config)) *harness {
	t.Helper()
	dist, daemon := requireHello(t)
	// Unix channel sockets live under Root; darwin sun_path is 104 bytes.
	root, err := os.MkdirTemp(testhome.TempRoot(), "cve")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	bio := biofake.New()
	pr := promptfake.New()
	enc := sealfake.New(bridge{a: bio})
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
	secretOut := filepath.Join(root, "hello-secret-out")
	t.Setenv("CV_HELLO_TEST_SECRET_OUT", secretOut)
	clock := newFakeClock(time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC))
	h := &harness{t: t, root: root, bio: bio, prompt: pr, hyper: hyper, inet: inet, clock: clock, dist: dist, hellod: daemon, noopd: noopdBin, caFile: caFile, secretOut: secretOut, box: &loginboxfake.Box{}, guestDirs: map[string]string{}, guestSups: map[string]*supervisor.Supervisor{}}
	if err := hyper.SetGuest(h.guest); err != nil {
		t.Fatal(err)
	}
	h.enc = enc
	h.daemon = func(plugin, daemonName, installed string) (string, error) {
		if plugin == "hello" && daemonName == "hellod" {
			return daemon, nil
		}
		if daemonName == "noopd" {
			return noopdBin, nil
		}
		return installed, nil
	}
	h.opts = opts
	h.eng = h.newEngine()
	return h
}

// newEngine starts an engine on the harness root, as the app does at
// launch. A test that restarts closes the previous engine first.
func (h *harness) newEngine() *engine.Engine {
	h.t.Helper()
	cfg := engine.Config{
		Root:        h.root,
		Approver:    h.bio,
		Sealer:      h.enc,
		Hypervisor:  h.hyper,
		Prompt:      h.prompt,
		LoginBox:    h.box,
		DialContext: h.dial,
		Resolver:    pubDNS{},
		Clock:       h.clock,
		Arch:        runtime.GOARCH,
		// Not the public sites: nothing here may download a runtime.
		Sources:    &toolsrc.Resolver{KubeBase: "http://127.0.0.1:1"},
		DaemonFile: h.daemon,
	}
	for _, opt := range h.opts {
		opt(&cfg)
	}
	eng, err := engine.New(cfg)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = eng.Close() })
	return eng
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
	h.guestMu.Lock()
	h.guestDirs[g.Vault()] = dir
	h.guestMu.Unlock()
	sup, err := supervisor.New(supervisor.Config{
		Vault:      g.Vault(),
		Dir:        filepath.Join(dir, "run"),
		DataDir:    filepath.Join(dir, "data"),
		KillWait:   200 * time.Millisecond,
		ListenWait: 3 * time.Second,
	})
	if err != nil {
		return
	}
	h.guestMu.Lock()
	h.guestSups[g.Vault()] = sup
	h.guestMu.Unlock()
	ag, err := agent.New(agent.Config{
		Vault:      g.Vault(),
		ToolsDir:   filepath.Join(dir, "tools"),
		DaemonsDir: filepath.Join(dir, "daemons"),
		Supervisor: sup,
		Unlocker:   &h.disk,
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

func (h *harness) setup() {
	h.t.Helper()
	h.approve(1)
	if err := h.eng.Setup(context.Background()); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) createAndUnlock() {
	h.t.Helper()
	h.setup()
	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		h.t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) installHello(dir string) error {
	h.t.Helper()
	src := installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/hello"},
		Folder: &releases.LocalFolder{Dir: dir},
	}
	plan, err := h.eng.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		return err
	}
	h.approve(1)
	return h.eng.Install(context.Background(), plan, installer.Choices{}, "Add Hello to vault prod.")
}

func copyDir(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	ents, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func tlsClient(t *testing.T, ca, cert, key string, withCert bool) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	pemBytes, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("ca pem")
	}
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if withCert {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 5 * time.Second}
}

func channelFiles(root string) (addr, ca, cert, key string) {
	base := filepath.Join(root, "channels", "prod", "hello", "api")
	port, _ := os.ReadFile(filepath.Join(base, "port"))
	return "https://127.0.0.1:" + strings.TrimSpace(string(port)),
		filepath.Join(base, "ca.pem"),
		filepath.Join(base, "cert.pem"),
		filepath.Join(base, "key.pem")
}

func hasKind(entries []audit.Entry, kind string) bool {
	for _, e := range entries {
		if e.Kind == kind {
			return true
		}
	}
	return false
}

func waitUntil(t *testing.T, fn func() bool) {
	t.Helper()
	safety := time.NewTimer(30 * time.Second)
	defer safety.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		if fn() {
			return
		}
		select {
		case <-safety.C:
			t.Fatal("timed out")
		case <-tick.C:
		}
	}
}

func waitEvent(t *testing.T, events <-chan engine.Event, match func(engine.Event) bool) engine.Event {
	t.Helper()
	safety := time.NewTimer(30 * time.Second)
	defer safety.Stop()
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				t.Fatal("events closed")
			}
			if match(ev) {
				return ev
			}
		case <-safety.C:
			t.Fatal("event missing")
		}
	}
}

func TestUnlockTouchID(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "prod", vaults.Options{}); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}

	if err := h.bio.Script(biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0); err == nil {
		t.Fatal("cancelled unlock succeeded")
	}

	if err := h.bio.Script(biometric.TimedOut); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0); err == nil {
		t.Fatal("timed out unlock succeeded")
	}
}

func TestInstallHelloAndRefuse(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}

	changed := copyDir(t, h.dist)
	p := filepath.Join(changed, "plugin.wasm")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-1] ^= 0xff
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.installHello(changed); err == nil {
		t.Fatal("changed asset installed")
	}

	missing := copyDir(t, h.dist)
	if err := os.Remove(filepath.Join(missing, "SHA256SUMS")); err != nil {
		t.Fatal(err)
	}
	if err := h.installHello(missing); err == nil {
		t.Fatal("missing checksum installed")
	}

	src := installer.Source{
		Repo:   releases.Repo{Owner: "acme", Name: "other", Path: "plugins/hello"},
		Folder: &releases.LocalFolder{Dir: h.dist},
	}
	if _, err := h.eng.Plan(context.Background(), src, "prod", nil); err == nil {
		t.Fatal("mismatched repository planned")
	}
}

func TestHelloViewAndChannel(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	view, err := h.eng.PluginView(context.Background(), "prod", "hello")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "ready") || !strings.Contains(string(view), "pong") {
		t.Fatalf("view %s", view)
	}
	view, err = h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "check"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "checking") {
		t.Fatalf("busy view %s", view)
	}
	waitUntil(t, func() bool {
		v, err := h.eng.PluginView(context.Background(), "prod", "hello")
		return err == nil && strings.Contains(string(v), "pong")
	})

	addr, ca, cert, key := channelFiles(h.root)
	cli := tlsClient(t, ca, cert, key, true)
	resp, err := cli.Get(addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello from prod\n" {
		t.Fatalf("body %q", body)
	}

	bad := tlsClient(t, ca, cert, key, false)
	if _, err := bad.Get(addr + "/"); err == nil {
		t.Fatal("request without client certificate succeeded")
	}

	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Get(addr + "/"); err == nil {
		t.Fatal("channel worked after lock")
	}
}

func TestEgressAndBlock(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	view, err := h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "fetch"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "allowed") {
		t.Fatalf("fetch %s", view)
	}
	view, err = h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "fetch-other"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "refused") {
		t.Fatalf("fetch other %s", view)
	}

	if err := h.inet.SetDelay(inetfake.ServiceGitHub, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	done := make(chan json.RawMessage, 1)
	go func() {
		v, _ := h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "fetch"})
		done <- v
	}()
	waitUntil(t, func() bool {
		snap, err := h.eng.Activity("prod", time.Time{})
		if err != nil {
			return false
		}
		for _, rule := range snap.Rules {
			for _, rec := range rule.Records {
				if rec.Result == "open" {
					return true
				}
			}
		}
		return false
	})
	if err := h.eng.Block("prod", "api.github.com:443"); err != nil {
		t.Fatal(err)
	}
	select {
	case v := <-done:
		if strings.Contains(string(v), `"allowed"`) && !strings.Contains(string(v), "refused") {
			t.Fatalf("in-flight fetch still allowed after block: %s", v)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked tunnel did not close")
	}
	_ = h.inet.SetDelay(inetfake.ServiceGitHub, 0)
}

func TestAskSecret(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	if err := h.prompt.Script(promptfake.Answer{Value: []byte("s3cret-token")}); err != nil {
		t.Fatal(err)
	}
	view, err := h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "ask-secret"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "delivered") {
		t.Fatalf("secret view %s, want delivered", view)
	}
	if strings.Contains(string(view), "s3cret-token") {
		t.Fatal("secret leaked into the plugin view")
	}
	if strings.Contains(string(view), "delivered ") {
		t.Fatalf("plugin view carried more than delivered: %s", view)
	}
	gotBytes, err := os.ReadFile(h.secretOut)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBytes, []byte("s3cret-token")) {
		t.Fatalf("daemon received %q", gotBytes)
	}
	got := h.prompt.LastReturned()
	if len(got) != len("s3cret-token") {
		t.Fatalf("returned buffer len %d", len(got))
	}
	for i, b := range got {
		if b != 0 {
			t.Fatalf("secret buffer byte %d was not zeroed", i)
		}
	}
	reqs := h.prompt.Requests()
	if len(reqs) != 1 || reqs[0].Vault != "prod" || reqs[0].Label != "token" {
		t.Fatalf("prompt %+v", reqs)
	}

	if err := h.prompt.Script(promptfake.Answer{Cancel: true}); err != nil {
		t.Fatal(err)
	}
	view, err = h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "ask-secret"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "cancelled") {
		t.Fatalf("cancel view %s", view)
	}
	if strings.Contains(string(view), "s3cret-token") {
		t.Fatal("secret leaked into the cancel view")
	}
}

func TestExpiryReminderAndLock(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	addr, ca, cert, key := channelFiles(h.root)
	cli := tlsClient(t, ca, cert, key, true)

	h.clock.Advance(13 * time.Minute)
	waitEvent(t, h.eng.Events(), func(ev engine.Event) bool {
		return ev.Kind == engine.EventReminder && ev.Vault == "prod"
	})
	h.clock.Advance(2 * time.Minute)
	waitEvent(t, h.eng.Events(), func(ev engine.Event) bool {
		return ev.Kind == engine.EventVault && ev.Vault == "prod" && ev.State == "locked"
	})
	if _, err := cli.Get(addr + "/"); err == nil {
		t.Fatal("channel worked after expiry")
	}
}

func TestAuditTrail(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	_, _ = h.eng.PluginView(context.Background(), "prod", "hello")
	addr, ca, cert, key := channelFiles(h.root)
	cli := tlsClient(t, ca, cert, key, true)
	resp, err := cli.Get(addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	_, _ = h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "fetch"})
	_ = h.eng.Block("prod", "api.github.com:443")
	if err := h.prompt.Script(promptfake.Answer{Value: []byte("abc")}); err != nil {
		t.Fatal(err)
	}
	_, _ = h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "ask-secret"})
	if err := h.prompt.Script(promptfake.Answer{Cancel: true}); err != nil {
		t.Fatal(err)
	}
	_, _ = h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "ask-secret"})
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	entries, err := h.eng.Audit("prod", audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{
		"vault.created",
		"vault.unlocked",
		"plugin.install",
		"rules.install",
		"plugin.event.pinged",
		"channel.open",
		"egress.allowed",
		"rules.block",
		"askSecret.delivered",
		"askSecret.cancelled",
		"vault.locked",
		"engine.locked",
	} {
		if !hasKind(entries, kind) {
			t.Errorf("missing audit kind %s", kind)
		}
	}
}

func TestHelloNotifyRedraws(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	view, err := h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "check"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "checking") {
		t.Fatalf("busy %s", view)
	}
	waitEvent(t, h.eng.Events(), func(ev engine.Event) bool {
		return ev.Kind == engine.EventView && ev.Plugin == "hello"
	})
	waitUntil(t, func() bool {
		v, err := h.eng.PluginView(context.Background(), "prod", "hello")
		return err == nil && strings.Contains(string(v), "pong")
	})
}

func TestHelloSharedExportMerge(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	view, err := h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "export"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "exported") {
		t.Fatalf("export view %s", view)
	}
	per := filepath.Join(h.root, "exports", "hello", "hello", "prod.txt")
	shared := filepath.Join(h.root, "exports", "hello", "hello", "all.txt")
	got, err := os.ReadFile(per)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello from prod\n" {
		t.Fatalf("per-vault %q", got)
	}
	got, err = os.ReadFile(shared)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello from prod\n" {
		t.Fatalf("shared %q", got)
	}
}

func TestRecoveryCodeShownNotReturned(t *testing.T) {
	h := newHarness(t)
	h.setup()
	codes := h.prompt.ShownCodes()
	if len(codes) != 1 || len(codes[0]) == 0 {
		t.Fatalf("shown %q", codes)
	}
	h.approve(1)
	created, err := h.eng.CreateVault(context.Background(), "prod", vaults.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if created.Shown || created.Name != "prod" {
		t.Fatalf("created %+v", created)
	}
	if got := h.prompt.ShownCodes(); len(got) != 1 {
		t.Fatalf("create showed a recovery code: %q", got)
	}
}

func TestRemoveAndDestroyDropExports(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.createAndUnlock()
	h.approve(1)
	if _, err := h.eng.CreateVault(ctx, "staging", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Unlock(ctx, "staging", "unlock staging", 0); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"prod", "staging"} {
		src := installer.Source{
			Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/hello"},
			Folder: &releases.LocalFolder{Dir: h.dist},
		}
		plan, err := h.eng.Plan(ctx, src, v, nil)
		if err != nil {
			t.Fatal(err)
		}
		h.approve(1)
		if err := h.eng.Install(ctx, plan, installer.Choices{}, "Add Hello to vault "+v+"."); err != nil {
			t.Fatal(err)
		}
		if _, err := h.eng.PluginEvent(ctx, v, "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "export"}); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(h.root, "exports", "hello", "hello")
	read := func(name string) (string, bool) {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if errors.Is(err, os.ErrNotExist) {
			return "", false
		}
		if err != nil {
			t.Fatal(err)
		}
		return string(b), true
	}
	if got, _ := read("all.txt"); !strings.Contains(got, "prod") || !strings.Contains(got, "staging") {
		t.Fatalf("shared before remove %q", got)
	}

	h.approve(1)
	if err := h.eng.Remove(ctx, "staging", "hello", "Remove Hello from vault staging."); err != nil {
		t.Fatal(err)
	}
	if _, ok := read("staging.txt"); ok {
		t.Fatal("staging.txt kept after Remove")
	}
	if got, ok := read("prod.txt"); !ok || got != "hello from prod\n" {
		t.Fatalf("prod.txt after Remove %q %v", got, ok)
	}
	if got, ok := read("all.txt"); !ok || strings.Contains(got, "staging") || !strings.Contains(got, "prod") {
		t.Fatalf("shared after Remove %q %v", got, ok)
	}

	h.approve(1)
	if err := h.eng.Destroy(ctx, "prod", "Destroy vault prod."); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(h.root, "exports", "hello")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("hello exports kept after Destroy: %v", err)
	}
}

func TestDestroyOnlyVaultDropsSharedExports(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	if _, err := h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "export"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(h.root, "exports", "hello", "hello", "all.txt")); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Destroy(context.Background(), "prod", "Destroy vault prod."); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(h.root, "exports", "hello")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("hello exports kept after destroying the only vault: %v", err)
	}
}

func TestUnlockSkipsPluginThatFailsToStart(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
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
	h.approve(1)
	if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
		t.Fatalf("unlock with a broken plugin: %v", err)
	}
	list, err := h.eng.ListVaults()
	if err != nil {
		t.Fatal(err)
	}
	open := false
	for _, v := range list {
		if v.Name == "prod" && v.State == "open" {
			open = true
		}
	}
	if !open {
		t.Fatalf("prod not open: %+v", list)
	}
	entries, err := h.eng.Audit("prod", audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range entries {
		if e.Kind == "plugin.start.failed" && e.Plugin == "hello" && e.Fields["error"] != "" {
			found = true
		}
	}
	if !found {
		t.Fatal("no plugin.start.failed audit entry for hello")
	}
}

func TestSetupDoneAfterFirstVault(t *testing.T) {
	h := newHarness(t)
	if done, err := h.eng.SetupDone(); err != nil || done {
		t.Fatalf("before setup: done=%v err=%v", done, err)
	}
	if _, err := h.eng.CreateVault(context.Background(), "prod", vaults.Options{}); err == nil {
		t.Fatal("create before setup succeeded")
	}
	h.setup()
	if done, err := h.eng.SetupDone(); err != nil || !done {
		t.Fatalf("after setup: done=%v err=%v", done, err)
	}
	list, err := h.eng.ListVaults()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("setup created a vault: %+v", list)
	}
	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "prod", vaults.Options{}); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.DestroyAll(context.Background(), "Destroy all vaults"); err != nil {
		t.Fatal(err)
	}
	if done, err := h.eng.SetupDone(); err != nil || done {
		t.Fatalf("after DestroyAll: done=%v err=%v", done, err)
	}
}

func TestCreateVaultCancelLeavesNoVault(t *testing.T) {
	h := newHarness(t)
	h.setup()
	if err := h.bio.Script(biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	if _, err := h.eng.CreateVault(context.Background(), "prod", vaults.Options{}); err == nil {
		t.Fatal("cancelled create succeeded")
	}
	list, err := h.eng.ListVaults()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("list %+v", list)
	}
	if _, err := os.Stat(filepath.Join(h.root, "vaults", "prod")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("vault directory left behind")
	}
	if done, err := h.eng.SetupDone(); err != nil || !done {
		t.Fatalf("setup done=%v err=%v", done, err)
	}
}

type holdCreate struct {
	inner   vm.Hypervisor
	entered chan struct{}
	release chan struct{}
}

func (h *holdCreate) Create(ctx context.Context, spec vm.Spec) (vm.Machine, error) {
	close(h.entered)
	select {
	case <-h.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return h.inner.Create(ctx, spec)
}

func TestUnlockAfterApprovalBeforeVM(t *testing.T) {
	h := newHarness(t)
	hold := &holdCreate{inner: h.hyper, entered: make(chan struct{}), release: make(chan struct{})}
	root, err := os.MkdirTemp(testhome.TempRoot(), "cve2")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	eng, err := engine.New(engine.Config{
		Root:        root,
		Approver:    h.bio,
		Sealer:      sealfake.New(bridge{a: h.bio}),
		Hypervisor:  hold,
		Prompt:      h.prompt,
		DialContext: h.dial,
		Resolver:    pubDNS{},
		Clock:       h.clock,
		Arch:        runtime.GOARCH,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })

	h.approve(1)
	if err := eng.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if _, err := eng.CreateVault(context.Background(), "prod", vaults.Options{}); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	approved := make(chan struct{})
	errc := make(chan error, 1)
	go func() {
		errc <- eng.UnlockAfterApproval(context.Background(), "prod", "unlock prod", 0, func() {
			select {
			case <-hold.entered:
				t.Error("VM create started before approval callback")
			default:
			}
			close(approved)
		})
	}()
	select {
	case <-approved:
	case <-time.After(5 * time.Second):
		t.Fatal("approval callback did not run")
	}
	close(hold.release)
	select {
	case <-hold.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("VM create did not start after approval")
	}
	select {
	case <-errc:
	case <-time.After(15 * time.Second):
		t.Fatal("unlock did not finish")
	}
}

// A Lock while the VM is still starting must not leave a session behind.
// The next unlock used to fail with "vault prod is already open".
// A disk that does not open (here: no usable keyslot) is recorded as a
// failed unlock, never as an unlock or as a lock by the user, and the
// vault stays locked. Once the disk opens, the unlock is recorded.
func TestFailedDiskOpenIsNotAnUnlock(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "prod", vaults.Options{}); err != nil {
		t.Fatal(err)
	}
	// The machine hands the key to the vault as it starts: a disk that
	// does not open fails the start.
	if err := h.hyper.FailStart(errors.New("luks open /dev/vda: exit status 1: No usable keyslot is available.")); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0)
	if err == nil || !strings.Contains(err.Error(), "No usable keyslot") {
		t.Fatalf("unlock with a refused disk: %v", err)
	}
	if !auditHas(t, h, "prod", vaults.AuditUnlocking) || !auditHas(t, h, "prod", vaults.AuditUnlockFailed) {
		t.Fatal("want vault.unlocking then vault.unlock-failed")
	}
	if auditHas(t, h, "prod", vaults.AuditUnlocked) || auditHas(t, h, "prod", vaults.AuditLocked) {
		t.Fatal("a failed open was recorded as an unlock or a lock")
	}
	list, err := h.eng.ListVaults()
	if err != nil || len(list) != 1 || list[0].State == "open" {
		t.Fatalf("after a failed open: %+v %v", list, err)
	}

	h.disk.set(nil)
	h.approve(1)
	if err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}
	rows, err := h.eng.Audit("prod", audit.Filter{Kind: vaults.AuditUnlocked})
	if err != nil || len(rows) == 0 {
		t.Fatal("no vault.unlocked once the disk opened")
	}
	if rows[0].Fields["reason"] != "unlock prod" {
		t.Fatalf("vault.unlocked lost who asked and why: %v", rows[0].Fields)
	}
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
}

func TestLockWhileStarting(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "prod", vaults.Options{}); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	err := h.eng.UnlockAfterApproval(context.Background(), "prod", "unlock prod", 0, func() {
		if err := h.eng.Lock("prod"); err != nil {
			t.Errorf("lock while starting: %v", err)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	list, err := h.eng.ListVaults()
	if err != nil || len(list) != 1 || list[0].State == "open" {
		t.Fatalf("after lock while starting: %+v %v", list, err)
	}
	h.approve(1)
	if err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatalf("unlock after lock while starting: %v", err)
	}
	// Unlocking an open vault is not an error.
	if err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatalf("unlock of an open vault: %v", err)
	}
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
}

// Pressing Unlock twice must not ask Touch ID twice or lock the vault:
// the second call returns while the first is still starting.
func TestUnlockTwiceWhileStarting(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "prod", vaults.Options{}); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	var second error
	err := h.eng.UnlockAfterApproval(context.Background(), "prod", "unlock prod", 0, func() {
		second = h.eng.Unlock(context.Background(), "prod", "unlock prod", 0)
	})
	if err != nil {
		t.Fatal(err)
	}
	if second != nil {
		t.Fatalf("second unlock: %v", second)
	}
	if n := h.bio.Queued(); n != 0 {
		t.Fatalf("approvals left %d", n)
	}
	list, err := h.eng.ListVaults()
	if err != nil || len(list) != 1 || list[0].State != "open" {
		t.Fatalf("vault after two unlocks: %+v %v", list, err)
	}
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
}

// A cancelled Touch ID on remove must leave the plugin running: the stop
// happens only after approval.
func TestRemoveCancelledKeepsPluginRunning(t *testing.T) {
	dist, _ := requireHello(t)
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(dist); err != nil {
		t.Fatal(err)
	}
	running := func() bool {
		v, _ := h.eng.PluginView(context.Background(), "prod", "hello")
		return !strings.Contains(string(v), "plugin is not running")
	}
	if !running() {
		t.Fatal("plugin not running after install")
	}
	if err := h.bio.Script(biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.Remove(context.Background(), "prod", "hello", "Remove Hello from vault prod."); err == nil {
		t.Fatal("cancelled remove succeeded")
	}
	if !running() {
		t.Fatal("plugin stopped by a cancelled remove")
	}
	h.approve(1)
	if err := h.eng.Remove(context.Background(), "prod", "hello", "Remove Hello from vault prod."); err != nil {
		t.Fatal(err)
	}
	if running() {
		t.Fatal("plugin still running after remove")
	}
}

// Shells: off by default; on after Touch ID; output and exit reach the
// sink; lock and "off" close open shells; every open and close is audited.
func TestShells(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	ctx := context.Background()
	if _, err := h.eng.OpenShell(ctx, "prod", 80, 24, engine.ShellSink{}); !errors.Is(err, engine.ErrShellsOff) {
		t.Fatalf("shell with shells off: %v", err)
	}
	h.approve(1)
	if err := h.eng.SetShells(ctx, "prod", true); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var out []byte
	exit := make(chan int, 1)
	sink := engine.ShellSink{
		Output: func(p []byte) { mu.Lock(); out = append(out, p...); mu.Unlock() },
		Exit:   func(code int) { exit <- code },
	}
	sh, err := h.eng.OpenShell(ctx, "prod", 100, 30, sink)
	if err != nil {
		t.Fatal(err)
	}
	has := func(s string) func() bool {
		return func() bool { mu.Lock(); defer mu.Unlock(); return strings.Contains(string(out), s) }
	}
	waitUntil(t, has("prod$ "))
	if err := sh.Write([]byte("echo hello\r")); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, has("\r\necho hello\r\n"))
	if err := sh.Resize(120, 40); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, has("resized 120x40"))
	if err := sh.Write([]byte("exit\r")); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-exit:
		if code != 0 {
			t.Fatalf("exit code %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shell did not exit")
	}
	if n := len(h.eng.Shells("prod")); n != 0 {
		t.Fatalf("%d shells left after exit", n)
	}

	// Lock closes an open shell.
	exit2 := make(chan int, 1)
	sh2, err := h.eng.OpenShell(ctx, "prod", 80, 24, engine.ShellSink{Exit: func(c int) { exit2 <- c }})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sh2.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("lock did not close the shell")
	}
	if code := <-exit2; code != -1 {
		t.Fatalf("closed shell exit code %d, want -1", code)
	}
	if _, err := h.eng.OpenShell(ctx, "prod", 80, 24, engine.ShellSink{}); err == nil {
		t.Fatal("shell opened in a locked vault")
	}

	// Turning shells off closes them and refuses new ones.
	h.approve(1)
	if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}
	sh3, err := h.eng.OpenShell(ctx, "prod", 80, 24, engine.ShellSink{})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.eng.SetShells(ctx, "prod", false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sh3.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("turning shells off did not close the shell")
	}
	if _, err := h.eng.OpenShell(ctx, "prod", 80, 24, engine.ShellSink{}); !errors.Is(err, engine.ErrShellsOff) {
		t.Fatalf("after off: %v", err)
	}
	log, err := h.eng.Audit("prod", audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if !hasKind(log, "shell.opened") || !hasKind(log, "shell.closed") || !hasKind(log, "vault.shells") {
		t.Fatal("shell open, close or switch is missing from the audit log")
	}
}

// A token prompt nobody answers closes after SecretPromptLimit and ends
// like a cancel: nothing reaches the daemon.
func TestAskSecretTimesOut(t *testing.T) {
	old := engine.SecretPromptLimit
	engine.SecretPromptLimit = 300 * time.Millisecond
	defer func() { engine.SecretPromptLimit = old }()
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	if err := h.prompt.Script(promptfake.Answer{Wait: true}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	view, err := h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "ask-secret"})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("prompt stayed open %s", d)
	}
	if strings.Contains(string(view), "delivered") {
		t.Fatalf("timed-out prompt delivered a secret: %s", view)
	}
	if _, err := os.Stat(h.secretOut); err == nil {
		t.Fatal("daemon received a secret from a timed-out prompt")
	}
}
