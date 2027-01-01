//go:build fakes

package wrangler_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/egress"
	"github.com/dlebee/credential-vault/core/engine"
	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	vmfake "github.com/dlebee/credential-vault/core/fakes/vm"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/loginbox"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/guest/supervisor"
	"github.com/dlebee/credential-vault/spec/protocol"
)

const engineToken = inetfake.DefaultCloudflareToken

func TestEngineFlow(t *testing.T) {
	requireWasip1(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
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
	h.approve(1)
	if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}
	plan, err := h.eng.Plan(ctx, installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/wrangler"},
		Folder: &releases.LocalFolder{Dir: h.dist},
	}, "prod", nil)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	h.approve(1)
	if err := h.eng.Install(ctx, plan, installer.Choices{}, "Add Wrangler to vault prod."); err != nil {
		t.Fatalf("install: %v", err)
	}
	event := func(ev protocol.UIParams) string {
		t.Helper()
		v, err := h.eng.PluginEvent(ctx, "prod", "wrangler", ev)
		if err != nil {
			t.Fatal(err)
		}
		assertNoSecret(t, h, v)
		return string(v)
	}
	view := func() string {
		t.Helper()
		v, err := h.eng.PluginView(ctx, "prod", "wrangler")
		if err != nil {
			t.Fatal(err)
		}
		assertNoSecret(t, h, v)
		return string(v)
	}
	click := func(id string) string { return event(protocol.UIParams{Kind: protocol.UIClick, ID: id}) }
	toggle := func(on bool) string {
		return event(protocol.UIParams{Kind: protocol.UIToggle, ID: "wrangler-terminal", On: &on})
	}
	if v := view(); !strings.Contains(v, "wrangler is not signed in") {
		t.Fatalf("signed-out view %s", v)
	}
	if v := click("wrangler-sign-in"); !strings.Contains(v, `"code":"`+inetfake.CloudflareUserCode+`"`) || !strings.Contains(v, inetfake.CloudflareVerificationURL) {
		t.Fatalf("code view %s", v)
	}
	// The throwaway browser takes the page and the code.
	if err := (loginbox.Request{URL: inetfake.CloudflareVerificationURL + "?user_code=" + inetfake.CloudflareUserCode, Code: inetfake.CloudflareUserCode}).Validate(); err != nil {
		t.Fatal(err)
	}
	if v := click("wrangler-cancel"); !strings.Contains(v, "wrangler is not signed in") {
		t.Fatalf("cancelled view %s", v)
	}
	click("wrangler-sign-in")
	if err := h.inet.ApproveCloudflare(); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return strings.Contains(view(), "Signed in to Cloudflare") })
	if v := view(); !strings.Contains(v, inetfake.CloudflareEmail) || !strings.Contains(v, "Lab") || strings.Contains(v, `"level":"error"`) || !strings.Contains(v, "wrangler in Terminal") {
		t.Fatalf("signed-in view %s", v)
	}

	h.approve(1)
	if v := toggle(true); !strings.Contains(v, `"value":true`) {
		t.Fatalf("switched on: %s", v)
	}
	raw, err := os.ReadFile(filepath.Join(h.root, "wrangler", "env.sh"))
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`(?s)BASE_URL='(http://127[^']+)'.*TOKEN='(cv-vault-[0-9a-f]{64})'`).FindStringSubmatch(string(raw))
	if found == nil {
		t.Fatalf("env.sh:\n%s", raw)
	}
	call := func() string {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, found[1]+"/accounts", nil)
		req.Header.Set("Authorization", "Bearer "+found[2])
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if got := call(); !strings.Contains(got, inetfake.CloudflareAccountID) {
		t.Fatalf("through the vault: %s", got)
	}
	wrangler := realWrangler(t, found[1], found[2])
	if wrangler != nil {
		if out, err := wrangler("whoami"); err != nil || !strings.Contains(out, inetfake.CloudflareAccountID) || !strings.Contains(out, inetfake.CloudflareEmail) {
			t.Fatalf("wrangler whoami: %v\n%s", err, out)
		}
		// Uploads a file too, with the upload's own token.
		if out, err := wrangler("deploy"); err != nil || !strings.Contains(out, "Uploaded lab") {
			t.Fatalf("wrangler deploy: %v\n%s", err, out)
		}
	}
	// Signing out ends the placeholder, so it switches wrangler off as well.
	if v := click("wrangler-sign-out"); !strings.Contains(v, "wrangler is not signed in") || strings.Contains(v, `"level":"error"`) {
		t.Fatalf("signed out: %s", v)
	}
	if got := call(); !strings.Contains(got, "wrangler in Terminal is switched off") {
		t.Fatalf("signed out, through the vault: %s", got)
	}
	if _, err := os.Lstat(filepath.Join(home, ".zshrc")); err == nil {
		t.Fatal("signing out left the switch on")
	}
	// On again, without a sign-in, and locked.
	h.approve(1)
	if v := toggle(true); strings.Contains(v, `"level":"error"`) {
		t.Fatalf("switched on again: %s", v)
	}
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	if got := call(); !strings.Contains(got, `"errors":[{`) || !strings.Contains(got, "vault prod is locked") {
		t.Fatalf("locked: %s", got)
	}
	if wrangler != nil {
		if out, err := wrangler("deploy"); err == nil || !strings.Contains(out, "vault prod is locked") {
			t.Fatalf("wrangler, locked: %v\n%s", err, out)
		}
	}
	h.approve(1)
	if err := h.eng.Unlock(ctx, "prod", "unlock prod again", 0); err != nil {
		t.Fatal(err)
	}

	// Removing the plugin takes the switch with it.
	h.approve(1)
	if err := h.eng.Remove(ctx, "prod", "wrangler", "Remove Wrangler."); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(home, ".zshrc"), filepath.Join(h.root, "wrangler")} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s is still there", p)
		}
	}
}

// Every vault that is on takes the same placeholder. One that is switched off
// takes it no longer, also at its own channel, and the others go on.
func TestOffVaultTakesNoPlaceholder(t *testing.T) {
	requireWasip1(t)
	t.Setenv("HOME", t.TempDir())
	h := newEngineHarness(t)
	ctx := context.Background()
	h.approve(1)
	if err := h.eng.Setup(ctx); err != nil {
		t.Fatal(err)
	}
	// on switches it on for a new vault and returns a call with what a
	// terminal gets from that vault's channel.
	on := func(vault string) func() string {
		t.Helper()
		h.approve(1)
		if _, err := h.eng.CreateVault(ctx, vault, vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
			t.Fatal(err)
		}
		h.approve(1)
		if err := h.eng.Unlock(ctx, vault, "unlock", 0); err != nil {
			t.Fatal(err)
		}
		plan, err := h.eng.Plan(ctx, installer.Source{
			Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/wrangler"},
			Folder: &releases.LocalFolder{Dir: h.dist},
		}, vault, nil)
		if err != nil {
			t.Fatal(err)
		}
		h.approve(1)
		if err := h.eng.Install(ctx, plan, installer.Choices{}, "Add Wrangler."); err != nil {
			t.Fatal(err)
		}
		yes := true
		h.approve(1)
		if v, err := h.eng.PluginEvent(ctx, vault, "wrangler", protocol.UIParams{Kind: protocol.UIToggle, ID: "wrangler-terminal", On: &yes}); err != nil || strings.Contains(string(v), `"level":"error"`) {
			t.Fatalf("switch on for %s: %v %s", vault, err, v)
		}
		raw, err := os.ReadFile(filepath.Join(h.root, "wrangler", "env.sh"))
		if err != nil {
			t.Fatal(err)
		}
		found := regexp.MustCompile(`(?s)BASE_URL='(http://127[^']+)'.*TOKEN='(cv-vault-[0-9a-f]{64})'`).FindStringSubmatch(string(raw))
		if found == nil {
			t.Fatalf("env.sh:\n%s", raw)
		}
		port, err := os.ReadFile(filepath.Join(h.root, "channels", vault, "wrangler", "api", "port"))
		if err != nil {
			t.Fatal(err)
		}
		return func() string {
			req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strings.TrimSpace(string(port))+"/client/v4/accounts", nil)
			req.Header.Set("Authorization", "Bearer "+found[2])
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			b, _ := io.ReadAll(resp.Body)
			return string(b)
		}
	}
	const off = "is switched off for vault"
	prod := on("prod")
	if got := prod(); strings.Contains(got, off) {
		t.Fatalf("prod, switched on: %s", got)
	}
	dev := on("dev")
	if got := prod(); strings.Contains(got, off) {
		t.Fatalf("prod, after dev was switched on: %s", got)
	}
	no := false
	if _, err := h.eng.PluginEvent(ctx, "prod", "wrangler", protocol.UIParams{Kind: protocol.UIToggle, ID: "wrangler-terminal", On: &no}); err != nil {
		t.Fatal(err)
	}
	if got := prod(); !strings.Contains(got, off) {
		t.Fatalf("prod, switched off: %s", got)
	}
	if got := dev(); strings.Contains(got, off) {
		t.Fatalf("dev, after prod was switched off: %s", got)
	}
}

// realWrangler runs the wrangler that CV_WRANGLER names, in a project of its
// own, with only the two settings. Without CV_WRANGLER it is nil.
func realWrangler(t *testing.T, base, token string) func(...string) (string, error) {
	t.Helper()
	bin := os.Getenv("CV_WRANGLER")
	if bin == "" {
		t.Log("CV_WRANGLER is not set: the real wrangler is not run")
		return nil
	}
	dir := t.TempDir()
	for name, body := range map[string]string{
		"w.js":           `export default { fetch() { return new Response("ok") } }`,
		"public/a.txt":   "hello",
		"wrangler.jsonc": `{"name":"lab","main":"w.js","compatibility_date":"2026-12-01","assets":{"directory":"public"}}`,
	} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		c := exec.CommandContext(ctx, bin, args...)
		c.Dir = dir
		c.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "XDG_CONFIG_HOME=" + dir, "CI=1", "NO_COLOR=1",
			"WRANGLER_SEND_METRICS=false", "CLOUDFLARE_API_BASE_URL=" + base, "CLOUDFLARE_API_TOKEN=" + token}
		out, err := c.CombinedOutput()
		return string(out), err
	}
}

type engineHarness struct {
	t      *testing.T
	root   string
	eng    *engine.Engine
	bio    *biofake.Approver
	prompt *promptfake.Prompter
	hyper  *vmfake.Hypervisor
	inet   *inetfake.Internet
	dist   string
	daemon string
	start  func() // the app starting: a new engine on the same folder
	disks  string // each vault's disk outlives a lock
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

	daemon := filepath.Join(t.TempDir(), "cli")
	build := exec.Command("go", "build", "-trimpath", "-tags", "fakes", "-o", daemon, "./cli")
	build.Dir = rootDir
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build cli: %v\n%s", err, b)
	}

	root, err := os.MkdirTemp("/tmp", "cvcf")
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

	h := &engineHarness{t: t, root: root, bio: bio, prompt: pr, hyper: hyper, inet: inet, dist: dist, daemon: daemon, disks: t.TempDir()}
	if err := hyper.SetGuest(h.guest); err != nil {
		t.Fatal(err)
	}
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
			Sources:     &toolsrc.Resolver{GitHubAPI: "http://127.0.0.1:1"}, // no tools, no downloads
			DaemonFile: func(plugin, daemonName, installed string) (string, error) {
				if plugin == "wrangler" && daemonName == "cli" {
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

func (h *engineHarness) dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, ok := egress.DialHost(ctx)
	if !ok {
		return nil, fmt.Errorf("missing dial host for %s", address)
	}
	return h.inet.DialContext(ctx, network, net.JoinHostPort(host, "443"))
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
	t.Fatal("timed out waiting for the Cloudflare view")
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
	if strings.Contains(string(view), engineToken) {
		t.Fatal("token in view")
	}
	for _, line := range h.eng.Logs() {
		if strings.Contains(line.Message, engineToken) {
			t.Fatal("token in log")
		}
	}
	entries, err := h.eng.Audit("prod", audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		raw, _ := json.Marshal(e)
		if strings.Contains(string(raw), engineToken) {
			t.Fatalf("token in audit %s", raw)
		}
	}
}
