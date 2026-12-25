//go:build fakes

package cloudflare_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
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
	"github.com/dlebee/credential-vault/core/wasmhost"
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
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/cloudflare"},
		Folder: &releases.LocalFolder{Dir: h.dist},
	}, "prod", nil)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	h.approve(1)
	if err := h.eng.Install(ctx, plan, installer.Choices{}, "Add Cloudflare to vault prod."); err != nil {
		t.Fatalf("install: %v", err)
	}
	event := func(ev protocol.UIParams) string {
		t.Helper()
		v, err := h.eng.PluginEvent(ctx, "prod", "cloudflare", ev)
		if err != nil {
			t.Fatal(err)
		}
		assertNoSecret(t, h, v)
		return string(v)
	}
	view := func() string {
		t.Helper()
		v, err := h.eng.PluginView(ctx, "prod", "cloudflare")
		if err != nil {
			t.Fatal(err)
		}
		assertNoSecret(t, h, v)
		return string(v)
	}
	click := func(id string) string { return event(protocol.UIParams{Kind: protocol.UIClick, ID: id}) }
	toggle := func(on bool) string {
		return event(protocol.UIParams{Kind: protocol.UIToggle, ID: "cloudflare-wrangler", On: &on})
	}
	signIn := func(token, want string) {
		t.Helper()
		if err := h.prompt.Script(promptfake.Answer{Value: []byte(token)}); err != nil {
			t.Fatal(err)
		}
		click("cloudflare-sign-in")
		waitUntil(t, func() bool { return strings.Contains(view(), want) })
	}

	if v := view(); !strings.Contains(v, "Not signed in to Cloudflare") {
		t.Fatalf("signed-out view %s", v)
	}
	signIn("a-token-cloudflare-does-not-know", "Cloudflare rejected the token")
	signIn(inetfake.CloudflareAccountToken, "Signed in to Lab")
	signIn(engineToken, "Signed in to Lab")
	if v := view(); !strings.Contains(v, "2 Jan 2030") || strings.Contains(v, `"level":"error"`) || !strings.Contains(v, "wrangler in Terminal") {
		t.Fatalf("signed-in view %s", v)
	}
	if r := h.prompt.Requests()[0]; r.Label != "API token" || !strings.Contains(r.Reason, "Cloudflare") {
		t.Fatalf("prompt %+v", r)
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
		if out, err := wrangler("whoami"); err != nil || !strings.Contains(out, inetfake.CloudflareAccountID) {
			t.Fatalf("wrangler whoami: %v\n%s", err, out)
		}
		// Uploads a file too, with the upload's own token.
		if out, err := wrangler("deploy"); err != nil || !strings.Contains(out, "Uploaded lab") {
			t.Fatalf("wrangler deploy: %v\n%s", err, out)
		}
	}
	if v := click("cloudflare-sign-out"); !strings.Contains(v, "Not signed in to Cloudflare") {
		t.Fatalf("signed out: %s", v)
	}
	if got := call(); !strings.Contains(got, "not signed in to Cloudflare in vault prod") {
		t.Fatalf("signed out, through the vault: %s", got)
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

	// Removing the plugin takes the switch with it.
	h.approve(1)
	if err := h.eng.Remove(ctx, "prod", "cloudflare", "Remove Cloudflare."); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(home, ".zshrc"), filepath.Join(h.root, "wrangler")} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s is still there", p)
		}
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

// The page for a new token is one the throwaway browser opens.
func TestTokenPage(t *testing.T) {
	requireWasip1(t)
	var asked struct {
		URL string `json:"url"`
	}
	host := func(_ context.Context, raw json.RawMessage) (json.RawMessage, error) {
		msg, err := protocol.Decode(raw)
		if err != nil || msg.Kind() != protocol.KindRequest {
			return nil, err
		}
		req, err := msg.Request()
		if err != nil {
			return nil, err
		}
		result := `{}`
		if req.Method == "askSecret" {
			_ = json.Unmarshal(req.Params, &asked)
			result = `{"result":"cancelled"}`
		}
		resp, err := protocol.NewResult(req.ID, json.RawMessage(result))
		if err != nil {
			return nil, err
		}
		return json.Marshal(resp)
	}
	dist := t.TempDir()
	runMakeDist(t, pluginRoot(t), dist)
	wasm, err := os.ReadFile(filepath.Join(dist, "plugin.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := wasmhost.Load(context.Background(), wasm, wasmhost.Limits{Host: host})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ev, _ := json.Marshal(protocol.UIParams{Kind: protocol.UIClick, ID: "cloudflare-sign-in"})
	if _, err := p.Call(context.Background(), protocol.MethodUI, ev); err != nil {
		t.Fatal(err)
	}
	if err := (loginbox.Request{URL: asked.URL}).Validate(); err != nil {
		t.Fatalf("%v: %s (%d)", err, asked.URL, len(asked.URL))
	}
	u, err := url.Parse(asked.URL)
	if err != nil || u.Host != "dash.cloudflare.com" {
		t.Fatalf("%v %s", err, asked.URL)
	}
	var keys []struct{ Key, Type string }
	if err := json.Unmarshal([]byte(u.Query().Get("permissionGroupKeys")), &keys); err != nil || len(keys) != 5 {
		t.Fatalf("%v %+v", err, keys)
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

	h := &engineHarness{t: t, root: root, bio: bio, prompt: pr, hyper: hyper, inet: inet, dist: dist, daemon: daemon}
	if err := hyper.SetGuest(h.guest); err != nil {
		t.Fatal(err)
	}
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
			if plugin == "cloudflare" && daemonName == "cli" {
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
		DataDir:    filepath.Join(dir, "data"),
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
