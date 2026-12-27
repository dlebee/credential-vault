//go:build fakes

package digitalocean_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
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
	toolsrcfake "github.com/dlebee/credential-vault/core/fakes/toolsrc"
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

const engineToken = "do-lab"

func TestEngineDigitalOceanFlow(t *testing.T) {
	requireWasip1(t)
	h := newEngineHarness(t)

	h.approve(1)
	if err := h.eng.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}

	src := installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/digitalocean"},
		Folder: &releases.LocalFolder{Dir: h.dist},
	}
	plan, err := h.eng.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	h.approve(1)
	if err := h.eng.Install(context.Background(), plan, installer.Choices{}, "Add DigitalOcean to vault prod."); err != nil {
		t.Fatalf("install: %v", err)
	}

	view, err := h.eng.PluginView(context.Background(), "prod", "digitalocean")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "Not signed in to DigitalOcean") {
		t.Fatalf("signed-out view %s", view)
	}
	assertNoSecret(t, h, view)

	if err := h.prompt.Script(promptfake.Answer{Value: []byte(engineToken)}); err != nil {
		t.Fatal(err)
	}
	view, err = h.eng.PluginEvent(context.Background(), "prod", "digitalocean", protocol.UIParams{Kind: protocol.UIClick, ID: "do-sign-in"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(view), "plugin view failed") {
		t.Fatalf("sign-in view %s", view)
	}
	if !strings.Contains(string(view), "Signing in to DigitalOcean") && !strings.Contains(string(view), "lab@example.com") {
		t.Fatalf("sign-in view %s", view)
	}
	assertNoSecret(t, h, view)
	waitUntil(t, func() bool {
		v, err := h.eng.PluginView(context.Background(), "prod", "digitalocean")
		if err != nil {
			return false
		}
		view = v
		return strings.Contains(string(v), "lab@example.com") && strings.Contains(string(v), "doks-lab")
	})
	if strings.Contains(string(view), `"level":"error"`) {
		t.Fatalf("signed-in view %s", view)
	}
	assertNoSecret(t, h, view)

	reqs := h.prompt.Requests()
	if len(reqs) != 1 || reqs[0].Label != "API token" || !strings.Contains(reqs[0].Reason, "DigitalOcean") {
		t.Fatalf("prompt %+v", reqs)
	}

	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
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
	// disk, when set, is the vault's disk: one folder kept between boots.
	disk string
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

	standinDir := t.TempDir()
	standin := filepath.Join(standinDir, "doctl")
	sb := exec.Command("go", "build", "-trimpath", "-o", standin, ".")
	sb.Dir = filepath.Join(rootDir, "doctlstandin")
	if b, err := sb.CombinedOutput(); err != nil {
		t.Fatalf("build stand-in: %v\n%s", err, b)
	}
	t.Setenv("PATH", standinDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CV_DOCTL_CANNED", "")

	arch := runtime.GOARCH
	asset := fmt.Sprintf("doctl_2.62.0_linux_%s.tar.gz", arch)
	gh, err := toolsrcfake.NewGitHub(toolsrcfake.GitHubConfig{
		Owner: "digitalocean",
		Repo:  "doctl",
		Releases: []toolsrcfake.GitRelease{{
			Tag: "v2.62.0",
			Assets: []toolsrcfake.GitAsset{
				{Name: "doctl_2.62.0_linux_arm64.tar.gz", Body: []byte("doctl-arm64")},
				{Name: "doctl_2.62.0_linux_amd64.tar.gz", Body: []byte("doctl-amd64")},
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gh.Close)
	_ = asset

	root, err := os.MkdirTemp("/tmp", "cvdo")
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
		Arch:        arch,
		Sources:     &toolsrc.Resolver{GitHubAPI: gh.URL},
		DaemonFile: func(plugin, daemonName, installed string) (string, error) {
			if plugin == "digitalocean" && daemonName == "cli" {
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
	disk := h.disk
	if disk == "" {
		disk = dir
	}
	sup, err := supervisor.New(supervisor.Config{
		Vault:      g.Vault(),
		Dir:        filepath.Join(dir, "run"),
		DataDir:    filepath.Join(disk, "data"),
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
	t.Fatal("timed out waiting for the DigitalOcean view")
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
