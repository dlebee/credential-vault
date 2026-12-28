//go:build fakes

package linode_test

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
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/egress"
	"github.com/dlebee/credential-vault/core/engine"
	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	toolfake "github.com/dlebee/credential-vault/core/fakes/toolsrc"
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

type harness struct {
	t      *testing.T
	root   string
	eng    *engine.Engine
	bio    *biofake.Approver
	prompt *promptfake.Prompter
	inet   *inetfake.Internet
	dist   string
	// disk, when set, is the vault's disk: one folder kept between boots.
	disk string
}

var (
	buildOnce sync.Once
	distDir   string
	cliBin    string
	standin   string
	buildErr  error
)

func TestEngineLinodeFlow(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installLinode(h.dist); err != nil {
		t.Fatal(err)
	}

	view, err := h.eng.PluginView(context.Background(), "prod", "linode")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "Not signed in to Linode in this vault") {
		t.Fatalf("signed-out view %s", view)
	}
	assertNoToken(t, string(view), h)

	if err := h.prompt.Script(promptfake.Answer{Value: []byte(inetfake.DefaultLinodeToken)}); err != nil {
		t.Fatal(err)
	}
	view, err = h.eng.PluginEvent(context.Background(), "prod", "linode", protocol.UIParams{Kind: protocol.UIClick, ID: "linode-signin"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "Signed in as "+inetfake.LinodeAccountEmail) {
		t.Fatalf("signed-in view %s", view)
	}
	if !strings.Contains(string(view), inetfake.LinodeClusterName) {
		t.Fatalf("cluster missing %s", view)
	}
	assertNoToken(t, string(view), h)

	view, err = h.eng.PluginEvent(context.Background(), "prod", "linode", protocol.UIParams{Kind: protocol.UIClick, ID: "linode-refresh"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "Signed in as "+inetfake.LinodeAccountEmail) {
		t.Fatalf("refresh view %s", view)
	}
	assertNoToken(t, string(view), h)

	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	entries, err := h.eng.Audit("prod", audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		blob, _ := json.Marshal(e)
		if strings.Contains(string(blob), inetfake.DefaultLinodeToken) {
			t.Fatalf("token in audit %+v", e)
		}
	}
	if !hasKind(entries, "askSecret.delivered") {
		t.Fatal("missing askSecret.delivered")
	}
}

func assertNoToken(t *testing.T, view string, h *harness) {
	t.Helper()
	if strings.Contains(view, inetfake.DefaultLinodeToken) {
		t.Fatal("token leaked into the plugin view")
	}
	for _, line := range h.eng.Logs() {
		if strings.Contains(line.Message, inetfake.DefaultLinodeToken) {
			t.Fatalf("token in log %q", line.Message)
		}
	}
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dist, daemon, cli := requireBuild(t)
	root, err := os.MkdirTemp("/tmp", "cvl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	standinDir := filepath.Dir(cli)
	t.Setenv("PATH", standinDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("CV_LINODE_STANDIN_NET", "1")
	t.Setenv("CV_LINODE_CLI", cli)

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

	py, err := toolfake.NewPyPI("linode-cli", []toolfake.PyDist{{
		Version:  "5.71.0",
		Filename: "linode_cli-5.71.0-py3-none-any.whl",
		Body:     []byte("linode-cli-wheel"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(py.Close)

	h := &harness{t: t, root: root, bio: bio, prompt: pr, inet: inet, dist: dist}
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
		Sources:     &toolsrc.Resolver{PyPIBase: py.URL},
		DaemonFile: func(plugin, daemonName, installed string) (string, error) {
			if plugin == "linode" && daemonName == "cli" {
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

func (h *harness) dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, ok := egress.DialHost(ctx)
	if !ok {
		return nil, fmt.Errorf("missing dial host for %s", address)
	}
	return h.inet.DialContext(ctx, network, net.JoinHostPort(host, "443"))
}

func (h *harness) guest(g vmfake.GuestEnv) {
	dir, err := os.MkdirTemp("", "cvlg")
	if err != nil {
		return
	}
	defer os.RemoveAll(dir)
	disk := h.disk
	if disk == "" {
		disk = filepath.Join(dir, "run")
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

func (h *harness) createAndUnlock() {
	h.t.Helper()
	h.approve(1)
	if err := h.eng.Setup(context.Background()); err != nil {
		h.t.Fatal(err)
	}
	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		h.t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) installLinode(dir string) error {
	h.t.Helper()
	src := installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/linode"},
		Folder: &releases.LocalFolder{Dir: dir},
	}
	plan, err := h.eng.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		return err
	}
	h.approve(1)
	return h.eng.Install(context.Background(), plan, installer.Choices{}, "Add Linode to vault prod.")
}

func hasKind(entries []audit.Entry, kind string) bool {
	for _, e := range entries {
		if e.Kind == kind {
			return true
		}
	}
	return false
}

func requireBuild(t *testing.T) (dist, daemon, cli string) {
	t.Helper()
	buildOnce.Do(func() {
		out, err := exec.Command("go", "tool", "dist", "list").Output()
		if err != nil {
			buildErr = fmt.Errorf("GOOS=wasip1 GOARCH=wasm builds are unavailable: go tool dist list: %v", err)
			return
		}
		if !strings.Contains(string(out), "wasip1/wasm") {
			buildErr = fmt.Errorf("GOOS=wasip1 GOARCH=wasm builds are unavailable: this toolchain does not list wasip1/wasm")
			return
		}
		root := moduleRoot(t)
		distDir = filepath.Join(root, "dist")
		cmd := exec.Command("make", "dist")
		cmd.Dir = root
		if b, err := cmd.CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("make dist: %v\n%s", err, b)
			return
		}
		dir, err := os.MkdirTemp("", "cv-linode")
		if err != nil {
			buildErr = err
			return
		}
		cliBin = filepath.Join(dir, "cli")
		build := exec.Command("go", "build", "-tags", "fakes", "-o", cliBin, "./cli")
		build.Dir = root
		if b, err := build.CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("build cli: %v\n%s", err, b)
			return
		}
		standin = filepath.Join(dir, "linode-cli")
		sb := exec.Command("go", "build", "-trimpath", "-o", standin, ".")
		sb.Dir = filepath.Join(root, "testdata", "standin")
		if b, err := sb.CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("build standin: %v\n%s", err, b)
		}
	})
	if buildErr != nil {
		t.Skip(buildErr.Error())
	}
	return distDir, cliBin, standin
}
