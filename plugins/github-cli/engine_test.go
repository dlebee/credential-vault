//go:build fakes

package githubcli_test

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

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

type bioBridge struct{ a biometric.Approver }

func (b bioBridge) Approve(ctx context.Context, req sealer.Request) (sealer.Result, error) {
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

func TestEngineGitHubCLIFlow(t *testing.T) {
	requireWasip1(t)
	_ = os.RemoveAll("/tmp/cv-github-cli-prod")
	t.Cleanup(func() {
		if _, err := os.Lstat("/tmp/cv-github-cli-prod"); err == nil {
			t.Errorf("left /tmp/cv-github-cli-prod behind")
		}
		if _, err := os.Lstat("/tmp/gh-standin"); err == nil {
			t.Errorf("left /tmp/gh-standin behind")
		}
	})
	rootDir := moduleRoot(t)

	dist := filepath.Join(rootDir, "dist")
	cmd := exec.Command("make", "dist")
	cmd.Dir = rootDir
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("make dist: %v\n%s", err, b)
	}

	cliBin := filepath.Join(t.TempDir(), "cli")
	build := exec.Command("go", "build", "-trimpath", "-o", cliBin, "./cli")
	build.Dir = rootDir
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build cli: %v\n%s", err, b)
	}

	standDir := t.TempDir()
	standin := filepath.Join(standDir, "gh")
	sb := exec.Command("go", "build", "-trimpath", "-o", standin, "./standin")
	sb.Dir = rootDir
	if b, err := sb.CombinedOutput(); err != nil {
		t.Fatalf("build standin: %v\n%s", err, b)
	}
	t.Setenv("PATH", standDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	ghTools, err := toolfake.NewGitHub(toolfake.GitHubConfig{
		Owner: "cli",
		Repo:  "cli",
		Releases: []toolfake.GitRelease{{
			Tag: "v2.108.0",
			Assets: []toolfake.GitAsset{
				{Name: "gh_2.108.0_linux_arm64.tar.gz", Body: []byte("gh-standin-arm64")},
				{Name: "gh_2.108.0_linux_amd64.tar.gz", Body: []byte("gh-standin-amd64")},
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ghTools.Close)

	root, err := os.MkdirTemp("/tmp", "cvgh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })

	bio := biofake.New()
	enc := sealfake.New(bioBridge{a: bio})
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

	if err := hyper.SetGuest(func(g vmfake.GuestEnv) {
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
	}); err != nil {
		t.Fatal(err)
	}

	eng, err := engine.New(engine.Config{
		Root:       root,
		Approver:   bio,
		Sealer:     enc,
		Hypervisor: hyper,
		Prompt:     promptfake.New(),
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, ok := egress.DialHost(ctx)
			if !ok {
				return nil, fmt.Errorf("missing dial host for %s", address)
			}
			return inet.DialContext(ctx, network, net.JoinHostPort(host, "443"))
		},
		Resolver: pubDNS{},
		Arch:     runtime.GOARCH,
		Sources: &toolsrc.Resolver{
			GitHubAPI: ghTools.URL,
			Client:    ghTools.Client(),
		},
		DaemonFile: func(plugin, daemonName, installed string) (string, error) {
			if plugin == "github-cli" && daemonName == "cli" {
				return cliBin, nil
			}
			return installed, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })

	approve := func(n int) {
		t.Helper()
		seq := make([]biometric.Result, n)
		for i := range seq {
			seq[i] = biometric.Approved
		}
		if err := bio.Script(seq...); err != nil {
			t.Fatal(err)
		}
	}
	approve(1)
	if err := eng.Setup(context.Background()); err != nil {
		t.Fatal(err)
	}
	approve(1)
	if _, err := eng.CreateVault(context.Background(), "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	approve(1)
	if err := eng.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}

	src := installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/github-cli"},
		Folder: &releases.LocalFolder{Dir: dist},
	}
	plan, err := eng.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	approve(1)
	if err := eng.Install(context.Background(), plan, installer.Choices{}, "Add GitHub CLI to vault prod."); err != nil {
		t.Fatal(err)
	}

	view, err := eng.PluginView(context.Background(), "prod", "github-cli")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), "Not signed in") {
		t.Fatalf("signed-out view %s", view)
	}

	view, err = eng.PluginEvent(context.Background(), "prod", "github-cli", protocol.UIParams{Kind: protocol.UIClick, ID: "github-sign-in"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(view), inetfake.GitHubUserCode) {
		t.Fatalf("device code view %s", view)
	}
	if strings.Contains(string(view), inetfake.DefaultGitHubToken) {
		t.Fatal("token leaked into device-code view")
	}

	if err := inet.ApproveGitHub(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		view, err = eng.PluginEvent(context.Background(), "prod", "github-cli", protocol.UIParams{Kind: protocol.UIClick, ID: "github-refresh"})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(view), "Signed in to GitHub") {
			if strings.Contains(string(view), inetfake.DefaultGitHubToken) {
				t.Fatal("token leaked into signed-in view")
			}
			if err := eng.Lock("prod"); err != nil {
				t.Fatal(err)
			}
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("sign-in did not complete: %s", view)
}
