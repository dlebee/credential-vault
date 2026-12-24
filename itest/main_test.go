//go:build fakes

package itest

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/fakes/testhome"
)

var (
	buildOnce sync.Once
	buildErr  error
	buildRoot string

	pluginDist  = map[string]string{}
	daemonBin   = map[string]string{}
	standinDir  string
	toolGitHub  string
	kubeBase    string
	pypiBase    string
	toolServers []func()
)

// buildPluginDists and buildHostDaemons are on for the normal suite. The
// release-install tier (tag ghrelease) turns them off: it installs the
// published release files and must not build the plugins under test.
var (
	buildPluginDists = true
	buildHostDaemons = true
)

var pluginIDs = []string{
	"hello", "kubernetes", "azure-cli", "github-cli", "git", "digitalocean", "linode",
}

func TestMain(m *testing.M) {
	removeHome, err := testhome.Use() // never the real ~/.zshrc, ~/.gitconfig or ~/.kube
	if err != nil {
		fmt.Fprintln(os.Stderr, "itest:", err)
		os.Exit(1)
	}
	before := runtime.NumGoroutine()
	code := m.Run()
	removeHome()
	stopToolServers()
	if buildRoot != "" {
		_ = os.RemoveAll(buildRoot)
	}
	_ = os.RemoveAll(filepath.Join(os.TempDir(), "cv-itest-azure"))
	_ = os.RemoveAll(filepath.Join(os.TempDir(), "azure-config"))
	_ = os.RemoveAll(filepath.Join(os.TempDir(), "run", "azure-cli"))
	_ = os.RemoveAll(filepath.Join(os.TempDir(), "azure-cli"))
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+12 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if leaked := runtime.NumGoroutine() - before; leaked > 12 {
		fmt.Fprintf(os.Stderr, "itest: possible goroutine leak: before %d after %d\n", before, runtime.NumGoroutine())
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

func requireBuild(t *testing.T) {
	t.Helper()
	buildOnce.Do(buildAll)
	if buildErr != nil {
		t.Fatal(buildErr)
	}
}

func buildAll() {
	out, err := exec.Command("go", "tool", "dist", "list").Output()
	if err != nil {
		buildErr = fmt.Errorf("GOOS=wasip1 GOARCH=wasm builds are unavailable: go tool dist list: %v", err)
		return
	}
	if !strings.Contains(string(out), "wasip1/wasm") {
		buildErr = fmt.Errorf("GOOS=wasip1 GOARCH=wasm builds are unavailable: this toolchain does not list wasip1/wasm")
		return
	}
	root, err := os.MkdirTemp("", "cv-itest-build")
	if err != nil {
		buildErr = err
		return
	}
	buildRoot = root
	repo := repoRootMain()
	for _, id := range pluginIDs {
		if !buildPluginDists {
			break
		}
		dist := filepath.Join(root, id)
		cmd := exec.Command("make", "-C", filepath.Join(repo, "plugins", id), "DIST="+dist)
		if b, err := cmd.CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("make -C plugins/%s DIST=...: %v\n%s", id, err, b)
			return
		}
		pluginDist[id] = dist
	}
	if buildHostDaemons {
		if err := buildDaemons(repo, root); err != nil {
			buildErr = err
			return
		}
	}
	if err := buildStandins(repo, root); err != nil {
		buildErr = err
		return
	}
	if err := startToolServers(); err != nil {
		buildErr = err
	}
}

func buildDaemons(repo, root string) error {
	type spec struct {
		key, dir, pkg string
		fakes         bool
	}
	specs := []spec{
		{"hello/hellod", "plugins/hello", "./hellod", true},
		{"kubernetes/kubed", "plugins/kubernetes", "./kubed", false},
		{"azure-cli/cli", "plugins/azure-cli", "./cli", false},
		{"github-cli/cli", "plugins/github-cli", "./cli", false},
		{"git/proxy", "plugins/git", "./proxy", true},
		{"git/agent", "plugins/git", "./agent", true},
		{"digitalocean/cli", "plugins/digitalocean", "./cli", true},
		{"linode/cli", "plugins/linode", "./cli", true},
	}
	for _, s := range specs {
		out := filepath.Join(root, "bin", strings.ReplaceAll(s.key, "/", "-"))
		if err := os.MkdirAll(filepath.Dir(out), 0o700); err != nil {
			return err
		}
		args := []string{"build", "-trimpath", "-o", out}
		if s.fakes {
			args = append(args, "-tags", "fakes")
		}
		args = append(args, s.pkg)
		cmd := exec.Command("go", args...)
		cmd.Dir = filepath.Join(repo, s.dir)
		if b, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("build %s: %v\n%s", s.key, err, b)
		}
		daemonBin[s.key] = out
	}
	return nil
}

func buildStandins(repo, root string) error {
	standinDir = filepath.Join(root, "standin")
	if err := os.MkdirAll(standinDir, 0o700); err != nil {
		return err
	}
	az := filepath.Join(standinDir, "az")
	cmd := exec.Command("go", "build", "-trimpath", "-tags", "fakes", "-o", az, "./standin/az")
	cmd.Dir = filepath.Join(repo, "itest")
	if b, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("build az stand-in: %v\n%s", err, b)
	}
	kube := filepath.Join(standinDir, "kubectl")
	if err := os.WriteFile(kube, []byte("#!/bin/sh\necho '{\"clientVersion\":{\"gitVersion\":\"v1.39.2\"}}'\n"), 0o755); err != nil {
		return err
	}
	kubelogin := filepath.Join(standinDir, "kubelogin")
	if err := os.WriteFile(kubelogin, []byte("#!/bin/sh\necho kubelogin version 0.2.22\n"), 0o755); err != nil {
		return err
	}
	builds := []struct {
		name, dir, pkg string
		tags           string
	}{
		{"doctl-bin", filepath.Join(repo, "plugins", "digitalocean", "doctlstandin"), ".", ""},
		{"linode-cli-bin", filepath.Join(repo, "plugins", "linode", "testdata", "standin"), ".", ""},
		{"doctl", filepath.Join(repo, "itest"), "./standin/doctl", "fakes"},
		{"linode-cli", filepath.Join(repo, "itest"), "./standin/linode", "fakes"},
		{"gh", filepath.Join(repo, "plugins", "github-cli"), "./standin", ""},
	}
	for _, b := range builds {
		out := filepath.Join(standinDir, b.name)
		args := []string{"build", "-trimpath", "-o", out}
		if b.tags != "" {
			args = append(args, "-tags", b.tags)
		}
		args = append(args, b.pkg)
		cmd := exec.Command("go", args...)
		cmd.Dir = b.dir
		if body, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("build %s stand-in: %v\n%s", b.name, err, body)
		}
	}
	path := standinDir + string(os.PathListSeparator) + os.Getenv("PATH")
	return os.Setenv("PATH", path)
}

func repoRootMain() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "."
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), ".."))
}

func stopToolServers() {
	for _, stop := range toolServers {
		stop()
	}
	toolServers = nil
}
