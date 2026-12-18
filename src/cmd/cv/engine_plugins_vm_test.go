//go:build darwin && integration

package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/src/core/keystore/fake"
	"github.com/dlebee/credential-vault/src/core/vault"
	"github.com/dlebee/credential-vault/src/platform"
)

// realEngine starts the engine with real vault VMs; only Touch ID is faked.
func realEngine(t *testing.T, prefix string) (*session, *fake.Store) {
	t.Helper()
	vaultImages(t)
	home, _ := os.MkdirTemp("/tmp", prefix) // short path: unix socket names are limited to 104 bytes
	t.Cleanup(func() { os.RemoveAll(home) })
	t.Setenv("CV_HOME", home)
	testAllowRun = true
	fs := &fake.Store{}
	vault.Use(fs)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	goEngine(t, inR, inW, outR, outW, platform.StartVault)
	s := &session{t: t, in: inW, out: bufio.NewScanner(outR)}
	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})
	return s, fs
}

// fakeTool builds a tiny linux/arm64 program that prints "fake gh <version>",
// or exits 1 when version is "broken", packed like gh's release archive.
func fakeTool(t *testing.T, version string) []byte {
	t.Helper()
	dir := t.TempDir()
	src := `package main
import ("fmt"; "os")
var version = "dev"
func main() { if version == "broken" { fmt.Println("broken build"); os.Exit(1) }; fmt.Println("fake gh", version) }
`
	os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o644)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fakegh\n"), 0o644)
	cmd := exec.Command("go", "build", "-ldflags", "-s -w -X main.version="+version, "-o", "gh", ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=arm64", "CGO_ENABLED=0", "GOFLAGS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fake tool: %v %s", err, out)
	}
	bin, _ := os.ReadFile(filepath.Join(dir, "gh"))
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	tw.WriteHeader(&tar.Header{Name: "gh_fake/bin/gh", Mode: 0o755, Size: int64(len(bin)), Typeflag: tar.TypeReg})
	tw.Write(bin)
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func ghPin(srv, version string, file []byte) map[string]pluginPin {
	return map[string]pluginPin{"github-cli": {Name: "GitHub CLI", Version: version, State: []string{".config/gh"}, Check: [][]string{{"gh", "--version"}},
		Artifacts: []artifact{{URL: srv + "/gh-" + version + ".tar.gz", SHA256: sum(file), Size: int64(len(file)), Kind: "tar.gz", Member: "gh_fake/bin/gh", Bin: "gh"}}}}
}

// Install, tamper, update with rollback, lock/unlock and remove, with a
// plugin served by a local test server on the Mac.
func TestPluginInstallInRealVault(t *testing.T) {
	s, _ := realEngine(t, "cvp")
	v1, v2bad, v3 := fakeTool(t, "1.0"), fakeTool(t, "broken"), fakeTool(t, "3.0")
	files := map[string][]byte{"/gh-1.0.tar.gz": v1, "/gh-2.0.tar.gz": v2bad, "/gh-3.0.tar.gz": v3}
	servePins(t, "shell") // the Shell (for the checks below) from the local cache
	srv := newFileServer(t, files)
	ghOnly := func(m map[string]pluginPin) {
		withPin(t, "github-cli", m["github-cli"])
	}
	ghOnly(ghPin(srv.URL, "1.0", v1))

	if r := s.do(request{Op: "create", Vault: "p"}); !r.OK {
		t.Fatal(r.Error)
	}
	if r := s.do(request{Op: "unlock", Vault: "p"}); !r.OK {
		t.Fatal(r.Error)
	}
	run := func(cmd string) (bool, string) {
		r := s.do(request{Op: "run", Vault: "p", Argv: []string{"sh", "-c", cmd}})
		return r.OK, strings.Join(s.lines, "\n")
	}
	if r := s.do(request{Op: "run", Vault: "p", Argv: []string{"gh", "--version"}}); r.OK {
		t.Fatalf("an empty vault has gh: %q", s.lines)
	}
	addPlugins(t, s, "p", "shell")

	// Add: downloaded on the Mac, streamed in, run in the vault.
	addPlugins(t, s, "p", "github-cli")
	ok, out := run("gh --version; readlink /root/.cv/tools/github-cli/current; readlink /root/.cv/bin/gh")
	t.Logf("after add: %q", out)
	if !ok || out != "fake gh 1.0\n1.0\n../tools/github-cli/current/bin/gh" {
		t.Fatalf("after add: %q", out)
	}
	// The vault itself can't reach the download server.
	if st := connectStatus(s, "p", strings.TrimPrefix(srv.URL, "https://")); !strings.HasPrefix(st, "HTTP/1.1 403") {
		t.Fatalf("the vault reached the download server: %q", st)
	}
	v := s.do(request{Op: "status"}).Vaults[0]
	for _, r := range v.Rules {
		if strings.HasPrefix(r.Host, "127.0.0.1") {
			t.Fatalf("download host in the vault's rules: %+v", v.Rules)
		}
	}

	// Tampered: the server's file (same size, one byte changed) no longer matches the pin.
	tampered := append([]byte{}, v1...)
	tampered[len(tampered)/2] ^= 0xff
	files["/gh-2.0.tar.gz"] = tampered
	ghOnly(ghPin(srv.URL, "2.0", v1))
	r := s.do(request{Op: "plugin-update", Vault: "p", Provider: "github-cli"})
	t.Logf("tampered update: %s", r.Error)
	if r.OK || !strings.Contains(r.Error, "checksum mismatch") {
		t.Fatalf("tampered file accepted: %+v", r)
	}
	if _, out := run("gh --version"); out != "fake gh 1.0" {
		t.Fatalf("after a refused update: %q", out)
	}

	// Update to a build that doesn't run: refused, 1.0 keeps working.
	files["/gh-2.0.tar.gz"] = v2bad
	ghOnly(ghPin(srv.URL, "2.0", v2bad))
	r = s.do(request{Op: "plugin-update", Vault: "p", Provider: "github-cli"})
	t.Logf("broken update: %s", r.Error)
	if r.OK || !strings.Contains(r.Error, "does not run") || !strings.Contains(r.Error, "keeps GitHub CLI 1.0") {
		t.Fatalf("broken update: %+v", r)
	}
	if _, out := run("gh --version; ls /root/.cv/tools/github-cli"); out != "fake gh 1.0\n1.0\ncurrent" {
		t.Fatalf("after a failed update: %q", out)
	}

	// A real update: 3.0 is current, 1.0 kept for rollback.
	ghOnly(ghPin(srv.URL, "3.0", v3))
	if p := s.do(request{Op: "plugins", Vault: "p"}).Plugins; len(p) != 2 || p[1].ID != "github-cli" || !p[1].Update || p[1].Installed != "1.0" {
		t.Fatalf("plugins before update: %+v", p)
	}
	if r := s.do(request{Op: "plugin-update", Vault: "p", Provider: "github-cli"}); !r.OK {
		t.Fatalf("update: %+v", r)
	}
	if _, out := run("gh --version; ls /root/.cv/tools/github-cli"); out != "fake gh 3.0\n1.0\n3.0\ncurrent" {
		t.Fatalf("after update: %q", out)
	}

	// A staging folder left by a cut-off install is gone after lock and
	// unlock; the tools stay (they're on the encrypted disk).
	run("mkdir -p /root/.cv/tools/github-cli/.staging-9.9 && sync")
	s.do(request{Op: "lock", Vault: "p"})
	s.do(request{Op: "unlock", Vault: "p"})
	if _, out := run("gh --version; ls -a /root/.cv/tools/github-cli | grep -c staging"); out != "fake gh 3.0\n0" {
		t.Fatalf("after lock and unlock: %q", out)
	}

	// Remove: tools, shim and sign-in go; the plugin and its rules too.
	run("mkdir -p /root/.config/gh && echo 'oauth_token: x' > /root/.config/gh/hosts.yml")
	r = s.do(request{Op: "plugin-remove", Vault: "p", Provider: "github-cli"})
	if !r.OK {
		t.Fatalf("remove: %+v", r)
	}
	_, out = run("ls /root/.cv/tools /root/.cv/bin /root/.config 2>&1; command -v gh || echo no-gh")
	t.Logf("after remove: %q", out)
	if strings.Contains(out, "github-cli") || strings.Contains(out, "gh\n") || !strings.HasSuffix(out, "no-gh") || strings.Contains(out, "/root/.config:\ngh") {
		t.Fatalf("after remove: %q", out)
	}
	if ok, _ := run("test -e /root/.config/gh"); ok {
		t.Fatal("gh's sign-in survived Remove")
	}
	if v := s.do(request{Op: "status"}).Vaults[0]; len(v.Providers) != 1 || v.Providers[0] != "shell" || len(v.Rules) != 0 {
		t.Fatalf("after remove: %+v", v)
	}
	var events []string
	for _, e := range s.do(request{Op: "audit"}).Audit {
		if e.Event == "vault.plugin" {
			events = append(events, e.Detail["event"]+"/"+e.Result)
		}
	}
	t.Logf("plugin audit: %v", events)
	if j := strings.Join(events, " "); !strings.Contains(j, "install/ok") || !strings.Contains(j, "update/error") || !strings.Contains(j, "update/ok") || !strings.Contains(j, "remove/ok") {
		t.Fatalf("plugin audit: %v", events)
	}
	if n := downloadsLeft(t); n != 0 {
		t.Fatalf("%d downloads left on the Mac", n)
	}
	s.do(request{Op: "lock", Vault: "p"})
}

// The real pinned Linode CLI (20 hashed wheels, installed offline into a
// venv with the python runtime), and its "not signed in" answer.
func TestLinodeInRealVault(t *testing.T) {
	s, _ := realEngine(t, "cvl")
	servePins(t, "linode", "kube-context")
	s.do(request{Op: "create", Vault: "l"})
	s.do(request{Op: "unlock", Vault: "l"})
	addPlugins(t, s, "l", "linode", "kube-context")
	r := s.do(request{Op: "run", Vault: "l", Argv: []string{"linode-cli", "--version"}})
	t.Logf("linode-cli --version: %q", s.lines)
	if !r.OK || !strings.Contains(strings.Join(s.lines, " "), "5.71.0") {
		t.Fatalf("linode-cli: %+v %q", r, s.lines)
	}
	r = s.do(request{Op: "linode-account", Vault: "l"})
	t.Logf("linode-account, not signed in: ok=%v %q", r.OK, s.lines)
	if r.OK {
		t.Fatal("linode-cli reports an account without a sign-in")
	}
	r = s.do(request{Op: "cluster-sources", Vault: "l"})
	t.Logf("cluster-sources: %+v", r.Sources)
	if !r.OK || len(r.Sources) != 1 || !r.Sources[0].NotSignedIn {
		t.Fatalf("linode should be marked not signed in: %+v", r.Sources)
	}
	v := s.do(request{Op: "status"}).Vaults[0]
	if len(v.Rules) != 1 || v.Rules[0].Host != "api.linode.com:443" {
		t.Fatalf("rules: %+v", v.Rules)
	}
	s.do(request{Op: "lock", Vault: "l"})
}

// One real-network check: the engine downloads the real doctl pin from
// GitHub (through its redirect) and verifies size and SHA-256.
func TestRealNetworkDoctlPin(t *testing.T) {
	if os.Getenv("CV_NET_TESTS") != "1" {
		t.Skip("set CV_NET_TESTS=1 for the real-network download check")
	}
	t.Setenv("CV_HOME", t.TempDir())
	a := manifest["digitalocean"].Artifacts[0]
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	t0 := time.Now()
	f, err := download(ctx, a, t.TempDir())
	if err != nil {
		t.Fatalf("real doctl pin: %v", err)
	}
	st, _ := os.Stat(f)
	t.Logf("downloaded %s from %s: %d bytes in %v, SHA-256 %s matches the pin", a.fileName(), a.URL, st.Size(), time.Since(t0).Round(time.Millisecond), a.SHA256)
	bad := a
	bad.SHA256 = strings.Repeat("0", 64)
	if _, err := download(ctx, bad, t.TempDir()); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("a wrong pin was accepted: %v", err)
	}
}
