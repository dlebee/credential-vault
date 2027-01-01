//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/apps/macos/native/fido2"
	"github.com/dlebee/credential-vault/core/appsock"
	"github.com/dlebee/credential-vault/core/egress"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/fakes/sshd"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// labCluster is a stand-in Kubernetes API under a name of its own. It answers
// only with its own token.
type labCluster struct{ host, addr, config string }

func startCluster(t *testing.T, name string) labCluster {
	t.Helper()
	host, token := name+".cluster.example.com", "lab-token-"+name
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "no token of this cluster", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"gitVersion":"v1.0.0-`+name+`"}`)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ca := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return labCluster{host: host, addr: srv.Listener.Addr().String(), config: fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: %[1]s
  cluster: {server: "https://%[2]s", certificate-authority-data: %[3]s}
contexts:
- name: %[1]s
  context: {cluster: %[1]s, user: %[1]s}
current-context: %[1]s
users:
- name: %[1]s
  user: {token: %[4]s}
`, name, host, ca, token)}
}

// labNames gives the stand-in clusters a public address, and leaves the rest
// to the computer.
type labNames map[string]string

func (n labNames) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	if n[host] != "" {
		return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
	}
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

// statusSock is the app's socket, as far as cv asks it which vaults are open.
type statusSock struct{ e *engine.Engine }

func (statusSock) MCP(context.Context, string, io.ReadWriteCloser) error { return errors.New("no") }
func (statusSock) SSHAgentFor(context.Context, string) (string, error) {
	return "", errors.New("no")
}
func (statusSock) Shell(context.Context, string, int, int) (func(io.ReadWriter) error, error) {
	return nil, errors.New("no")
}
func (s statusSock) Status(context.Context) (appsock.Status, error) {
	list, err := s.e.ListVaults()
	out := appsock.Status{Version: "test"}
	for _, v := range list {
		out.Vaults = append(out.Vaults, appsock.Vault{Name: v.Name, State: string(v.State)})
	}
	return out, err
}

// Two real vaults serve the computer's tools at once. Each has its own
// switches, the person's order decides where only one can be used, and the
// next one takes over when the first locks. A software security key with a PIN
// approves everything; Touch ID is never asked. No account is used: a vault
// that is not signed in says which one it is.
func TestTwoVaultsServeTheComputer(t *testing.T) {
	kubectl, err := exec.LookPath("kubectl")
	if err != nil {
		t.Skip("no kubectl on this Mac")
	}
	srv, err := sshd.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	buildOfficialPlugins(t)
	for _, id := range []string{"ssh", "wrangler"} {
		if out, err := exec.Command("make", "-C", filepath.Join(repoRoot(), "plugins", id), "dist").CombinedOutput(); err != nil {
			t.Fatalf("make %s dist: %v\n%s", id, err, out)
		}
	}
	bin := t.TempDir()
	helper := filepath.Join(bin, "cv")
	build := exec.Command("go", "build", "-o", helper, "./cmd/cv")
	build.Dir = repoRoot()
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build cv: %v\n%s", err, out)
	}
	own := t.TempDir() // the person's own az
	if err := os.WriteFile(filepath.Join(own, "az"), []byte("#!/bin/sh\necho own az\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	const one, two = "vone", "vtwo"
	names := []string{one, two}
	clusters, at := map[string]labCluster{}, labNames{}
	for _, v := range names {
		clusters[v] = startCluster(t, "c"+v)
		at[clusters[v].host] = clusters[v].addr
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	sshConfig := filepath.Join(home, ".ssh", "config")
	before := map[string]string{
		sshConfig:                              srv.Aliases(home, "one"),
		filepath.Join(home, ".zshrc"):          "# mine\n",
		filepath.Join(home, ".gitconfig"):      "[user]\n\tname = Lab\n",
		filepath.Join(home, ".kube", "config"): "apiVersion: v1\nkind: Config\n",
	}
	for path, text := range before {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	token, key := fido2.NewControlled()
	key.SetPIN("1234")
	h := NewHarness(t, func(c *engine.Config) {
		c.Helper = helper
		c.SecurityKeys = token
		c.SecurityKeyPIN = func(context.Context, int) (string, error) { return "1234", nil }
		c.Resolver = at
		dial := c.DialContext
		c.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			if host, ok := egress.DialHost(ctx); ok && at[host] != "" {
				address = at[host]
			}
			return dial(ctx, network, address)
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	must("recovery", h.Engine.SetupRecovery(ctx))
	must("security key", h.Engine.SetupFinish(ctx, vaults.MethodFIDO2))
	sock, err := appsock.Listen(filepath.Join(h.Root, "run", "app.sock"), statusSock{h.Engine})
	must("app socket", err)
	defer sock.Close()

	event := func(vault, plugin string, ev protocol.UIParams, values map[string]string) string {
		t.Helper()
		if values != nil {
			ev.Values = map[string]protocol.UIValue{}
		}
		for k, s := range values {
			v, err := protocol.NewStringValue(s)
			must(k, err)
			ev.Values[k] = v
		}
		v, err := h.Engine.PluginEvent(ctx, vault, plugin, ev)
		if err != nil || strings.Contains(string(v), `"level":"error"`) {
			t.Fatalf("%s %s %s: %v %s", vault, plugin, ev.ID, err, trimLog(string(v)))
		}
		return string(v)
	}
	flip := func(vault, plugin, id string, on bool) {
		t.Helper()
		asked := key.Status().Assertions
		event(vault, plugin, protocol.UIParams{Kind: protocol.UIToggle, ID: id, On: &on}, nil)
		if now := key.Status().Assertions; on != (now > asked) {
			t.Fatalf("%s %s %s to %v: the key answered %d times", vault, plugin, id, on, now-asked)
		}
	}
	unlock := func(vault string) {
		t.Helper()
		must("unlock "+vault, h.Engine.Unlock(ctx, vault, "unlock "+vault, 0))
	}

	public := map[string]string{}
	for _, v := range names {
		_, err := h.Engine.CreateVault(ctx, v, vaults.Options{UnlockFor: 15 * time.Minute})
		must("create "+v, err)
		unlock(v)
		for _, id := range []string{"kubernetes", "github-cli", "git", "azure-cli", "wrangler", "ssh"} {
			start := time.Now()
			plan, err := h.Engine.Plan(ctx, pluginSource(id, pluginDist(t, id)), v, nil)
			must("plan "+id, err)
			must("install "+id, h.Engine.Install(ctx, plan, installer.Choices{Optional: map[string]bool{}}, "Add "+id+" to vault "+v+"."))
			t.Logf("%s: %s installed in %s", v, id, time.Since(start).Round(time.Second))
		}
		file := base64.StdEncoding.EncodeToString([]byte(clusters[v].config))
		event(v, "kubernetes", protocol.UIParams{Kind: protocol.UIFile, ID: "import-kubeconfig", Name: "lab.kubeconfig", ContentBase64: &file}, nil)
		waitTab(t, h, v, "kubernetes", "c"+v)
		event(v, "git", protocol.UIParams{Kind: protocol.UIClick, ID: "add-host-btn"}, nil)
		event(v, "git", protocol.UIParams{Kind: protocol.UISubmit, ID: "add-host"}, map[string]string{"add-source": "github-cli"})
		made := event(v, "ssh", protocol.UIParams{Kind: protocol.UISubmit, ID: "ssh-make"}, map[string]string{"ssh-make-name": "work"})
		_, rest, _ := strings.Cut(made, `"value":"ssh-ed25519 `)
		k, _, _ := strings.Cut(rest, `"`)
		public[v] = "ssh-ed25519 " + k
		event(v, "ssh", protocol.UIParams{Kind: protocol.UISubmit, ID: "ssh-add-host"}, map[string]string{"ssh-host-name": "one", "ssh-host-key": "work"})
	}

	// run is a new terminal: only the person's own files say where to go.
	run := func(script string, env ...string) string {
		cctx, cancel := context.WithTimeout(ctx, 40*time.Second)
		defer cancel()
		c := exec.CommandContext(cctx, "/bin/zsh", "-i", "-c", script)
		c.Dir = home
		c.Env = append([]string{"HOME=" + home, "PATH=" + own + ":/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0"}, env...)
		out, _ := c.CombinedOutput()
		return string(out)
	}
	named := func(out string) string {
		for _, v := range names {
			if strings.Contains(out, v) {
				return v
			}
		}
		return ""
	}
	port := func(v, plugin, channel string) string {
		raw, _ := os.ReadFile(filepath.Join(h.Root, "channels", v, plugin, channel, "port"))
		return strings.TrimSpace(string(raw))
	}
	// uses says which vault each tool that can have one goes to, "" for the
	// person's own.
	tools := map[string]func() string{
		"az": func() string { return named(run("az account show")) },
		"wrangler": func() string {
			return named(run(`[ -n "$CLOUDFLARE_API_BASE_URL" ] && curl -s -H "Authorization: Bearer $CLOUDFLARE_API_TOKEN" "$CLOUDFLARE_API_BASE_URL/user"`))
		},
		"git": func() string {
			url := run("git ls-remote --get-url https://github.com/octocat/Hello-World.git")
			for _, v := range names {
				if strings.Contains(url, "127.0.0.1:"+port(v, "git", "git")+"/") {
					return v
				}
			}
			return ""
		},
		"ssh": func() string {
			for _, v := range names {
				if srv.Authorize(public[v]) != nil {
					return "?"
				}
				if out, err := srv.Run(home, nil, "ssh", "one", "echo in"); err == nil && out == "in\n" {
					return v
				}
			}
			return ""
		},
	}
	expect := func(when, want string) {
		t.Helper()
		for tool, uses := range tools {
			var got string
			for end := time.Now().Add(30 * time.Second); ; time.Sleep(300 * time.Millisecond) {
				if got = uses(); got == want {
					break
				}
				if time.Now().After(end) {
					t.Fatalf("%s: %s uses %q, want %q", when, tool, got, want)
				}
			}
		}
		t.Logf("%s: az, wrangler, git and ssh use %q", when, want)
	}
	// want has the vault that comes first in front: its cluster is the
	// current one. kubectl itself lists the names by letter.
	contexts := regexp.MustCompile(`v(one|two)/cv(one|two)`)
	kube := func(when string, want ...string) {
		t.Helper()
		var got string
		for end := time.Now().Add(30 * time.Second); ; time.Sleep(300 * time.Millisecond) {
			got = strings.Join(contexts.FindAllString(run(kubectl+" config get-contexts -o name"), -1), " ")
			if got == strings.Join(slices.Sorted(slices.Values(want)), " ") {
				break
			}
			if time.Now().After(end) {
				t.Fatalf("%s: kubectl has %q, want %q", when, got, want)
			}
		}
		if got := strings.TrimSpace(run(kubectl + " config current-context")); got != want[0] {
			t.Fatalf("%s: kubectl's current context is %q, want %q", when, got, want[0])
		}
		for _, c := range want {
			if out := run(kubectl + " --context " + c + " version"); !strings.Contains(out, "v1.0.0-"+filepath.Base(c)) {
				t.Fatalf("%s: %s: %s", when, c, out)
			}
		}
		t.Logf("%s: kubectl reaches %q", when, want)
	}
	switches := [][2]string{{"azure-cli", "az-on-mac"}, {"wrangler", "wrangler-terminal"}, {"git", "use-on-mac"}, {"ssh", "ssh-terminal"}, {"kubernetes", "kube-on-mac"}}
	all := func(vault string, on bool) {
		t.Helper()
		for _, s := range switches {
			flip(vault, s[0], s[1], on)
		}
	}
	kone, ktwo := one+"/c"+one, two+"/c"+two

	expect("nothing is switched on", "")
	all(two, true)
	expect("on in "+two+" only", two)
	kube("on in "+two+" only", ktwo)
	all(one, true)
	expect("on in both, by name", one)
	kube("on in both", kone, ktwo)
	if out := run("CV_VAULT=" + two + " az account show"); named(out) != two {
		t.Fatalf("CV_VAULT: %s", out)
	}

	asked := key.Status().Assertions
	must("order", h.Engine.SetVaultOrder(ctx, []string{two, one}))
	if now := key.Status().Assertions; now != asked {
		t.Fatalf("a new order asked the key %d times", now-asked)
	}
	expect(two+" moved to the top", two)
	must("lock", h.Engine.Lock(two))
	expect(two+" locked", one)
	kube(two+" locked", kone)
	unlock(two)
	expect(two+" unlocked again", two)
	kube(two+" unlocked again", ktwo, kone)

	all(two, false)
	expect("off in "+two+" only", one)
	kube("off in "+two+" only", kone)
	all(one, false)
	expect("off in both", "")
	for path, want := range before {
		if got, _ := os.ReadFile(path); string(got) != want {
			t.Errorf("%s is not as it was:\n%s", path, got)
		}
	}
	for _, v := range names {
		must("lock", h.Engine.Lock(v))
		must("destroy", h.Engine.Destroy(ctx, v, "Destroy vault "+v+"."))
	}
	if n := len(h.Bio.Requests()); n != 0 {
		t.Errorf("Touch ID was asked %d times", n)
	}
	t.Logf("the security key answered %d times", key.Status().Assertions)
}
