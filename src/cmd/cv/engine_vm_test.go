//go:build darwin && integration

package main

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/src/core/keystore/fake"
	"github.com/dlebee/credential-vault/src/core/vault"
	"github.com/dlebee/credential-vault/src/platform"
)

// The real engine with a real vault VM; only Touch ID is faked.
func TestEngineWithRealVault(t *testing.T) {
	vaultImages(t)
	testAllowRun = true

	t.Setenv("CV_HOME", t.TempDir())
	vault.Use(&fake.Store{})
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	goEngine(t, inR, inW, outR, outW, platform.StartVault)
	s := &session{t: t, in: inW, out: bufio.NewScanner(outR)}

	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})
	if r := s.do(request{Op: "create", Vault: "dev", Providers: []string{"azure-cli", "kube-context"}}); !r.OK {
		t.Fatal(r.Error)
	}
	if r := s.do(request{Op: "unlock", Vault: "dev"}); !r.OK {
		t.Fatalf("unlock: %s", r.Error)
	}
	// No base image: an empty vault has no shell and no tools, and the
	// plugins added at create show "Reinstall needed" until installed.
	if r := s.do(request{Op: "run", Vault: "dev", Argv: []string{"bash", "-c", "true"}}); r.OK || !strings.Contains(strings.Join(s.lines, " "), "not found in this vault") {
		t.Fatalf("bash in an empty vault: %+v %q", r, s.lines)
	}
	r = s.do(request{Op: "plugins", Vault: "dev"})
	if !r.OK || len(r.Plugins) != 2 || !r.Plugins[0].Reinstall || !r.Plugins[1].Reinstall || len(r.Runtimes) != 0 {
		t.Fatalf("plugins before reinstall: %+v", r)
	}
	servePins(t, "azure-cli", "kube-context")
	for _, id := range []string{"azure-cli", "kube-context"} {
		if r := s.do(request{Op: "plugin-update", Vault: "dev", Provider: id}); !r.OK {
			t.Fatalf("reinstall %s: %+v", id, r)
		}
	}
	r = s.do(request{Op: "plugins", Vault: "dev"})
	if r.Plugins[0].Reinstall || r.Plugins[0].Installed != "2.94.1" || r.Plugins[1].Installed != "1.38.0" {
		t.Fatalf("plugins after reinstall: %+v", r.Plugins)
	}
	if rts := runtimeNames(r.Runtimes); rts != "certs,libc,python" {
		t.Fatalf("Azure CLI and Kubernetes brought %s", rts)
	}
	if r := s.do(request{Op: "run", Vault: "dev", Argv: []string{"az", "version", "-o", "json"}}); !r.OK || !strings.Contains(strings.Join(s.lines, " "), `"azure-cli": "2.94.1"`) {
		t.Fatalf("az version: %+v %q", r, s.lines)
	}
	r = s.do(request{Op: "azure-account", Vault: "dev"})
	t.Logf("az account show before login: ok=%v kind=%s err=%q lines=%q", r.OK, r.Kind, r.Error, strings.Join(s.lines, " | "))
	if !strings.Contains(strings.Join(s.lines, " "), "az login") {
		t.Fatal("expected az to ask for a login")
	}
	// Shell: none until the Shell plugin is added.
	sc0, err := net.Dial("unix", socketPath())
	if err != nil {
		t.Fatal(err)
	}
	sc0.Write([]byte(`{"vault":"dev"}` + "\n"))
	if st, _ := bufio.NewReader(sc0).ReadString('\n'); !strings.HasPrefix(st, "no shell:") {
		t.Fatalf("shell without the Shell plugin: %q", st)
	}
	sc0.Close()
	addPlugins(t, s, "dev", "shell")
	// The network rules, from inside the vault (no curl: bash's /dev/tcp).
	if st := connectStatus(s, "dev", "management.azure.com:443"); !strings.HasPrefix(st, "HTTP/1.1 200") {
		t.Fatalf("allowed host: %q", st)
	}
	if st := connectStatus(s, "dev", "example.com:443"); !strings.HasPrefix(st, "HTTP/1.1 403") {
		t.Fatalf("example.com: %q", st)
	}
	// Shell: through the engine socket, like `cv shell dev` in Terminal.
	sc, err := net.Dial("unix", socketPath())
	if err != nil {
		t.Fatal(err)
	}
	sc.Write([]byte(`{"vault":"dev"}` + "\n"))
	sbr := bufio.NewReader(sc)
	if st, _ := sbr.ReadString('\n'); st != "ok\n" {
		t.Fatalf("shell refused: %q", st)
	}
	frame := func(ty byte, p []byte) {
		h := []byte{ty, 0, 0, 0, 0}
		binary.BigEndian.PutUint32(h[1:], uint32(len(p)))
		sc.Write(append(h, p...))
	}
	frame('i', []byte(`{"rows":24,"cols":80,"term":"xterm"}`))
	time.Sleep(500 * time.Millisecond)
	frame('d', []byte("echo shell-$((6*7))\r"))
	time.Sleep(500 * time.Millisecond)
	frame('d', []byte("ls /sys/class/net\r"))
	time.Sleep(800 * time.Millisecond)
	frame('d', []byte("for c in ps which tar less vi jq; do command -v $c >/dev/null && printf 'has-%s ' $c; done; echo; ps -e | grep -c bash\r"))
	time.Sleep(800 * time.Millisecond)
	frame('d', []byte("exit\r"))
	out, _ := io.ReadAll(sbr)
	sc.Close()
	t.Logf("shell session output: %q", out)
	if !strings.Contains(string(out), "shell-42") || !strings.Contains(string(out), "has-ps has-which has-tar has-less has-vi has-jq") {
		t.Fatalf("shell output: %q", out)
	}
	// The command log arrives asynchronously: wait up to 5 s for both lines.
	var cmds []string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		cmds = nil
		for _, e := range s.do(request{Op: "audit"}).Audit {
			if e.Event == "vault.shell.command" {
				cmds = append(cmds, e.Detail["command"])
			}
		}
		if len(cmds) >= 2 {
			break
		}
	}
	t.Logf("shell commands in the audit log: %q", cmds)
	if len(cmds) < 2 || cmds[0] != "echo shell-$((6*7))" || cmds[1] != "ls /sys/class/net" {
		t.Fatalf("command log: %q", cmds)
	}

	// Kubernetes: a fake HTTPS cluster on the Mac that only accepts the
	// vault's token. The vault's kubeconfig holds that token; the Mac's
	// stand-in kubeconfig holds only the local access token.
	var seen []string
	var seenMu sync.Mutex
	fakeCluster := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenMu.Lock()
		seen = append(seen, r.Header.Get("Authorization")+"|"+r.Header.Get("Impersonate-User"))
		seenMu.Unlock()
		if r.Header.Get("Authorization") != "Bearer vault-only-token" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"kind":"NamespaceList","apiVersion":"v1","items":[{"metadata":{"name":"from-the-vault"}}]}`))
	}))
	defer fakeCluster.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fakeCluster.Certificate().Raw})
	kc := fmt.Sprintf("apiVersion: v1\nkind: Config\nclusters:\n- name: fake\n  cluster:\n    server: %s\n    certificate-authority-data: %s\nusers:\n- name: u\n  user:\n    token: vault-only-token\ncontexts:\n- name: fake\n  context: {cluster: fake, user: u}\ncurrent-context: fake\n",
		fakeCluster.URL, base64.StdEncoding.EncodeToString(caPEM))
	// Import it like the app's "Import kubeconfig…" button does.
	r = s.do(request{Op: "kube-import", Vault: "dev", Content: kc})
	if !r.OK {
		t.Fatalf("kube-import: %+v", r)
	}
	if bad := s.do(request{Op: "kube-import", Vault: "dev", Content: "not: a kubeconfig"}); bad.OK {
		t.Fatal("imported something that isn't a kubeconfig")
	}
	r = s.do(request{Op: "kube-contexts", Vault: "dev"})
	if !r.OK || len(r.Contexts) != 1 || r.Contexts[0] != "fake" {
		t.Fatalf("kube contexts: %+v", r)
	}
	clusterHost := strings.TrimPrefix(fakeCluster.URL, "https://")
	if len(r.Pending) != 1 || r.Pending[0] != clusterHost {
		t.Fatalf("the new cluster address should wait for approval: %+v", r.Pending)
	}
	if out, _ := exec.Command("kubectl", "--kubeconfig", r.Kubeconfig, "--context", "cv/dev/fake", "get", "--raw", "/api/v1/namespaces").CombinedOutput(); strings.Contains(string(out), "from-the-vault") {
		t.Fatal("reached an unapproved cluster")
	}
	if a := s.do(request{Op: "approve-hosts", Vault: "dev", Hosts: r.Pending}); !a.OK {
		t.Fatalf("approve: %+v", a)
	}
	if again := s.do(request{Op: "kube-contexts", Vault: "dev"}); len(again.Pending) != 0 {
		t.Fatalf("still pending after approval: %v", again.Pending)
	}
	standin, _ := os.ReadFile(r.Kubeconfig)
	if strings.Contains(string(standin), "vault-only-token") || strings.Contains(string(standin), base64.StdEncoding.EncodeToString(caPEM)) {
		t.Fatal("the stand-in kubeconfig holds a cluster credential")
	}
	kubectl := func(extra ...string) (string, error) {
		args := append([]string{"--kubeconfig", r.Kubeconfig, "--context", "cv/dev/fake", "get", "--raw", "/api/v1/namespaces"}, extra...)
		out, err := exec.Command("kubectl", args...).CombinedOutput()
		return string(out), err
	}
	kout, kerr := kubectl()
	t.Logf("kubectl through the vault: %s", strings.TrimSpace(kout))
	if kerr != nil || !strings.Contains(kout, "from-the-vault") {
		t.Fatalf("kubectl through the vault failed: %v %s", kerr, kout)
	}
	if out, _ := kubectl("--as", "evil-user"); !strings.Contains(out, "from-the-vault") {
		t.Fatalf("impersonation request: %s", out)
	}
	if out, err := exec.Command("kubectl", "--kubeconfig", r.Kubeconfig, "--context", "cv/dev/fake", "--token", "guessed", "get", "--raw", "/api/v1/namespaces").CombinedOutput(); err == nil || !strings.Contains(string(out), "access token") {
		t.Fatalf("wrong local token accepted: %s", out)
	}
	seenMu.Lock()
	t.Logf("what the cluster saw (Authorization|Impersonate-User): %q", seen)
	for _, h := range seen {
		if strings.Contains(h, "cv_") || strings.Contains(h, "evil-user") {
			t.Fatalf("a Mac-side header reached the cluster: %q", h)
		}
	}
	seenMu.Unlock()

	// Writes just before locking survive (Stop syncs first; lab e12).
	s.do(request{Op: "run", Vault: "dev", Argv: []string{"sh", "-c", "echo saved-before-lock > /root/late"}})
	if r := s.do(request{Op: "lock", Vault: "dev"}); !r.OK {
		t.Fatal("lock")
	}
	if r := s.do(request{Op: "unlock", Vault: "dev"}); !r.OK {
		t.Fatal("re-unlock")
	}
	s.do(request{Op: "run", Vault: "dev", Argv: []string{"cat", "/root/late"}})
	if len(s.lines) == 0 || s.lines[0] != "saved-before-lock" {
		t.Fatalf("a write just before lock was lost: %q", s.lines)
	}
	// Many connections at once are refused cleanly instead of killing the vault.
	var wg sync.WaitGroup
	var refusedN int64
	var mu2 sync.Mutex
	for i := 0; i < 150; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if out, _ := kubectl(); strings.Contains(out, "too many connections") {
				mu2.Lock()
				refusedN++
				mu2.Unlock()
			}
		}()
	}
	wg.Wait()
	if r := s.do(request{Op: "status"}); !r.Vaults[0].Running {
		t.Fatal("the vault died under 150 concurrent kubectl calls")
	}
	t.Logf("150 concurrent kubectl calls: vault still running, %d refused as over the limit", refusedN)
	if r := s.do(request{Op: "lock", Vault: "dev"}); !r.OK {
		t.Fatal("lock")
	}
	if out, _ := kubectl(); !strings.Contains(out, "is locked") {
		t.Fatalf("locked vault answer: %s", out)
	}
	if r := s.do(request{Op: "azure-account", Vault: "dev"}); r.Kind != "locked" {
		t.Fatal("ran after lock")
	}
	// Removing Azure CLI removes python (nothing else needs it); libc
	// stays for the Shell, certs for Kubernetes.
	s.do(request{Op: "unlock", Vault: "dev"})
	if r := s.do(request{Op: "plugin-remove", Vault: "dev", Provider: "azure-cli"}); !r.OK {
		t.Fatalf("remove azure-cli: %+v", r)
	}
	if rts := runtimeNames(s.do(request{Op: "plugins", Vault: "dev"}).Runtimes); rts != "certs,libc,shell" {
		t.Fatalf("after removing Azure CLI: %s", rts)
	}
	if ok, out := sh(s, "dev", "command -v python3 || echo no-python; command -v az || echo no-az"); !ok || out != "no-python\nno-az" {
		t.Fatalf("after removing Azure CLI: %q", out)
	}
	s.do(request{Op: "lock", Vault: "dev"})
	r = s.do(request{Op: "audit"})
	var nets []string
	for _, e := range r.Audit {
		if e.Event == "vault.network" {
			nets = append(nets, e.Result+" "+e.Detail["target"])
		}
	}
	t.Logf("network log: %v", nets)
	if len(nets) < 2 {
		t.Fatal("network connections not in the audit log")
	}
}
