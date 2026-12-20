//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"encoding/base64"
	"github.com/dlebee/credential-vault/spec/protocol"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
)

// A real bash on a real PTY in a real vault: the shell runtime is
// installed from the real sites, the prompt comes up, commands run with
// the plugin's tool on the path, the terminal size is honoured, and exit
// ends it with the shell's own code.
func TestShellInRealVault(t *testing.T) {
	buildOfficialPlugins(t)
	h := NewHarness(t)
	vault := "vshell"
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	ctx := context.Background()

	if _, err := h.Engine.OpenShell(ctx, vault, 80, 24, engine.ShellSink{}); err == nil {
		t.Fatal("a shell opened while shells are off")
	}
	h.Approve(1)
	if err := h.Engine.SetShells(ctx, vault, true); err != nil {
		t.Fatal(err)
	}
	h.InstallPlugin(vault, "kubernetes")

	var mu sync.Mutex
	var out strings.Builder
	exit := make(chan int, 1)
	start := time.Now()
	octx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	sh, err := h.Engine.OpenShell(octx, vault, 132, 40, engine.ShellSink{
		Output: func(p []byte) { mu.Lock(); out.Write(p); mu.Unlock() },
		Exit:   func(code int) { exit <- code },
	})
	if err != nil {
		t.Fatalf("open shell: %v", err)
	}
	t.Logf("first shell (installs the shell runtime) opened in %s", time.Since(start).Round(time.Millisecond))
	wait := func(want string) {
		t.Helper()
		deadline := time.Now().Add(60 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			ok := strings.Contains(out.String(), want)
			mu.Unlock()
			if ok {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("never saw %q in:\n%s", want, out.String())
	}
	run := func(cmd string) {
		t.Helper()
		if err := sh.Write([]byte(cmd + "\r")); err != nil {
			t.Fatal(err)
		}
	}
	wait(vault) // the prompt names the vault
	run("echo marker-$((6*7))")
	wait("marker-42")
	run("stty size")
	wait("40 132")
	if err := sh.Resize(100, 30); err != nil {
		t.Fatal(err)
	}
	run("stty size")
	wait("30 100")
	run("tty && id -u && pwd")
	wait("/dev/pts/")
	wait("/root")
	run("kubectl version --client")
	wait("Client Version")

	// k9s, Kubernetes' optional tool: Add k9s on the tab (Touch ID), then
	// it is in the shell and the tab says so.
	h.Approve(1)
	view, err := h.Engine.PluginEvent(ctx, vault, "kubernetes", protocol.UIParams{Kind: protocol.UIClick, ID: "add-k9s"})
	if err != nil {
		t.Fatalf("add k9s: %v", err)
	}
	if !strings.Contains(string(view), "k9s is in this vault's shell") {
		t.Fatalf("tab after adding k9s:\n%s", trimLog(string(view)))
	}
	run("k9s version --short")
	wait("Version")

	// Remove k9s (Touch ID): gone from the shell at once, kubectl stays,
	// and the tab offers Add k9s again.
	h.Approve(1)
	view, err = h.Engine.PluginEvent(ctx, vault, "kubernetes", protocol.UIParams{Kind: protocol.UIClick, ID: "remove-k9s"})
	if err != nil {
		t.Fatalf("remove k9s: %v", err)
	}
	if !strings.Contains(string(view), `"id":"add-k9s"`) {
		t.Fatalf("tab after removing k9s:\n%s", trimLog(string(view)))
	}
	// hash -r: this shell just ran k9s, so it remembers the old path.
	run("hash -r; ls /root/.cv/tools | tr '\\n' ' '; echo; command -v k9s || echo k9s-$((40+2))-gone; command -v kubectl >/dev/null && echo kubectl-$((40+2))-stays")
	wait("k9s-42-gone")
	wait("kubectl-42-stays")

	// A cluster added to Kubernetes shows up for kubectl in the shell, as
	// <vault>/<cluster> in the shared ~/.kube/config.
	h.Approve(1) // the cluster address ask
	kc := "apiVersion: v1\nkind: Config\nclusters:\n- name: zqlab\n  cluster:\n    server: https://lab-cluster.example.com:6443\nusers:\n- name: zqlab\n  user:\n    token: lab-token\ncontexts:\n- name: zqlab\n  context:\n    cluster: zqlab\n    user: zqlab\ncurrent-context: zqlab\n"
	file := base64.StdEncoding.EncodeToString([]byte(kc))
	if _, err := h.Engine.PluginEvent(ctx, vault, "kubernetes", protocol.UIParams{
		Kind: protocol.UIFile, ID: "import-kubeconfig", Name: "zqlab.kubeconfig", ContentBase64: &file,
	}); err != nil {
		t.Fatalf("import kubeconfig: %v", err)
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		v, _ := h.Engine.PluginView(ctx, vault, "kubernetes")
		if strings.Contains(string(v), "zqlab") && !strings.Contains(string(v), "Importing kubeconfig") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("cluster never added: %s", v)
		}
		time.Sleep(200 * time.Millisecond)
	}
	run("kubectl config current-context")
	wait(vault + "/zqlab")
	run("kubectl config view -o jsonpath='{.clusters[0].cluster.server}'; echo")
	wait("https://lab-cluster.example.com:6443")
	run("ls /usr/bin/vim /usr/bin/jq && echo tools-ok")
	wait("tools-ok")
	run("exit 7")
	select {
	case code := <-exit:
		if code != 7 {
			t.Fatalf("exit code %d, want 7", code)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the shell did not exit")
	}

	// A second shell is quick: the runtime is already in the vault.
	start = time.Now()
	sh2, err := h.Engine.OpenShell(ctx, vault, 80, 24, engine.ShellSink{})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("second shell took %s", d)
	}
	h.Lock(vault)
	select {
	case <-sh2.Done():
	case <-time.After(15 * time.Second):
		t.Fatal("lock did not close the shell")
	}
	mu.Lock()
	t.Logf("session:\n%s", trimLog(out.String()))
	mu.Unlock()
	h.Destroy(vault)
}
