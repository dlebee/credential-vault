//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// vaultShell is a shell in a real vault that runs one command after another.
type vaultShell struct {
	t   *testing.T
	sh  *engine.Shell
	n   int
	mu  sync.Mutex
	out strings.Builder
}

func openVaultShell(t *testing.T, h *Harness, vault string) *vaultShell {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	s := &vaultShell{t: t}
	sh, err := h.Engine.OpenShell(ctx, vault, 200, 50, engine.ShellSink{
		Output: func(p []byte) { s.mu.Lock(); s.out.Write(p); s.mu.Unlock() },
		Exit:   func(int) {},
	})
	if err != nil {
		t.Fatalf("open shell: %v", err)
	}
	s.sh = sh
	return s
}

// run returns what cmd printed, with "rc=" and its exit code at the end.
func (s *vaultShell) run(cmd string) string {
	s.t.Helper()
	s.n++
	s.mu.Lock()
	s.out.Reset()
	s.mu.Unlock()
	// The end is worked out by the shell: the echo of the command does not have it.
	if err := s.sh.Write(fmt.Appendf(nil, "%s; echo \"rc=$? end-$((1000+%d))\"\r", cmd, s.n)); err != nil {
		s.t.Fatal(err)
	}
	end := fmt.Sprintf(" end-%d", 1000+s.n)
	for limit := time.Now().Add(60 * time.Second); time.Now().Before(limit); time.Sleep(50 * time.Millisecond) {
		s.mu.Lock()
		out := s.out.String()
		s.mu.Unlock()
		if got, _, ok := strings.Cut(out, end); ok {
			return got
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.t.Fatalf("%s did not end:\n%s", cmd, s.out.String())
	return ""
}

func (s *vaultShell) works(cmd string, want ...string) {
	s.t.Helper()
	got := s.run(cmd)
	for _, w := range append(want, "rc=0") {
		if !strings.Contains(got, w) {
			s.t.Fatalf("%s: no %q in\n%s", cmd, w, got)
		}
	}
}

// The real kvo and kvoadm, from Kevaso's releases, work in the vault's own shell
// with the vault's sign-ins: at once, with the switches for the computer off,
// and without a token in their files. The cluster is a stand-in.
func TestShellKevasoInRealVault(t *testing.T) {
	plugins := []string{"kevaso", "ssh", "kevaso-admin"}
	for _, id := range plugins {
		if out, err := exec.Command("make", "-C", filepath.Join(repoRoot(), "plugins", id), "dist").CombinedOutput(); err != nil {
			t.Fatalf("make %s dist: %v\n%s", id, err, out)
		}
	}
	const vault = "vks"
	kev := startKevaso(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	h := NewHarness(t, kev.dial)
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	h.Approve(1)
	if err := h.Engine.SetShells(context.Background(), vault, true); err != nil {
		t.Fatal(err)
	}
	for _, id := range plugins {
		h.InstallPlugin(vault, id)
	}
	h.runChecks(vault, toolChecks(t, loadPluginManifest(t, "kevaso")))
	signInKevaso(t, h, vault, kev)
	signInKevasoAdmin(t, h, vault)

	kvo := func(s *vaultShell) {
		t.Helper()
		s.works("kvo ctx", "home")
		s.works("kvo get silos -n demo", "web")
		if got := s.run("echo piped-$((6*7)) | kvo exec silo web -n demo -- cat"); !strings.Contains(got, "piped-42") {
			t.Fatalf("exec: %s", got)
		}
	}
	kvoadm := func(s *vaultShell) {
		t.Helper()
		s.works("kvoadm users list", "dev", "credential-vault-")
		s.works("kvoadm host list --cluster home", "home1")
		s.works("kvoadm kvo get silos -n demo", "web")
	}
	s := openVaultShell(t, h, vault)
	kvo(s)
	kvoadm(s)
	s.works("kvoadm host sync")
	s.works("cat /root/.kevaso/clusters/home/cluster.yaml", "home1:", "cluster: home")
	if got := s.run("kvoadm backup home1 --output /tmp/backup"); !strings.Contains(got, "held by a proxy") || !strings.Contains(got, "rc=1") {
		t.Fatalf("a login to a machine: %s", got)
	}
	s.works(`echo "found $(grep -rlE 'kv[ari]_[A-Za-z0-9]{8}' /root/.kevaso | wc -l) $(grep -rl 'PRIVATE KEY' /root/.kevaso | wc -l) $(env | grep -cE 'kv[ari]_')"`, "found 0 0 0")
	t.Logf("kvo login in the shell: %s", s.run("kvo login https://"+kevasoAddr+" --ca sha256:00 --context home </dev/null"))
	kvo(s)
	if left, _ := filepath.Glob(filepath.Join(home, ".kevaso", "*", "*")); len(left) != 0 {
		t.Fatalf("on the computer: %v", left)
	}
	h.Lock(vault)
	h.Unlock(vault, "unlock "+vault+" again")
	s = openVaultShell(t, h, vault)
	kvo(s)
	kvoadm(s)
	s.works("grep -c home1: /root/.kevaso/clusters/home/cluster.yaml", "1")

	// Hosts are for administrators: kvo's user is none until it is added as one.
	if got := s.run("kvo get hosts"); !strings.Contains(got, "no role lets dev list hosts") {
		t.Fatalf("a plain user: %s", got)
	}
	if _, err := h.Engine.PluginEvent(context.Background(), vault, "kevaso", protocol.UIParams{Kind: protocol.UIClick, ID: "kevaso-out:home"}); err != nil {
		t.Fatal(err)
	}
	waitTab(t, h, vault, "kevaso", "kevaso-link")
	h.Approve(1)
	submitTab(t, h, vault, "kevaso", "kevaso-link", map[string]string{"kevaso-link-cluster": "home", "kevaso-link-user": "boss", "kevaso-link-role": "cluster-admin"})
	waitTab(t, h, vault, "kevaso", "boss is an administrator")
	s.works("kvo get hosts", "home1")
	kvo(s)
	h.Lock(vault)
	h.Destroy(vault)
}
