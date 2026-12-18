//go:build darwin && integration

package main

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/src/core/keystore/fake"
	"github.com/dlebee/credential-vault/src/core/vault"
	"github.com/dlebee/credential-vault/src/platform"
)

// Shell's git extra brings the git runtime (on top of shell and libc), and
// removing the Shell takes the extra and every runtime with it.
func TestShellExtrasInRealVault(t *testing.T) {
	s, _ := realEngine(t, "cvx")
	servePins(t, "shell")
	s.do(request{Op: "create", Vault: "x"})
	s.do(request{Op: "unlock", Vault: "x"})
	if r := s.do(request{Op: "plugin-add", Vault: "x", Provider: "shell-git"}); r.OK {
		t.Fatal("git in the Shell was added without the Shell")
	}
	addPlugins(t, s, "x", "shell")
	if ok, out := sh(s, "x", "command -v git || echo no-git"); !ok || out != "no-git" {
		t.Fatalf("git before the extra: %q", out)
	}
	addPlugins(t, s, "x", "shell-git")
	if rts := runtimeNames(s.do(request{Op: "plugins", Vault: "x"}).Runtimes); rts != "git,libc,shell" {
		t.Fatalf("runtimes with git: %s", rts)
	}
	if ok, out := sh(s, "x", "git --version && cd /tmp && git init -q r && cd r && git -c user.email=a@b -c user.name=a commit -q --allow-empty -m one && git log --oneline | wc -l"); !ok || !strings.HasPrefix(out, "git version 2.45.4\n1") {
		t.Fatalf("git in the shell: %q", out)
	}
	if r := s.do(request{Op: "plugin-remove", Vault: "x", Provider: "shell"}); !r.OK {
		t.Fatalf("remove shell: %+v", r)
	}
	if r := s.do(request{Op: "plugins", Vault: "x"}); len(r.Plugins) != 0 || len(r.Runtimes) != 0 {
		t.Fatalf("after removing the Shell: %+v %+v", r.Plugins, r.Runtimes)
	}
	if r := s.do(request{Op: "run", Vault: "x", Argv: []string{"bash", "-c", "true"}}); r.OK {
		t.Fatal("bash after removing the Shell")
	}
	s.do(request{Op: "lock", Vault: "x"})
}

// A rule removed while a tunnel to its host is open closes the tunnel
// (lab e14, Q5): a slow download from a local server stops at once.
func TestRuleRemovalCutsTunnelInRealVault(t *testing.T) {
	s, _ := realEngine(t, "cvt")
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 200; i++ {
			if _, err := w.Write([]byte(strings.Repeat("x", 1024))); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(50 * time.Millisecond)
		}
	}))
	defer slow.Close()
	target := strings.TrimPrefix(slow.URL, "http://")
	servePins(t, "shell", "kube-context")
	s.do(request{Op: "create", Vault: "t"})
	s.do(request{Op: "unlock", Vault: "t"})
	addPlugins(t, s, "t", "shell", "kube-context")
	if r := s.do(request{Op: "approve-hosts", Vault: "t", Hosts: []string{target}}); !r.OK {
		t.Fatal(r.Error)
	}
	// The download runs in the background in the vault (it needs 10 s).
	ok, out := sh(s, "t", `( exec 3<>/dev/tcp/127.0.0.1/3128; printf 'CONNECT %s HTTP/1.1\r\n\r\n' "$1" >&3; head -1 <&3 >/dev/null; head -2 <&3 >/dev/null
printf 'GET / HTTP/1.0\r\nHost: x\r\n\r\n' >&3; cat <&3 | wc -c > /tmp/got; echo done >> /tmp/got ) >/dev/null 2>&1 &
echo started`, target)
	if !ok || out != "started" {
		t.Fatalf("download: %q", out)
	}
	time.Sleep(2 * time.Second)
	t0 := time.Now()
	// Removing Kubernetes (with its kubeconfig) drops its approved addresses.
	if r := s.do(request{Op: "plugin-remove", Vault: "t", Provider: "kube-context", Confirm: true}); !r.OK {
		t.Fatalf("remove: %+v", r)
	}
	var got string
	for time.Since(t0) < 8*time.Second {
		if _, got = sh(s, "t", "cat /tmp/got 2>/dev/null"); strings.HasSuffix(got, "done") {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Logf("download cut after %v: %q", time.Since(t0).Round(time.Millisecond), got)
	if !strings.HasSuffix(got, "done") {
		t.Fatal("the open tunnel survived its rule's removal")
	}
	if n := strings.Fields(got)[0]; n == "" || len(n) >= 6 {
		t.Fatalf("too much came through: %s bytes", n)
	}
	if st := connectStatus(s, "t", target); !strings.HasPrefix(st, "HTTP/1.1 403") {
		t.Fatalf("a new tunnel after the rule was removed: %q", st)
	}
	cut := false
	for _, e := range s.do(request{Op: "audit"}).Audit {
		if e.Event == "vault.network" && e.Detail["target"] == target && strings.Contains(e.Detail["error"], "rule was removed") {
			cut = true
		}
	}
	if !cut {
		t.Fatal("the cut isn't in the audit log")
	}
	s.do(request{Op: "lock", Vault: "t"})
}

// A vault made by the previous build (base image, tools installed for it)
// boots on the new path with its data intact: its plugins show "Reinstall
// needed", its sign-ins, SSH key and files stay, and its git setup is read
// as presets. The fixture is a CV_HOME made with the previous build's
// images (CV_OLD_VAULT_HOME; not in the repo).
func TestOldVaultMigratesInRealVault(t *testing.T) {
	src := os.Getenv("CV_OLD_VAULT_HOME")
	if src == "" {
		t.Skip("set CV_OLD_VAULT_HOME to a vault home made by the previous build")
	}
	vaultImages(t)
	home, _ := os.MkdirTemp("/tmp", "cvm")
	t.Cleanup(func() { os.RemoveAll(home) })
	if out, err := exec.Command("cp", "-cR", src+"/.", home).CombinedOutput(); err != nil { // APFS clone: the fixture stays as it was
		t.Fatalf("copy fixture: %v %s", err, out)
	}
	t.Setenv("CV_HOME", home)
	testAllowRun = true
	vault.Use(&fake.Store{})
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	goEngine(t, inR, inW, outR, outW, platform.StartVault)
	s := &session{t: t, in: inW, out: bufio.NewScanner(outR)}
	if r := s.do(request{Op: "unlock", Vault: "old"}); !r.OK {
		t.Fatalf("unlock the old vault: %+v", r)
	}
	r := s.do(request{Op: "plugins", Vault: "old"})
	if !r.OK || len(r.Plugins) != 2 || r.Plugins[0].ID != "github-cli" || !r.Plugins[0].Reinstall || len(r.Runtimes) != 0 {
		t.Fatalf("old vault's plugins: %+v %+v", r.Plugins, r.Runtimes)
	}
	set := false
	for _, e := range s.do(request{Op: "audit"}).Audit {
		if e.Event == "vault.plugin" && strings.Contains(e.Detail["event"], "github-cli 2.108.0: tools from a build with a base image set aside") {
			set = true
		}
	}
	if !set {
		t.Fatal("the set-aside tools aren't in the audit log")
	}
	// The SSH key made in the old vault is still there.
	r = s.do(request{Op: "git-keys", Vault: "old"})
	if !r.OK || len(r.Output) != 1 || !strings.HasPrefix(r.Output[0], "ssh-ed25519 ") {
		t.Fatalf("old SSH key: %+v", r)
	}
	// Its git setup (github.com, token from gh) is read as the GitHub preset.
	g := s.do(request{Op: "git-https", Vault: "old"}).Git
	if g == nil || len(g.Entries) != 1 || g.Entries[0].Preset != "github" || g.Entries[0].Token != "gh" || g.Alias != "vault-github:" {
		t.Fatalf("old git setup: %+v", g)
	}
	// Reinstall: the tools come back on the new path; the sign-in stayed.
	servePins(t, "github-cli", "shell")
	if r := s.do(request{Op: "plugin-update", Vault: "old", Provider: "github-cli"}); !r.OK {
		t.Fatalf("reinstall: %+v", r)
	}
	s.do(request{Op: "github-status", Vault: "old"})
	t.Logf("gh auth status after migration: %q", s.lines)
	if !strings.Contains(strings.Join(s.lines, " "), "old-fixture") {
		t.Fatalf("gh's sign-in from the old vault is gone: %q", s.lines)
	}
	// The files: every byte as the old build wrote it.
	addPlugins(t, s, "old", "shell")
	ok, out := sh(s, "old", "cd /root && sha256sum -c blob.sha && cat marker.txt && ls -a /root/.cv/tools")
	t.Logf("old vault's files: %q", out)
	if !ok || !strings.Contains(out, "blob.bin: OK\nmarker.txt: OK\nmade-by-the-old-build-42") {
		t.Fatalf("old vault's data: %q", out)
	}
	// The set-aside copy is deleted at the next boot.
	s.do(request{Op: "lock", Vault: "old"})
	s.do(request{Op: "unlock", Vault: "old"})
	if ok, out := sh(s, "old", "ls -a /root/.cv/tools | grep -c pre-runtimes; gh --version | head -1"); !ok || out != "0\ngh version 2.108.0 (2026-12-16)" {
		t.Fatalf("after a second boot: %q", out)
	}
	s.do(request{Op: "lock", Vault: "old"})
}
