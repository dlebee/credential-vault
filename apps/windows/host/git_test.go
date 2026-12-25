//go:build windows && vmtest && fakes

package host_test

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/apps/windows/host"
	"github.com/dlebee/credential-vault/apps/windows/install"
	"github.com/dlebee/credential-vault/apps/windows/link"
)

func (w *world) eventually(what string, ok func() bool) {
	w.t.Helper()
	for end := time.Now().Add(15 * time.Second); !ok(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			w.t.Fatal("never: " + what)
		}
	}
}

// unlock opens a vault. An installed service is tested in a VM, where the
// vaults' own VMs crash or hang now and then for want of proper nesting.
func (p *page) unlock(vault string) {
	p.t.Helper()
	for i := 0; ; i++ {
		_, err := p.try("vault.unlock", map[string]any{"vault": vault})
		if err == nil {
			return
		}
		if !installed || i == 30 {
			p.t.Fatal(err)
		}
		p.t.Logf("unlock again: %v", err)
	}
}

func contents(p string) string { b, _ := os.ReadFile(p); return string(b) }

// TestGit signs a commit with a key that is only in a vault: the git plugin in
// the VM, its agent channel, the person's own git config and the cv helper.
func TestGit(t *testing.T) {
	w := newWorld(t, "git")
	helper := filepath.Join(w.data, "cv.exe")
	if installed {
		helper = filepath.Join(install.Default().Program, install.HelperExe)
	} else if out, err := exec.Command("go", "build", "-o", helper, "../../../cmd/cv").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	mine := filepath.Join(w.home, ".gitconfig")
	before := contents(mine)
	if !installed {
		before = "[user]\n\tname = Me\n\temail = me@example.com\n"
		if err := os.WriteFile(mine, []byte(before), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p := w.open()
	if !installed || p.state("signer") == "none" {
		if s, _ := p.w.State(context.Background()); !s.SetupDone {
			w.setUp(p)
		}
		p.do("vault.create", map[string]any{"name": "signer", "unlockFor": "1h", "memoryMB": 512, "cpus": 1})
	}
	p.unlock("signer")
	p.install("signer", "git")
	event := func(e map[string]any) {
		t.Helper()
		p.do("plugin.event", map[string]any{"vault": "signer", "plugin": "git", "event": e})
	}
	view := func() string {
		return string(p.do("plugin.view", map[string]any{"vault": "signer", "plugin": "git"}))
	}
	event(map[string]any{"kind": "click", "id": "make-key-btn"})
	event(map[string]any{"kind": "submit", "id": "make-key", "values": map[string]any{"key-name": "work"}})
	w.eventually("the key is made", func() bool { v := view(); return strings.Contains(v, "ed25519") && !strings.Contains(v, `"progress"`) })
	id := regexp.MustCompile(`"rows":\[\{[^]]*?"id":"([^"]+)"`).FindStringSubmatch(view())
	if id == nil {
		t.Fatalf("no key in %s", view())
	}
	event(map[string]any{"kind": "select", "id": "ssh-keys", "rows": []string{id[1]}})
	event(map[string]any{"kind": "click", "id": "use-key"})
	event(map[string]any{"kind": "toggle", "id": "use-on-mac", "on": true})
	w.eventually("the person's git config includes the vault's", func() bool { return strings.Contains(contents(mine), "path = ") })
	export := regexp.MustCompile(`(?m)path = "?([^"\r\n]+)`).FindStringSubmatch(contents(mine))
	t.Logf("the person's config:\n%s", contents(mine))
	var pub string
	own := filepath.Join(filepath.Dir(strings.ReplaceAll(export[1], `\\`, `\`)), "signer.gitconfig")
	w.eventually("the vault's git config signs", func() bool {
		m := regexp.MustCompile(`(?m)signingkey = "?([^"\r\n]+)`).FindStringSubmatch(contents(own))
		if m == nil || !strings.Contains(contents(own), "gpgsign = true") {
			return false
		}
		pub = strings.ReplaceAll(m[1], `\\`, `\`)
		return true
	})
	t.Logf("the vault's config:\n%s", contents(own))
	if !strings.HasPrefix(contents(mine), before) {
		t.Fatalf("the person's own settings changed:\n%s", contents(mine))
	}

	dir := t.TempDir()
	env := os.Environ()
	if !installed {
		env = append(env, "CV_ROOT="+p.root(), "GIT_CONFIG_GLOBAL="+mine, "GIT_CONFIG_NOSYSTEM=1")
	}
	run := func(name string, args ...string) (string, error) {
		c := exec.Command(name, args...)
		c.Dir, c.Env = dir, env
		out, err := c.CombinedOutput()
		return string(out), err
	}
	text, keyFile := filepath.Join(dir, "text"), filepath.Join(dir, "key.pub")
	if err := os.WriteFile(keyFile, []byte(pub+"\n"), 0o600); err != nil { // as git does
		t.Fatal(err)
	}
	if err := os.WriteFile(text, []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := run(helper, "-Y", "sign", "-n", "git", "-f", keyFile, text); err != nil {
		t.Fatalf("sign: %v\n%s", err, out)
	}
	if !strings.Contains(contents(text+".sig"), "BEGIN SSH SIGNATURE") {
		t.Fatal("no signature")
	}
	git, err := exec.LookPath("git")
	if err == nil {
		for _, a := range [][]string{{"init", "-q"}, {"add", "text"}, {"commit", "-qm", "signed"}} {
			if out, err := run(git, a...); err != nil {
				t.Fatalf("git %q: %v\n%s", a, err, out)
			}
		}
		if out, _ := run(git, "cat-file", "commit", "HEAD"); !strings.Contains(out, "BEGIN SSH SIGNATURE") {
			t.Fatalf("the commit is not signed:\n%s", out)
		}
	} else if !installed {
		t.Fatal(err)
	}

	p.do("vault.lock", map[string]any{"vault": "signer"})
	if out, err := run(helper, "-Y", "sign", "-n", "git", "-f", keyFile, text); err == nil {
		t.Fatalf("signed with a locked vault: %s", out)
	}
	p.unlock("signer")
	off := map[string]any{"vault": "signer", "plugin": "git", "event": map[string]any{"kind": "toggle", "id": "use-on-mac", "on": false}}
	for i := 0; ; i++ {
		_, err := p.try("plugin.event", off)
		if err == nil {
			break
		}
		if !installed || i == 10 {
			t.Fatal(err)
		}
		t.Logf("the VM stopped: %v", err) // see unlock
		p.unlock("signer")
	}
	w.eventually("the person's git config is as before", func() bool { return strings.TrimSpace(contents(mine)) == strings.TrimSpace(before) })
}

const strangerEnv = "CV_TEST_STRANGER"

// TestStranger: a program of the same person that is not the app gets no
// connection. It is a copy of this one, so only its place differs.
func TestStranger(t *testing.T) {
	if pipe := os.Getenv(strangerEnv); pipe != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		w, err := host.Open(ctx, pipe, nil, host.Desktop{Message: func([]byte) {}})
		if err == nil {
			_, err = w.State(ctx)
		}
		if err == nil {
			os.Exit(42)
		}
		return
	}
	w := newWorld(t)
	exe := filepath.Join(t.TempDir(), "Credential Vault.exe")
	from, err := os.Open(w.exe)
	if err != nil {
		t.Fatal(err)
	}
	defer from.Close()
	to, err := os.Create(exe)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(to, from); err != nil {
		t.Fatal(err)
	}
	_ = to.Close()
	c := exec.Command(exe, "-test.run=^TestStranger$")
	c.Env = append(os.Environ(), strangerEnv+"="+w.pipe)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("a stranger was let in: %v\n%s", err, out)
	}
	w.open() // and the app still is
}

// TestInstalledRights: what an ordinary program of the person may do to the
// installed service.
func TestInstalledRights(t *testing.T) {
	if !installed {
		t.Skip("needs the installed app")
	}
	l := install.Default()
	w := newWorld(t)
	p := w.open()
	root := p.root()
	if _, err := os.ReadDir(l.Data); err == nil {
		t.Error("the data folder can be listed")
	}
	if _, err := os.ReadDir(root); err == nil {
		t.Error("the person's folder can be listed")
	}
	for _, dir := range []string{l.Data, root, filepath.Join(root, "run"), l.Program} {
		if f, err := os.Create(filepath.Join(dir, "planted")); err == nil {
			_ = f.Close()
			t.Errorf("a file can be planted in %s", dir)
		}
	}
	for _, args := range [][]string{{"stop", l.Service}, {"delete", l.Service}, {"config", l.Service, "start=", "disabled"}} {
		if out, err := exec.Command("sc.exe", args...).CombinedOutput(); err == nil {
			t.Errorf("sc %q worked: %s", args, out)
		}
	}
	if out, err := exec.Command("taskkill", "/f", "/im", install.ServiceExe).CombinedOutput(); err == nil {
		t.Errorf("the service can be killed: %s", out)
	}
	if _, err := link.Listen(l.Pipe, "S-1-1-0"); err == nil {
		t.Error("another program can listen beside the service")
	}
	var keys []string
	for _, vault := range []string{"prod", "signer"} {
		keys = append(keys, filepath.Join(root, "channels", vault, "ca.key"))
	}
	for _, f := range append(keys, filepath.Join(root, "identity.json"), filepath.Join(l.Data, "service.log")) {
		if _, err := os.ReadFile(f); err == nil {
			t.Errorf("%s can be read", f)
		}
	}
	if p.root() != root {
		t.Error("the service changed")
	}
}
