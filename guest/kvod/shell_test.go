//go:build fakes

package kvod

import (
	"bufio"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/fakes/kevaso"
)

func (l *lab) kevasoFile(name string) string { return filepath.Join(l.dir, "home", ".kevaso", name) }

// kvo is the tool in the vault's shell.
func (l *lab) kvo(name string) *kevaso.Kvo {
	l.t.Helper()
	kvo, err := kevaso.OpenKvo(l.kevasoFile("config.yaml"), name)
	if err != nil {
		l.t.Fatal(err)
	}
	return kvo
}

// homeIsClean checks everything the tool finds in the vault's home: this
// user's alone, and without a secret.
func (l *lab) homeIsClean() {
	l.t.Helper()
	files := 0
	err := filepath.WalkDir(filepath.Join(l.dir, "home"), func(path string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := e.Info()
		if err != nil {
			return err
		}
		if fi.Mode().Perm()&0o077 != 0 && path != filepath.Join(l.dir, "home") {
			l.t.Errorf("%s: %v", path, fi.Mode())
		}
		if e.IsDir() {
			return nil
		}
		files++
		raw, err := os.ReadFile(path)
		l.noSecret(path, string(raw))
		return err
	})
	if err != nil || files == 0 {
		l.t.Fatalf("%d files, %v", files, err)
	}
	if fi, err := os.Stat(l.d.shell); err != nil || fi.Mode().Perm() != 0o600 {
		l.t.Errorf("the shell's socket: %v %v", fi, err)
	}
}

func watchIn(t *testing.T, kvo *kevaso.Kvo) *bufio.Reader {
	t.Helper()
	resp, err := kvo.Get("/apis/kevaso/v1/namespaces/demo/silos?watch=true")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	r := bufio.NewReader(resp.Body)
	if _, err := r.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	return r
}

// The shell in the vault uses the sign-ins whatever the switch for the
// computer says, and gets no more through the proxy than the computer does.
func TestShell(t *testing.T) {
	l := newLab(t)
	if why := l.signIn(l.kev.Login(l.kev.Addr()), "home", l.kev.Invite("dev", false)); why != "" {
		t.Fatal(why)
	}
	l.homeIsClean()
	kvo := l.kvo("home")
	works := func(when string) {
		t.Helper()
		resp, err := kvo.Get("/apis/kevaso/v1/namespaces/demo/silos")
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		defer resp.Body.Close()
		if b, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusOK || !strings.Contains(string(b), `"web"`) {
			t.Fatalf("%s: %d %s", when, resp.StatusCode, b)
		}
	}
	works("never switched on")
	if code, _, _ := l.do("GET", silos, ""); code != 403 {
		t.Fatalf("the computer, never switched on: %d", code)
	}
	if got, err := kvo.Exec("demo", "web", "hello"); err != nil || got != "hello" {
		t.Fatalf("exec: %q %v", got, err)
	}
	before := len(l.kev.Requests())
	for _, path := range []string{"/renew", "/oidc/token", "/oidc/revoke", "/enroll", "/admin/users", "/admin/invites", "/apis/../renew", "/apis/%2e%2e/renew"} {
		resp, err := kvo.Post(path, "{}")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Errorf("%s: %d", path, resp.StatusCode)
		}
	}
	if n := len(l.kev.Requests()); n != before {
		t.Fatalf("%d refused requests went on", n-before)
	}

	// Off ends what the computer has open, and not what the shell has.
	l.on(true)
	inShell := watchIn(t, kvo)
	resp, err := l.client().Get("http://vault" + silos + "?watch=true")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	l.wait("two watches", func() bool { return l.kev.Watches() == 2 })
	l.on(false)
	l.wait("the computer's watch to end", func() bool { return l.kev.Watches() == 1 })
	works("switched off")

	// Signing out ends the shell's too, and leaves it no context.
	if err := l.rpc("signOut", map[string]string{"name": "home"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := inShell.ReadString(0); err == nil {
		t.Fatal("the shell's watch stayed open")
	}
	l.wait("the shell's watch to end", func() bool { return l.kev.Watches() == 0 })
	if _, err := kevaso.OpenKvo(l.kevasoFile("config.yaml"), "home"); err == nil {
		t.Fatal("signed out, and the context is there")
	}
	resp, err = kvo.Get("/apis")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("signed out: %d", resp.StatusCode)
	}
}

// The current context in the shell is the only cluster, or the one chosen.
func TestShellContext(t *testing.T) {
	l := newLab(t)
	config := l.kevasoFile("config.yaml")
	current := func() string {
		t.Helper()
		raw, err := os.ReadFile(config)
		if err != nil {
			return err.Error()
		}
		for line := range strings.Lines(string(raw)) {
			if now, ok := strings.CutPrefix(line, "current-context: "); ok {
				return strings.Trim(strings.TrimSpace(now), `"`)
			}
		}
		return string(raw)
	}
	in := func(name string) {
		t.Helper()
		if why := l.signIn(l.kev.Login(l.kev.Addr()), name, l.kev.Invite("dev", false)); why != "" {
			t.Fatal(why)
		}
	}
	out := func(name string) {
		t.Helper()
		if err := l.rpc("signOut", map[string]string{"name": name}, nil); err != nil {
			t.Fatal(err)
		}
	}
	is := func(when, want string) {
		t.Helper()
		if got := current(); got != want {
			t.Fatalf("%s: %q, not %q", when, got, want)
		}
	}
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(l.kevasoFile("")); err == nil {
		t.Fatal("files before a sign-in")
	}
	in("1")
	is("the only one", "1")
	in("work")
	is("a second one", "1")
	write("current-context: work\ncontexts: {}\nnamespaces:\n    work: demo\n") // kvo ctx work, kvo ns demo
	l.stop()
	l.start()
	is("chosen, started again", "work")
	in("lab")
	out("work")
	is("the chosen one is gone", "")
	if raw, _ := os.ReadFile(config); !strings.Contains(string(raw), "work: demo") {
		t.Fatalf("kvo's own settings are gone: %s", raw)
	}
	out("lab")
	is("one is left", "1")
	// A context of the person's own, from a kvo login in the shell.
	write("current-context: mine\ncontexts:\n    mine:\n        server: https://192.0.2.1\n        login: true\n")
	in("lab")
	is("one of their own", "mine")
	// One of another program's file in config.d.
	write("current-context: theirs\n")
	in("lab3")
	out("lab3")
	l.stop()
	l.start()
	is("another program's", "theirs")
	write("current-context: [\n")
	in("lab2")
	if raw, _ := os.ReadFile(config); string(raw) != "current-context: [\n" {
		t.Fatalf("a file that cannot be read was replaced: %s", raw)
	}
	l.homeIsClean()
}

// kvoadm in the shell has a cluster folder of the vault's own for each cluster,
// and needs no switch for it either.
func TestShellAdmin(t *testing.T) {
	l := newLabOf(t, Plugin{Tool: "kvoadm", Tab: "Kevaso Admin", Admin: true})
	in := func(name string) {
		t.Helper()
		if why := l.signIn(l.kev.Login(l.kev.Addr(), "192.0.2.1:6443"), name, l.kev.Invite("root", true)); why != "" {
			t.Fatal(why)
		}
	}
	home := filepath.Join(l.dir, "home")
	folder := func(name string) string { return l.kevasoFile(filepath.Join("clusters", name)) }
	open := func(name string) *kevaso.Kvo {
		t.Helper()
		kvoadm, err := kevaso.OpenKvoadm(home, folder(name))
		if err != nil {
			t.Fatal(err)
		}
		return kvoadm
	}
	get := func(kvoadm *kevaso.Kvo, path string) (int, string) {
		t.Helper()
		resp, err := kvoadm.Get(path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	put := func(name, file, text string) {
		t.Helper()
		if err := os.MkdirAll(folder(name), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(folder(name), file), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(folder(name), "cluster.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	in("home")
	l.homeIsClean()
	if text := read("home"); !strings.Contains(text, "cluster: home\n") || !strings.Contains(text, "server: https://"+l.kev.Addr()+",https://192.0.2.1:6443\n") {
		t.Fatalf("the folder: %s", text)
	}
	kvoadm := open("home")
	if code, body := get(kvoadm, "/admin/users"); code != 200 || !strings.Contains(body, `"root"`) {
		t.Fatalf("never switched on: %d %s", code, body)
	}
	if code, _, _ := l.do("GET", "/clusters/home/admin/users", ""); code != 403 {
		t.Fatalf("the computer, never switched on: %d", code)
	}
	for _, path := range []string{"/admin/certs", "/admin/backup", "/admin/kms/recovery-key", "/admin/join-tokens", "/renew", "/oidc/token"} {
		if code, _ := get(kvoadm, path); code != 403 {
			t.Errorf("%s: %d", path, code)
		}
	}
	// A cluster the computer's switch leaves out, or puts off, stays in the shell.
	in("lab")
	watchIn(t, open("lab"))
	l.onFor("home")
	l.on(false)
	if code, _ := get(open("lab"), "/admin/users"); code != 200 || l.kev.Watches() != 1 {
		t.Fatalf("switched off: %d, %d watches", code, l.kev.Watches())
	}

	// What kvoadm host sync adds stays, whatever happens to other clusters.
	put("home", "cluster.yaml", read("home")+"hosts:\n    home1:\n        role: worker\n")
	put("home", "local.yaml", "{}\n") // kvoadm writes it with every change
	put("home", "kvo-admin.yaml", "current-context: home\n")
	if err := l.rpc("signOut", map[string]string{"name": "lab"}, nil); err != nil {
		t.Fatal(err)
	}
	l.stop()
	l.start()
	if text := read("home"); !strings.Contains(text, "home1:") {
		t.Fatalf("the hosts are gone: %s", text)
	}
	if _, err := os.Stat(folder("lab")); err == nil {
		t.Fatal("signed out of lab, and its folder is there")
	}
	if err := l.rpc("signOut", map[string]string{"name": "home"}, nil); err != nil {
		t.Fatal(err)
	}
	if left, _ := filepath.Glob(l.kevasoFile("cluster*/*")); len(left) != 0 {
		t.Fatalf("signed out: %v", left)
	}

	// A folder that was the vault's and is another cluster's now is the person's,
	// though the vault is still signed in under that name.
	const now = "cluster: turned\nserver: https://192.0.2.9:6443\nca: x\nhosts: {}\n"
	in("turned")
	put("turned", "cluster.yaml", now)
	put("turned", "kvo-admin.yaml", "current-context: turned\n")
	in("last")
	if read("turned") != now {
		t.Fatal("a folder the person changed was taken")
	}
	if _, err := os.Stat(filepath.Join(folder("turned"), "kvo-admin.yaml")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"last", "turned"} {
		if err := l.rpc("signOut", map[string]string{"name": name}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if read("turned") != now {
		t.Fatal("a sign-out took a folder the person changed")
	}

	// A folder of the person's own is left alone: another cluster's, or one with
	// a credential in it.
	const other = "cluster: other\nserver: https://192.0.2.9:6443\nca: x\n"
	put("other", "cluster.yaml", other)
	in("other")
	put("mine", "cluster.yaml", "ca: |\n    "+strings.ReplaceAll(strings.TrimSpace(string(l.kev.CA())), "\n", "\n    ")+"\n")
	put("mine", "local.yaml", "certificate: admin.crt\nkey: admin.key\n")
	in("mine")
	if _, err := kevaso.OpenKvoadm(home, folder("other")); err == nil || read("other") != other {
		t.Fatal("another cluster's folder was taken")
	}
	if _, err := kevaso.OpenKvoadm(home, folder("mine")); err == nil || strings.Contains(read("mine"), "server:") {
		t.Fatal("a folder with a credential was taken")
	}
	for _, name := range []string{"other", "mine"} {
		if err := l.rpc("signOut", map[string]string{"name": name}, nil); err != nil {
			t.Fatal(err)
		}
		read(name)
	}
}
