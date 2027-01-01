package engine

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/spec/protocol"
)

type sshRig struct {
	t    *testing.T
	e    *Engine
	home string
	yes  bool
	deaf bool
	asks []string
	told []bool
	kept map[string]string // the id each vault's daemon keeps
}

func newSSHRig(t *testing.T) *sshRig {
	home := t.TempDir()
	keys := statemac.New()
	if err := keys.SetMaster([]byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	e := &Engine{root: filepath.Join(home, ".cv"), keys: keys, home: func() (string, error) { return home, nil }}
	if runtime.GOOS == "windows" {
		e.agentPipe = func(string, string, bool) error { return nil }
	}
	return &sshRig{t: t, home: home, yes: true, e: e, kept: map[string]string{}}
}

func (r *sshRig) call(vault, op string, hosts ...sshHost) string {
	r.t.Helper()
	req, err := protocol.NewRequest(protocol.NumberID(1), "macHookup", nil)
	if err != nil {
		r.t.Fatal(err)
	}
	raw, _ := r.e.sshMacHookup(vault, r.home, macHookupParams{Op: op, Hosts: hosts}, req,
		func(reason string) error {
			r.asks = append(r.asks, reason)
			if !r.yes {
				return errors.New("not approved")
			}
			return nil
		},
		func(w switchWord) (bool, error) {
			r.told = append(r.told, w.On)
			if r.deaf {
				return false, errors.New("no answer")
			}
			if w.New || !w.On {
				r.kept[vault] = w.ID
			}
			return w.On && w.ID != "" && r.kept[vault] == w.ID, nil
		})
	return string(raw)
}

func (r *sshRig) want(got string, parts ...string) {
	r.t.Helper()
	for _, p := range parts {
		if !strings.Contains(got, p) {
			r.t.Fatalf("got %s, want %s in it", got, p)
		}
	}
}

func (r *sshRig) config() string { return filepath.Join(r.home, ".ssh", "config") }

func (r *sshRig) read(path string) string {
	raw, _ := os.ReadFile(path)
	return string(raw)
}

func (r *sshRig) write(text string) {
	r.t.Helper()
	if err := os.MkdirAll(filepath.Dir(r.config()), 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(r.config(), []byte(text), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// files are all files under dir.
func files(dir string) []string {
	var out []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(dir, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	return out
}

func sshPublic(k ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

func testHost(t *testing.T, host, key string) sshHost {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return sshHost{host, key, sshPublic(k)}
}

// settings is what ssh itself makes of the config for host.
func (r *sshRig) settings(host string) map[string][]string {
	r.t.Helper()
	name := "ssh"
	if runtime.GOOS == "windows" { // not the one of Git for Windows, which takes no C:/ path
		name = filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH", "ssh.exe")
	}
	bin, err := exec.LookPath(name)
	if err != nil {
		r.t.Skip("no ssh")
	}
	out, err := exec.Command(bin, "-F", r.config(), "-G", host).CombinedOutput()
	if err != nil {
		r.t.Fatalf("ssh -G %s: %v\n%s", host, err, out)
	}
	got := map[string][]string{}
	for l := range strings.Lines(string(out)) {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		got[k] = append(got[k], v)
	}
	return got
}

const sshMine = "Host *\n  IdentityAgent ~/other.sock\n  ForwardAgent yes\n\nHost prod\n  HostName 192.0.2.9\n  User deploy"

func TestSSHHookupOnAndOff(t *testing.T) {
	r := newSSHRig(t)
	r.write(sshMine)
	gh, wild := testHost(t, "github.com", "git"), testHost(t, "*.lab.example", "lab")
	prod := testHost(t, "prod", "git")

	r.want(r.call("work", "sync", gh), `"state":"off"`, `"file":"~/.ssh/config"`)
	r.yes = false
	r.want(r.call("work", "on", gh), "not approved")
	if r.read(r.config()) != sshMine || slices.Contains(r.told, true) {
		t.Fatal("changed without an approval")
	}
	r.yes = true
	r.want(r.call("work", "on", gh, wild), `"state":"on"`)
	r.want(r.asks[1], "vault work", "~/.ssh/config", "while it is open")
	if !r.told[len(r.told)-1] {
		t.Fatal("the daemon was not told")
	}
	if got := r.read(r.config()); !strings.HasPrefix(got, sshBegin+"\nInclude ") || !strings.HasSuffix(got, sshMine) {
		t.Fatalf("the person's config:\n%s", got)
	}
	asked := len(r.asks)
	r.want(r.call("work", "sync", gh, wild, prod), `"state":"on"`)
	r.want(r.call("work", "on", gh, wild, prod), `"state":"on"`)
	if len(r.asks) != asked {
		t.Fatal("asked again")
	}

	if runtime.GOOS != "windows" {
		sock := filepath.Join(r.e.root, "sockets", "work", "ssh", "agent.sock")
		for host, key := range map[string]string{"github.com": "git", "a.lab.example": "lab", "prod": "git"} {
			got := r.settings(host)
			if got["identityagent"][0] != sock || got["identitiesonly"][0] != "yes" || got["forwardagent"][0] != "no" ||
				!slices.Equal(got["identityfile"], []string{filepath.Join(r.e.root, "ssh", "keys", "work", key)}) {
				t.Errorf("%s: %v %v %v %v", host, got["identityagent"], got["identitiesonly"], got["forwardagent"], got["identityfile"])
			}
		}
		if got := r.settings("prod"); got["user"][0] != "deploy" || got["hostname"][0] != "192.0.2.9" {
			t.Errorf("the person's settings for prod: %v %v", got["user"], got["hostname"])
		}
		if got := r.settings("gitlab.com"); got["identityagent"][0] == sock || got["identitiesonly"][0] != "no" || got["forwardagent"][0] != "yes" {
			t.Errorf("a server that was not chosen: %v", got["identityagent"])
		}
	}

	// A second vault.
	nas := testHost(t, "nas.lab.example", "k")
	r.want(r.call("home", "on", nas), `"state":"on"`)
	if runtime.GOOS != "windows" {
		if got := r.settings("nas.lab.example"); !strings.Contains(got["identityagent"][0], "/home/") || len(got["identityfile"]) != 1 {
			t.Errorf("a server of its own under another vault's pattern: %v", got["identityfile"])
		}
	}
	// A server of two vaults: the first open one in the person's order has it.
	r.want(r.call("home", "sync", nas, testHost(t, "github.com", "k")), `"state":"on"`)
	server := func(want string) {
		t.Helper()
		r.e.follow()
		config := r.read(filepath.Join(r.e.sshDir(r.home), "config"))
		if strings.Count(config, `originalhost "github.com`) != 1 {
			t.Fatalf("github.com is not there once:\n%s", config)
		}
		_, block, _ := strings.Cut(config, `originalhost "github.com`)
		block, _, _ = strings.Cut(block, "\nMatch")
		if !strings.Contains(block, "/keys/"+want+"/") {
			t.Fatalf("github.com is not vault %s's:\n%s", want, config)
		}
	}
	server("home") // none is open and no order was chosen: by name
	setOrder(t, r.e, "work", "home")
	server("work")
	r.e.open = map[string]*session{"home": {}}
	server("home")
	r.e.open["work"] = &session{}
	server("work")
	r.e.open = nil

	r.want(r.call("work", "off"), `"state":"off"`)
	if got := files(filepath.Join(r.e.sshDir(r.home), "keys")); !slices.Equal(got, []string{"home/k.pub"}) {
		t.Fatalf("keys left: %v", got)
	}
	if err := r.e.sshHookupDrop("home"); err != nil {
		t.Fatal(err)
	}
	if got := r.read(r.config()); got != sshMine {
		t.Fatalf("not what it was:\n%s", got)
	}
	// The order of the vaults is not ssh's.
	_ = os.Remove(r.e.statePath(orderFile))
	_ = os.RemoveAll(r.e.statePath(switchesDir))
	if got := files(r.home); !slices.Equal(got, []string{".ssh/config"}) {
		t.Fatalf("left behind: %v", got)
	}
}

func TestSSHHookupMakesTheConfig(t *testing.T) {
	r := newSSHRig(t)
	r.want(r.call("work", "on"), `"state":"on"`) // no servers yet
	if fi, err := os.Stat(r.config()); err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("%v %v", fi, err)
	}
	r.want(r.call("work", "off"), `"state":"off"`)
	if got := files(r.home); len(got) != 0 {
		t.Fatalf("left behind: %v", got)
	}
}

func TestSSHHookupTrustsOnlyItsRecord(t *testing.T) {
	r := newSSHRig(t)
	h := testHost(t, "github.com", "git")
	r.want(r.call("work", "on", h), `"state":"on"`)
	rec := r.e.sshRecordPath("work")

	// Another vault's record does not count here.
	if err := os.WriteFile(r.e.sshRecordPath("home"), []byte(r.read(rec)), 0o600); err != nil {
		t.Fatal(err)
	}
	r.told = nil
	r.want(r.call("home", "sync", h), `"state":"off"`)
	if slices.Contains(r.told, true) {
		t.Fatal("a copied record turned a switch on")
	}
	// Nor does one that was changed.
	if err := os.WriteFile(rec, []byte(strings.ReplaceAll(r.read(rec), "github.com", "gitlab.com")), 0o600); err != nil {
		t.Fatal(err)
	}
	r.told = nil
	r.want(r.call("work", "sync", h), `"state":"off"`)
	if slices.Contains(r.told, true) || len(files(r.e.sshDir(r.home))) != 0 {
		t.Fatalf("a changed record: told %v, files %v", r.told, files(r.e.sshDir(r.home)))
	}
	// The line taken out by hand is the switch turned off.
	r.want(r.call("work", "on", h), `"state":"on"`)
	r.write("Host mine\n")
	r.told = nil
	r.want(r.call("work", "sync", h), `"state":"off"`)
	if slices.Contains(r.told, true) || r.read(r.config()) != "Host mine\n" {
		t.Fatal("put back what the person took out")
	}
}

// A vault that is destroyed before any unlock: the state key is not in memory,
// and the other vaults keep their servers.
func TestSSHHookupDropWithoutTheKey(t *testing.T) {
	r := newSSHRig(t)
	r.want(r.call("work", "on", testHost(t, "a.example", "a")), `"state":"on"`)
	r.want(r.call("home", "on", testHost(t, "b.example", "b")), `"state":"on"`)
	r.e.keys = statemac.New()
	if err := r.e.sshHookupDrop("work"); err != nil {
		t.Fatal(err)
	}
	if got := r.read(filepath.Join(r.e.sshDir(r.home), "config")); strings.Contains(got, "a.example") || !strings.Contains(got, "b.example") {
		t.Fatalf("config:\n%s", got)
	}
}

func TestSSHHookupRefusesText(t *testing.T) {
	r := newSSHRig(t)
	good := testHost(t, "a.example", "k")
	for what, h := range map[string]sshHost{
		"a line in the name":   {"a\n\tProxyCommand x", "k", good.Public},
		"two names":            {"a b", "k", good.Public},
		"everything":           {"*", "k", good.Public},
		"a path as the key":    {"a", "../../x", good.Public},
		"a line after the key": {"a", "k", good.Public + "\nProxyCommand x"},
		"a comment":            {"a", "k", good.Public + " me"},
		"options":              {"a", "k", `command="x" ` + good.Public},
		"no key":               {"a", "k", "x"},
	} {
		if got := r.call("work", "on", h); !strings.Contains(got, "invalid macHookup params") {
			t.Errorf("%s: %s", what, got)
		}
	}
	r.want(r.call("work", "on", good, good), "invalid macHookup params")
	if len(r.asks) != 0 || len(files(r.home)) != 0 {
		t.Fatal("something was asked or written")
	}
	r.e.root = filepath.Join(r.home, `a"b`)
	if runtime.GOOS != "windows" {
		r.want(r.call("work", "on", good), "cannot have")
		if r.read(r.config()) != "" {
			t.Fatal("written")
		}
	}
}

// A record that is put back after the switch went off does not turn it on.
func TestSSHHookupOldRecord(t *testing.T) {
	r := newSSHRig(t)
	h := testHost(t, "a.example", "a")
	r.want(r.call("work", "on", h), `"state":"on"`)
	record, config, app := r.read(r.e.sshRecordPath("work")), r.read(r.config()), r.read(filepath.Join(r.e.sshDir(r.home), "config"))
	r.want(r.call("work", "off"), `"state":"off"`)
	for _, op := range []string{"sync", "on"} {
		if err := errors.Join(hookupWrite(r.e.sshRecordPath("work"), []byte(record)), hookupWrite(filepath.Join(r.e.sshDir(r.home), "config"), []byte(app))); err != nil {
			t.Fatal(err)
		}
		r.write(config)
		r.yes = false
		got := r.call("work", op, h)
		if op == "sync" {
			r.want(got, `"state":"off"`)
		} else {
			r.want(got, "not approved")
		}
		if r.told[len(r.told)-1] || len(r.e.sshVaults()) != 0 || strings.Contains(r.read(r.config()), "Include") {
			t.Fatalf("%s: told %v, records %v, config\n%s", op, r.told, r.e.sshVaults(), r.read(r.config()))
		}
	}
}

// With the line taken out by hand, on asks again.
func TestSSHHookupLineGoneThenOn(t *testing.T) {
	r := newSSHRig(t)
	h := testHost(t, "a.example", "a")
	r.want(r.call("work", "on", h), `"state":"on"`)
	r.write("Host mine\n")
	r.yes = false
	r.want(r.call("work", "on", h), "not approved")
	if r.read(r.config()) != "Host mine\n" || r.told[len(r.told)-1] {
		t.Fatalf("told %v, config %q", r.told, r.read(r.config()))
	}
}

// Names that differ in capitals are one server: with a dot they are always
// small, and aliases are compared without them.
func TestSSHHookupCapitals(t *testing.T) {
	r := newSSHRig(t)
	r.want(r.call("work", "on", testHost(t, "Prod", "a"), testHost(t, "a.lab.example", "a")), `"state":"on"`)
	setOrder(t, r.e, "work", "home")
	r.want(r.call("home", "on", testHost(t, "prod", "b")), `"state":"on"`)
	if got := strings.ToLower(r.read(filepath.Join(r.e.sshDir(r.home), "config"))); strings.Count(got, `"prod`) != 1 || strings.Contains(got, "/keys/home/") {
		t.Fatalf("prod is not vault work's alone:\n%s", got)
	}
	for _, name := range []string{"GitHub.com", "*.LAB.example", "FE80::1"} {
		r.want(r.call("home", "on", testHost(t, name, "b")), "invalid macHookup params")
	}
	r.want(r.call("home", "on", testHost(t, "nas", "b"), testHost(t, "NAS", "b")), "invalid macHookup params")
}

// However a name is typed, it is the server of the vault that has it.
func TestSSHHookupTypedCapitals(t *testing.T) {
	r := newSSHRig(t)
	r.write(sshMine)
	r.want(r.call("work", "on", testHost(t, "a.lab.example", "a"), testHost(t, "Nas", "a")), `"state":"on"`)
	r.want(r.call("home", "on", testHost(t, "*.lab.example", "b")), `"state":"on"`)
	for host, vault := range map[string]string{"a.lab.example": "work", "A.lab.example": "work", "a.LAB.example": "work", "nas": "work", "NAS": "work",
		"b.lab.example": "home", "B.Lab.Example": "home", "lab.example": "", "other.example": ""} {
		want := "/other.sock"
		if vault != "" {
			want = r.e.sshAgent(vault)
		}
		if got := r.settings(host)["identityagent"]; len(got) != 1 || !strings.HasSuffix(got[0], want) {
			t.Errorf("%s: %v, want %s", host, got, want)
		}
	}
}

// An on that fails, with a vault that then hears nothing, is settled by the
// next sync: on when the vault has the approval, else off.
func TestSSHHookupOnFails(t *testing.T) {
	r := newSSHRig(t)
	h := testHost(t, "a.example", "a")
	r.deaf = true
	r.want(r.call("work", "on", h), "no answer")
	r.deaf = false
	r.want(r.call("work", "sync", h), `"state":"off"`)
	if len(r.asks) != 1 || len(r.e.sshVaults()) != 0 || strings.Contains(r.read(r.config()), "Include") {
		t.Fatal("not settled")
	}
}

// Off is not said to be done while the vault still holds the approval.
func TestSSHHookupOffNotHeard(t *testing.T) {
	r := newSSHRig(t)
	h := testHost(t, "a.example", "a")
	r.want(r.call("work", "on", h), `"state":"on"`)
	r.deaf = true
	r.want(r.call("work", "off"), "still on")
	r.deaf = false
	if r.kept["work"] == "" || len(r.e.sshVaults()) != 1 || !strings.Contains(r.read(r.config()), "Include") {
		t.Fatal("half off")
	}
	r.want(r.call("work", "off"), `"state":"off"`)
	if r.kept["work"] != "" || len(r.e.sshVaults()) != 0 {
		t.Fatal("not off")
	}
}

// A data folder that ssh's config cannot name is refused without servers too.
func TestSSHHookupFolderName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no such names")
	}
	r := newSSHRig(t)
	r.e.root = filepath.Join(r.home, `x" "y`)
	r.want(r.call("work", "on"), "cannot have")
	if r.read(r.config()) != "" {
		t.Fatal(r.read(r.config()))
	}
}

// A link to a file that is not there yet stays the person's link.
func TestSSHHookupLinkToNothing(t *testing.T) {
	r := newSSHRig(t)
	r.write("")
	target := filepath.Join(r.home, "dotfiles-ssh")
	if err := errors.Join(os.Remove(r.config()), os.Symlink(target, r.config())); err != nil {
		t.Skip(err)
	}
	r.want(r.call("work", "on"), `"state":"on"`)
	r.want(r.call("work", "off"), `"state":"off"`)
	if to, err := os.Readlink(r.config()); err != nil || to != target || r.read(target) != "" {
		t.Fatalf("link %q %v, file %q", to, err, r.read(target))
	}
}

func TestSSHPublicOK(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rs, _ := rsa.GenerateKey(rand.Reader, 4096)
	good := []string{testHost(t, "a", "a").Public}
	for _, k := range []any{&ec.PublicKey, &rs.PublicKey} {
		pub, err := ssh.NewPublicKey(k)
		if err != nil {
			t.Fatal(err)
		}
		good = append(good, sshPublic(pub))
	}
	for _, g := range good {
		if !sshPublicOK(g) {
			t.Errorf("refused %s", g)
		}
		kind, text, _ := strings.Cut(g, " ")
		for _, bad := range []string{"", kind, kind + " ", text, g + " me", g + "\n", g + "\nHost *", " " + g, kind + "  " + text, kind + " " + text[:40] + "\n" + text[40:],
			"command=\"x\" " + g, "ssh-dss " + text, "x " + text, kind + " AAAA", strings.ReplaceAll(g, "=", "") + "!", "ssh-rsa " + strings.Repeat("A", 9000)} {
			if sshPublicOK(bad) {
				t.Errorf("took %q", bad)
			}
		}
	}
}
