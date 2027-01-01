package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// setOrder saves an order as SetVaultOrder does for these vaults.
func setOrder(t *testing.T, e *Engine, names ...string) {
	t.Helper()
	mac := ""
	if e.keys != nil {
		var err error
		if mac, err = e.keys.Sum(orderFile, orderData(names)); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.writeOrder(names, mac); err != nil {
		t.Fatal(err)
	}
}

// switchLab is an engine with a state key and a home of its own.
type switchLab struct {
	t    *testing.T
	e    *Engine
	appr *stubApprover
	home string
}

func newSwitchLab(t *testing.T, open ...string) *switchLab {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	l := &switchLab{t: t, home: home, appr: &stubApprover{result: biometric.Approved}}
	l.e = &Engine{root: filepath.Join(home, ".cv"), approver: l.appr, keys: statemac.NewEphemeral(), open: map[string]*session{}}
	for _, v := range open {
		l.e.open[v] = &session{}
	}
	return l
}

func (l *switchLab) call(plugin, vault, op string) string {
	l.t.Helper()
	r, err := protocol.NewRequest(protocol.NumberID(1), "macHookup", map[string]string{"op": op})
	if err != nil {
		l.t.Fatal(err)
	}
	raw, _ := l.e.hostMacHookup(context.Background(), vault, plugin, &manifest.Manifest{ID: plugin, Repository: manifest.OfficialRepository}, r)
	return string(raw)
}

func (l *switchLab) want(got, part string) {
	l.t.Helper()
	if !strings.Contains(got, part) {
		l.t.Fatalf("got %s, want %s", got, part)
	}
}

func (l *switchLab) write(path, body string) {
	l.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		l.t.Fatal(err)
	}
}

// A record counts for its own plugin and vault only, and only with the app's
// MAC.
func TestSwitchRecordsAreChecked(t *testing.T) {
	l := newSwitchLab(t)
	e := l.e
	if err := e.switchSet(gitPlugin, "dev", true); err != nil {
		t.Fatal(err)
	}
	if !e.switchOn(gitPlugin, "dev") || e.switchOn(gitPlugin, "prod") || e.switchOn(kubePlugin, "dev") {
		t.Fatal("not on for git in dev alone")
	}
	good, err := os.ReadFile(e.statePath(switchFile(gitPlugin, "dev")))
	if err != nil {
		t.Fatal(err)
	}
	for file, body := range map[string]string{
		switchFile(gitPlugin, "prod"): string(good), // another vault's
		switchFile(kubePlugin, "dev"): string(good), // another plugin's
		switchFile(azPlugin, "dev"):   `{"on":true}`,
		switchFile(azPlugin, "prod"):  `{"on":true,"mac":"00ff"}`,
		switchFile(azPlugin, "lab"):   "on",
	} {
		l.write(e.statePath(file), body)
	}
	if e.switchOn(gitPlugin, "prod") || e.switchOn(kubePlugin, "dev") || len(e.switchVaults(azPlugin)) != 0 {
		t.Fatal("a forged record is on")
	}
	if got := e.switchVaults(gitPlugin); !slices.Equal(got, []string{"dev"}) {
		t.Fatalf("git is on for %v", got)
	}
	// "Trust changed files" seals what is there.
	files, err := e.keys.RunAdopters()
	if err != nil || slices.Contains(files, switchFile(gitPlugin, "dev")) || !slices.Contains(files, switchFile(gitPlugin, "prod")) {
		t.Fatalf("sealed %v %v", files, err)
	}
	if !e.switchOn(gitPlugin, "prod") || !e.switchOn(azPlugin, "dev") || e.switchOn(azPlugin, "lab") {
		t.Fatal("not as the files say after trusting them")
	}
	e.keys = statemac.New() // before the first unlock
	e.keys.SetAdopted(true)
	if e.switchOn(gitPlugin, "dev") {
		t.Fatal("on without a key to check with")
	}
}

func TestVaultOrder(t *testing.T) {
	l := newSwitchLab(t)
	e := l.e
	all := []string{"work", "dev", "new", "home"}
	want := func(names ...string) {
		t.Helper()
		if got := e.inOrder(all); !slices.Equal(got, names) {
			t.Fatalf("order %v, want %v", got, names)
		}
	}
	want("dev", "home", "new", "work")
	setOrder(t, e, "work", "gone", "dev")
	want("work", "dev", "home", "new") // others last, by name
	e.orderDrop("work")
	want("dev", "home", "new", "work")
	setOrder(t, e, "work", "dev")
	good, _ := os.ReadFile(e.statePath(orderFile))
	for _, forged := range []string{`{"order":["new","work"]}`, `{"order":["new","work"],"mac":"00"}`, strings.Replace(string(good), `"work","dev"`, `"dev","work"`, 1), "x"} {
		l.write(e.statePath(orderFile), forged)
		want("dev", "home", "new", "work")
	}
	l.write(e.statePath(orderFile), string(good))
	want("work", "dev", "home", "new")
	e.open = map[string]*session{"dev": {}, "new": {}}
	if got := e.preferred(all); !slices.Equal(got, []string{"dev", "new", "work", "home"}) {
		t.Fatalf("preferred %v", got)
	}
}

// gitFile is an exported file with one host and, with key, a signing key.
func gitFile(vault, host, key string) string {
	text := "# vault " + vault + "\n[http \"http://127.0.0.1:1/" + vault + "/\"]\n\textraHeader = X-CV-Token: t\n" +
		"[url \"http://127.0.0.1:1/" + vault + "/" + host + "/\"]\n\tinsteadOf = https://" + host + "/\n"
	if key != "" {
		text += "[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = " + key + "\n"
	}
	return text
}

func TestGitSwitchPerVault(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git")
	}
	l := newSwitchLab(t, "dev", "prod")
	e := l.e
	path := filepath.Join(l.home, ".gitconfig")
	const mine = "[user]\n\tname = Lab\n"
	l.write(path, mine)
	l.write(e.gitVaultFile("dev"), gitFile("dev", "github.com", "key::dev"))
	l.write(e.gitVaultFile("prod"), gitFile("prod", "github.com", "key::prod"))
	// where git goes for github.com, and the key it signs with.
	run := func(args ...string) string {
		c := exec.Command(git, args...)
		c.Dir = l.home
		c.Env = []string{"HOME=" + l.home, "USERPROFILE=" + l.home, "GIT_CONFIG_NOSYSTEM=1", "PATH=" + os.Getenv("PATH"), "SystemRoot=" + os.Getenv("SystemRoot")}
		out, _ := c.Output()
		return strings.TrimSpace(string(out))
	}
	goes := func(url, key string) {
		t.Helper()
		if got := run("ls-remote", "--get-url", "https://github.com/a/b"); got != url {
			t.Fatalf("git goes to %q, want %q", got, url)
		}
		if got := run("config", "user.signingkey"); got != key {
			t.Fatalf("git signs with %q, want %q", got, key)
		}
	}
	own, dev, prod := "https://github.com/a/b", "http://127.0.0.1:1/dev/github.com/a/b", "http://127.0.0.1:1/prod/github.com/a/b"
	goes(own, "")
	l.want(l.call("git", "dev", "on"), `"state":"on"`)
	l.want(l.call("git", "prod", "get"), `"state":"off"`)
	goes(dev, "key::dev")
	l.want(l.call("git", "prod", "on"), `"state":"on"`)
	goes(dev, "key::dev")
	setOrder(t, e, "prod", "dev")
	e.follow()
	goes(prod, "key::prod")
	if got := e.ToolUses(); len(got) != 1 || got[0].Tool != "git" || got[0].Vault != "prod" || got[0].For != "github.com" || !slices.Equal(got[0].Over, []string{"dev"}) {
		t.Fatalf("uses %+v", got)
	}
	delete(e.open, "prod") // it locks: the next one takes over
	e.follow()
	goes(dev, "key::dev")
	e.open["prod"] = &session{}
	e.follow()
	l.want(l.call("git", "prod", "off"), `"state":"off"`)
	l.want(l.call("git", "dev", "get"), `"state":"on"`)
	goes(dev, "key::dev")
	// The block taken out by hand: off, and another vault's on is not dev's.
	l.write(path, mine)
	l.want(l.call("git", "dev", "get"), `"state":"off"`)
	l.want(l.call("git", "prod", "on"), `"state":"on"`)
	l.want(l.call("git", "dev", "get"), `"state":"off"`)
	goes(prod, "key::prod")
	if err := e.gitHookupDrop("prod"); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != mine {
		t.Fatalf("~/.gitconfig is %q", raw)
	}
	// Another copy of the app has the block: it is not this one's.
	theirs := mine + hookupBegin + "\n[include]\n\tpath = /elsewhere/git-hookup/config\n" + hookupEnd + "\n"
	l.write(path, theirs)
	l.want(l.call("git", "dev", "get"), `"state":"off"`)
	l.want(l.call("git", "dev", "off"), `"state":"off"`)
	if raw, _ := os.ReadFile(path); string(raw) != theirs {
		t.Fatalf("another copy's block was changed: %q", raw)
	}
}

// kubeFile is a vault's exported kubeconfig.
func kubeFile(t *testing.T, e *Engine, vault, mark string) string {
	t.Helper()
	name := vault + "/lab"
	return "# cv-shared: " + mark + "\napiVersion: v1\nkind: Config\nclusters:\n- name: " + name + "\n  cluster:\n    server: https://127.0.0.1:4101\n" +
		"contexts:\n- name: " + name + "\n  context:\n    cluster: " + name + "\n    user: " + name + "\nusers:\n- name: " + name + "\n  user: {}\ncurrent-context: " + name + "\n"
}

// clusters are the clusters kubectl sees, in order.
func (l *switchLab) clusters() []string {
	raw, err := os.ReadFile(filepath.Join(l.home, ".kube", "config"))
	if err != nil {
		l.t.Fatal(err)
	}
	var out []string
	_, list, _ := strings.Cut(string(raw), "clusters:\n")
	list, _, _ = strings.Cut(list, "contexts:")
	for _, line := range strings.Split(list, "\n") {
		if name, ok := strings.CutPrefix(line, "- name: "); ok {
			out = append(out, strings.TrimSuffix(strings.Trim(name, `"`), "/lab"))
		}
	}
	return out
}

func TestKubeSwitchPerVault(t *testing.T) {
	l := newSwitchLab(t, "dev", "prod")
	e := l.e
	for v := range e.open {
		l.write(filepath.Join(e.root, "channels", v, "kubernetes", "api", "port"), "4101\n")
		// The plugin's own switch is for the shared export, not for this one.
		l.write(e.kubeVaultFile(v), kubeFile(t, e, v, map[string]string{"dev": "off", "prod": "open"}[v]))
	}
	path := filepath.Join(l.home, ".kube", "config")
	l.write(path, "mine")
	sees := func(want ...string) {
		t.Helper()
		if got := l.clusters(); !slices.Equal(got, want) {
			t.Fatalf("kubectl sees %v, want %v", got, want)
		}
	}
	l.want(l.call("kubernetes", "dev", "on"), `"state":"on"`)
	l.want(l.call("kubernetes", "prod", "get"), `"state":"off"`)
	sees("dev")
	l.want(l.call("kubernetes", "prod", "on"), `"state":"on"`)
	sees("dev", "prod")
	setOrder(t, e, "prod", "dev")
	e.follow()
	sees("prod", "dev")
	delete(e.open, "prod")
	e.follow()
	sees("dev")
	l.want(l.call("kubernetes", "dev", "off"), `"state":"off"`)
	l.want(l.call("kubernetes", "prod", "get"), `"state":"on"`)
	sees()
	if err := e.kubeHookupDrop("prod"); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != "mine" {
		t.Fatalf("the person's file is %q", raw)
	}
	if runtime.GOOS == "windows" {
		return
	}
	// A link another program made switches nothing on, and goes.
	_ = os.Remove(path)
	if err := os.Symlink(e.kubeHookupFor(l.home).target, path); err != nil {
		t.Fatal(err)
	}
	l.want(l.call("kubernetes", "dev", "get"), `"state":"off"`)
	e.follow()
	if _, err := os.Lstat(path); err == nil {
		t.Fatal("the link stayed")
	}
}
