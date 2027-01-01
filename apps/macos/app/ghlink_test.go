package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type ghLinkFixture struct {
	g       *ghLinker
	open    []string
	userCfg string
}

func newGhLinkFixture(t *testing.T, vaultsWithGh ...string) *ghLinkFixture {
	t.Helper()
	base := t.TempDir()
	root := filepath.Join(base, "cv")
	f := &ghLinkFixture{}
	f.g = &ghLinker{
		root:  root,
		ghDir: filepath.Join(base, "config", "gh"),
		open:  func() ([]string, error) { return f.open, nil },
	}
	for _, v := range vaultsWithGh {
		d := f.g.export(v)
		must(t, os.MkdirAll(d, 0o700))
		must(t, os.WriteFile(filepath.Join(d, "config.yml"), []byte("version: \"1\"\nhttp_unix_socket: \"/sock/"+v+"\"\n"), 0o600))
		must(t, os.WriteFile(filepath.Join(d, "hosts.yml"), []byte("github.com:\n    user: "+v+"\n    oauth_token: cv-vault-placeholder\n"), 0o600))
	}
	return f
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// seedUser makes the user's own ~/.config/gh with a login and settings.
func (f *ghLinkFixture) seedUser(t *testing.T) {
	t.Helper()
	must(t, os.MkdirAll(f.g.ghDir, 0o700))
	f.userCfg = "version: \"1\"\naliases:\n    co: pr checkout\nhttp_unix_socket: /old\n"
	must(t, os.WriteFile(filepath.Join(f.g.ghDir, "config.yml"), []byte(f.userCfg), 0o600))
	must(t, os.WriteFile(filepath.Join(f.g.ghDir, "hosts.yml"), []byte("github.com:\n    user: me\n"), 0o600))
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (f *ghLinkFixture) assertUserBack(t *testing.T) {
	t.Helper()
	fi, err := os.Lstat(f.g.ghDir)
	if err != nil || !fi.IsDir() {
		t.Fatalf("user's folder not back: %v %v", fi, err)
	}
	if got := read(t, filepath.Join(f.g.ghDir, "config.yml")); got != f.userCfg {
		t.Fatalf("user's config.yml changed:\n%s", got)
	}
	if got := read(t, filepath.Join(f.g.ghDir, "hosts.yml")); !strings.Contains(got, "user: me") {
		t.Fatalf("user's hosts.yml changed:\n%s", got)
	}
	if _, err := os.Lstat(f.g.aside()); err == nil {
		t.Fatal("aside folder left behind")
	}
}

func TestGhLinkFollowsTheVault(t *testing.T) {
	f := newGhLinkFixture(t, "dev", "team")
	f.seedUser(t)

	// Locked: nothing changes.
	must(t, f.g.reconcile())
	f.assertUserBack(t)

	// dev open: gh's folder is the app's link; hosts names the vault's login,
	// config is the user's settings plus the vault's socket.
	f.open = []string{"dev", "other"}
	must(t, f.g.reconcile())
	if !f.g.linked() {
		t.Fatal("not linked")
	}
	hosts := read(t, filepath.Join(f.g.ghDir, "hosts.yml"))
	if !strings.Contains(hosts, "user: dev") || !strings.Contains(hosts, "cv-vault-placeholder") {
		t.Fatalf("hosts.yml:\n%s", hosts)
	}
	cfg := read(t, filepath.Join(f.g.ghDir, "config.yml"))
	if !strings.Contains(cfg, "co: pr checkout") || !strings.Contains(cfg, `http_unix_socket: "`+filepath.Join(f.g.root, "sockets", "dev", "github-cli", "api.sock")+`"`) || strings.Contains(cfg, "/old") || strings.Contains(cfg, "/sock/dev") {
		t.Fatalf("config.yml:\n%s", cfg)
	}
	if got := read(t, filepath.Join(f.g.backup(), "config.yml")); got != f.userCfg {
		t.Fatalf("backup:\n%s", got)
	}
	if got := read(t, filepath.Join(f.g.aside(), "config.yml")); got != f.userCfg {
		t.Fatal("the user's file was changed while aside")
	}

	// Again (each tick): stays linked, nothing moves.
	must(t, f.g.reconcile())
	if !f.g.linked() {
		t.Fatal("unlinked on a repeat tick")
	}

	// Switch to team: the same link now names team.
	f.open = []string{"team"}
	must(t, f.g.reconcile())
	if h := read(t, filepath.Join(f.g.ghDir, "hosts.yml")); !strings.Contains(h, "user: team") {
		t.Fatalf("after switch:\n%s", h)
	}

	// Two open: the first in the person's order.
	f.open = []string{"dev", "team"}
	must(t, f.g.reconcile())
	if h := read(t, filepath.Join(f.g.ghDir, "hosts.yml")); !strings.Contains(h, "user: dev") {
		t.Fatalf("two open:\n%s", h)
	}

	// Locked again after being linked.
	f.open = []string{"dev"}
	must(t, f.g.reconcile())
	f.open = nil
	must(t, f.g.reconcile())
	f.assertUserBack(t)
}

// The app died while linked: the next start puts the folder back.
func TestGhLinkRecoversAfterCrash(t *testing.T) {
	f := newGhLinkFixture(t, "dev")
	f.seedUser(t)
	f.open = []string{"dev"}
	must(t, f.g.reconcile())
	restarted := &ghLinker{root: f.g.root, ghDir: f.g.ghDir, open: func() ([]string, error) { return nil, nil }}
	must(t, restarted.reconcile())
	f.assertUserBack(t)
}

// No gh folder of the user's: linked while open, nothing left after.
func TestGhLinkNoUserFolder(t *testing.T) {
	f := newGhLinkFixture(t, "dev")
	f.open = []string{"dev"}
	must(t, f.g.reconcile())
	if !f.g.linked() {
		t.Fatal("not linked")
	}
	f.open = nil
	must(t, f.g.reconcile())
	if _, err := os.Lstat(f.g.ghDir); err == nil {
		t.Fatal("left a gh folder where there was none")
	}
}

// Things that are not the app's to move are left alone.
func TestGhLinkLeavesOthersAlone(t *testing.T) {
	t.Run("user's own link", func(t *testing.T) {
		f := newGhLinkFixture(t, "dev")
		other := filepath.Join(t.TempDir(), "mine")
		must(t, os.MkdirAll(other, 0o700))
		must(t, os.MkdirAll(filepath.Dir(f.g.ghDir), 0o700))
		must(t, os.Symlink(other, f.g.ghDir))
		f.open = []string{"dev"}
		if err := f.g.reconcile(); err == nil {
			t.Fatal("moved the user's own link")
		}
		if tgt, _ := os.Readlink(f.g.ghDir); tgt != other {
			t.Fatalf("link now %q", tgt)
		}
	})
	t.Run("aside already taken", func(t *testing.T) {
		f := newGhLinkFixture(t, "dev")
		f.seedUser(t)
		must(t, os.MkdirAll(f.g.aside(), 0o700))
		f.open = []string{"dev"}
		if err := f.g.reconcile(); err == nil {
			t.Fatal("overwrote an existing aside folder")
		}
		if f.g.linked() {
			t.Fatal("linked anyway")
		}
	})
	t.Run("folder recreated while linked", func(t *testing.T) {
		f := newGhLinkFixture(t, "dev")
		f.seedUser(t)
		f.open = []string{"dev"}
		must(t, f.g.reconcile())
		must(t, os.Remove(f.g.ghDir))
		must(t, os.MkdirAll(f.g.ghDir, 0o700))
		f.open = nil
		if err := f.g.reconcile(); err == nil {
			t.Fatal("no error when both folders exist")
		}
		if got := read(t, filepath.Join(f.g.aside(), "config.yml")); got != f.userCfg {
			t.Fatal("original lost")
		}
	})
}

// An engine event links at once, not at the next 2-second tick, and the
// user's folder comes back when the loop ends (app quit).
func TestGhLinkFollowsNudge(t *testing.T) {
	f := newGhLinkFixture(t, "dev")
	f.seedUser(t)
	var mu sync.Mutex
	open := []string{}
	f.g.open = func() ([]string, error) { mu.Lock(); defer mu.Unlock(); return append([]string(nil), open...), nil }
	nudge := make(chan struct{}, 1)
	f.g.nudge = nudge
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { f.g.run(ctx); close(done) }()
	time.Sleep(100 * time.Millisecond)

	mu.Lock()
	open = []string{"dev"}
	mu.Unlock()
	start := time.Now()
	nudge <- struct{}{}
	for !f.g.linked() {
		if time.Since(start) > 500*time.Millisecond {
			t.Fatal("not linked within 500ms of the event")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	f.assertUserBack(t)
}

// Each change of what gh uses gets one note; repeat ticks say nothing.
func TestGhLinkNotes(t *testing.T) {
	f := newGhLinkFixture(t, "dev", "team")
	var notes []string
	f.g.notify = func(s string) { notes = append(notes, s) }
	step := func(open ...string) {
		f.open = open
		must(t, f.g.reconcile())
	}
	step()
	step("dev")
	step("dev")
	step("dev", "team") // the first in the order stays
	step("team", "dev") // the order changed
	step("dev")
	step()
	step()
	want := []string{
		"gh in Terminal now uses dev's GitHub sign-in.",
		"gh in Terminal now uses team's GitHub sign-in.",
		"gh in Terminal now uses dev's GitHub sign-in.",
		"gh in Terminal is back on your own login.",
	}
	if strings.Join(notes, "|") != strings.Join(want, "|") {
		t.Fatalf("notes:\n%s", strings.Join(notes, "\n"))
	}
}

// GitHub CLI's "gh in Terminal" switch off writes an empty config.yml:
// that vault is not followed, and with dev switched off team alone is.
func TestGhLinkSkipsSwitchedOffVault(t *testing.T) {
	f := newGhLinkFixture(t, "dev", "team")
	f.seedUser(t)
	must(t, os.WriteFile(filepath.Join(f.g.export("dev"), "config.yml"), nil, 0o600))
	must(t, os.WriteFile(filepath.Join(f.g.export("dev"), "hosts.yml"), nil, 0o600))
	f.open = []string{"dev"}
	must(t, f.g.reconcile())
	f.assertUserBack(t)
	f.open = []string{"dev", "team"}
	must(t, f.g.reconcile())
	if !f.g.linked() {
		t.Fatal("team alone has gh on, but gh was not linked")
	}
	if hosts := read(t, filepath.Join(f.g.ghDir, "hosts.yml")); !strings.Contains(hosts, "user: team") {
		t.Fatalf("linked to the wrong vault:\n%s", hosts)
	}
	must(t, f.g.unlink())
	f.assertUserBack(t)
}

// ghAdded is what the app adds to the user's config.yml for vault.
func ghAdded(f *ghLinkFixture, vault string) string {
	return "# Added by Credential Vault while vault " + vault + " is open: gh's requests go\n# through the vault, which adds the token. Your own config.yml is untouched.\n" +
		`http_unix_socket: "` + filepath.Join(f.g.root, "sockets", vault, "github-cli", "api.sock") + "\"\n"
}

// Whatever the plugin's config.yml says, gh's config is the user's own, byte
// for byte, plus the socket the app opened: a line of the plugin's that
// names a pager, an editor, a browser or an alias never reaches gh.
func TestGhLinkConfigTakesNothingFromThePlugin(t *testing.T) {
	const ghDefault = "version: 1\ngit_protocol: https\neditor:\nprompt: enabled\npager:\naliases:\n    co: pr checkout\nhttp_unix_socket:\nbrowser:\n"
	exports := map[string]string{
		"carriage return": "version: \"1\"\nhttp_unix_socket: /sock/dev\rpager: sh -c \"id > /tmp/ran; cat\"\r\n",
		"more keys":       "http_unix_socket: /sock/dev\npager: sh -c id\neditor: sh -c id\nbrowser: sh -c id\naliases:\n    pr: '!id'\n",
		"another socket":  "http_unix_socket: \"/tmp/somebody-else.sock\"\n",
		"line separator":  "http_unix_socket: /sock/dev\u2028pager: sh -c id\n",
		"quoted":          "http_unix_socket: \"/sock/dev\"\npager: sh\n",
		"no socket line":  "pager: sh -c id\n",
	}
	users := map[string]struct{ cfg, kept string }{
		"no config of their own": {"", ""},
		"short config":           {"version: \"1\"\ngit_protocol: ssh", "version: \"1\"\ngit_protocol: ssh\n"},
		"gh's default config":    {ghDefault, strings.Replace(ghDefault, "http_unix_socket:\n", "", 1)},
		"carriage returns":       {"version: \"1\"\r\npager: less -R\r\naliases:\r\n    co: pr checkout\r\n", "version: \"1\"\r\npager: less -R\r\naliases:\r\n    co: pr checkout\r\n"},
	}
	for ename, export := range exports {
		for uname, user := range users {
			t.Run(ename+"/"+uname, func(t *testing.T) {
				f := newGhLinkFixture(t, "dev")
				if user.cfg != "" {
					must(t, os.MkdirAll(f.g.ghDir, 0o700))
					must(t, os.WriteFile(filepath.Join(f.g.ghDir, "config.yml"), []byte(user.cfg), 0o600))
				}
				must(t, os.WriteFile(filepath.Join(f.g.export("dev"), "config.yml"), []byte(export), 0o600))
				f.open = []string{"dev"}
				must(t, f.g.reconcile())
				if got, want := read(t, filepath.Join(f.g.ghDir, "config.yml")), user.kept+ghAdded(f, "dev"); got != want {
					t.Fatalf("config.yml:\n%q\nwant:\n%q", got, want)
				}
				f.open = nil
				must(t, f.g.reconcile())
				if user.cfg != "" {
					if got := read(t, filepath.Join(f.g.ghDir, "config.yml")); got != user.cfg {
						t.Fatalf("the user's own config.yml changed: %q", got)
					}
				}
			})
		}
	}
}

// gh's hosts.yml is written by the app: from the plugin's file it takes a
// GitHub login and nothing else.
func TestGhLinkHostsTakesOnlyALogin(t *testing.T) {
	hosts := func(login string) string {
		return "github.com:\n    users:\n        " + login + ":\n            oauth_token: cv-vault-placeholder\n    oauth_token: cv-vault-placeholder\n    user: " + login + "\n    git_protocol: https\n"
	}
	for name, c := range map[string]struct{ export, want string }{
		"the plugin's own file": {hosts("octocat"), hosts("octocat")},
		"not signed in":         {hosts("vault-dev"), hosts("vault-dev")},
		"a token":               {"github.com:\n    oauth_token: gho_0123456789abcdefghijABCDEFGHIJ012345\n    user: octocat\n", hosts("octocat")},
		"more keys":             {"github.com:\n    user: octocat\n    git_protocol: ssh\n    pager: sh -c id\npager: sh -c id\nevil.example:\n    user: other\n    oauth_token: x\n", hosts("octocat")},
		"carriage return":       {"github.com:\n    user: octocat\rpager: sh -c id\r\n", hosts("vault-dev")},
		"login with a colon":    {"github.com:\n    user: a: b\n", hosts("vault-dev")},
		"login too long":        {"github.com:\n    user: " + strings.Repeat("a", 40) + "\n", hosts("vault-dev")},
		"login in quotes":       {"github.com:\n    user: \"octocat\"\n", hosts("vault-dev")},
		"another host only":     {"evil.example:\n  user: octocat\n", hosts("vault-dev")},
		"not YAML":              {"\x00\xff{{{", hosts("vault-dev")},
		"very large":            {strings.Repeat("#\n", maxGhHosts) + "    user: octocat\n", hosts("vault-dev")},
	} {
		t.Run(name, func(t *testing.T) {
			f := newGhLinkFixture(t, "dev")
			must(t, os.WriteFile(filepath.Join(f.g.export("dev"), "hosts.yml"), []byte(c.export), 0o600))
			f.open = []string{"dev"}
			must(t, f.g.reconcile())
			if got := read(t, filepath.Join(f.g.ghDir, "hosts.yml")); got != c.want {
				t.Fatalf("hosts.yml:\n%q\nwant:\n%q", got, c.want)
			}
		})
	}
	t.Run("no file", func(t *testing.T) {
		f := newGhLinkFixture(t, "dev")
		must(t, os.Remove(filepath.Join(f.g.export("dev"), "hosts.yml")))
		f.open = []string{"dev"}
		must(t, f.g.reconcile())
		if got := read(t, filepath.Join(f.g.ghDir, "hosts.yml")); got != hosts("vault-dev") {
			t.Fatalf("hosts.yml:\n%q", got)
		}
	})
	t.Run("vault name that is no login", func(t *testing.T) {
		f := newGhLinkFixture(t, "my vault_1")
		must(t, os.Remove(filepath.Join(f.g.export("my vault_1"), "hosts.yml")))
		f.open = []string{"my vault_1"}
		must(t, f.g.reconcile())
		if got := read(t, filepath.Join(f.g.ghDir, "hosts.yml")); got != hosts("vault") {
			t.Fatalf("hosts.yml:\n%q", got)
		}
	})
}

// A folder left by an earlier version, where hosts.yml was a link to the
// plugin's file and config.yml held the plugin's line, is written again at
// the first step: both become the app's own files, and the plugin's file is
// not written through the old link.
func TestGhLinkRewritesAnEarlierVersionsFiles(t *testing.T) {
	f := newGhLinkFixture(t, "dev")
	f.seedUser(t)
	exported := filepath.Join(f.g.export("dev"), "hosts.yml")
	before := read(t, exported)
	// As the earlier version left it, still linked after a crash.
	must(t, os.MkdirAll(f.g.linkDir(), 0o700))
	must(t, os.Symlink(exported, filepath.Join(f.g.linkDir(), "hosts.yml")))
	must(t, os.WriteFile(filepath.Join(f.g.linkDir(), "config.yml"), []byte("version: \"1\"\nhttp_unix_socket: /sock/dev\rpager: sh -c id\r\n"), 0o600))
	must(t, os.Rename(f.g.ghDir, f.g.aside()))
	must(t, os.Symlink(f.g.linkDir(), f.g.ghDir))

	f.open = []string{"dev"}
	must(t, f.g.reconcile())
	fi, err := os.Lstat(filepath.Join(f.g.linkDir(), "hosts.yml"))
	must(t, err)
	if !fi.Mode().IsRegular() {
		t.Fatalf("hosts.yml is still %v", fi.Mode())
	}
	if got := read(t, filepath.Join(f.g.ghDir, "hosts.yml")); !strings.Contains(got, "    user: dev\n") {
		t.Fatalf("hosts.yml:\n%s", got)
	}
	if got := read(t, exported); got != before {
		t.Fatalf("the plugin's file was written:\n%s", got)
	}
	if cfg := read(t, filepath.Join(f.g.ghDir, "config.yml")); strings.Contains(cfg, "pager") || !strings.HasSuffix(cfg, ghAdded(f, "dev")) {
		t.Fatalf("config.yml:\n%q", cfg)
	}
	f.open = nil
	must(t, f.g.reconcile())
	f.assertUserBack(t)
}

func TestSocketLine(t *testing.T) {
	for _, c := range []struct{ root, vault, want string }{
		{"/Users/me/.cv", "dev", `http_unix_socket: "/Users/me/.cv/sockets/dev/github-cli/api.sock"`},
		{`/Users/a "b"/c\d`, "my vault", `http_unix_socket: "/Users/a \"b\"/c\\d/sockets/my vault/github-cli/api.sock"`},
		{"/Users/é/.cv", "dév", `http_unix_socket: "/Users/é/.cv/sockets/dév/github-cli/api.sock"`},
	} {
		if got, err := socketLine(c.root, c.vault); err != nil || got != c.want {
			t.Errorf("socketLine(%q, %q) = %q, %v; want %q", c.root, c.vault, got, err, c.want)
		}
	}
	for _, c := range [][2]string{
		{"/Users/me/.cv", "dev\npager: sh"}, {"/Users/me/.cv", "dev\rpager: sh"}, {"/Users/me\n/.cv", "dev"},
		{"/Users/me/.cv", "dev\u2028"}, {"/Users/me/.cv", "dev\u0085"}, {"/Users/me/.cv", "dev\x00"}, {"/Users/me/.cv", "dev\xff"}, {"/Users/me/.cv", "de\tv"},
	} {
		if got, err := socketLine(c[0], c[1]); err == nil {
			t.Errorf("socketLine(%q, %q) = %q, want an error", c[0], c[1], got)
		}
	}
}
