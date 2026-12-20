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

	// dev open: gh's folder is the app's link; hosts is the vault's export,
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
	if !strings.Contains(cfg, "co: pr checkout") || !strings.Contains(cfg, `http_unix_socket: "/sock/dev"`) || strings.Contains(cfg, "/old") {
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

	// Two open: ambiguous, so the user's own gh.
	f.open = []string{"dev", "team"}
	must(t, f.g.reconcile())
	f.assertUserBack(t)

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
	step("dev", "team")
	step("team")
	step()
	step()
	want := []string{
		"gh in Terminal now uses dev's GitHub sign-in.",
		"GitHub CLI is open in dev and team, so gh in Terminal uses your own login.",
		"gh in Terminal now uses team's GitHub sign-in.",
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
