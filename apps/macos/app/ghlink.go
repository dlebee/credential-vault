package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/engine"
)

// gh on the Mac follows the vaults. While exactly one open vault has the
// GitHub CLI plugin, ~/.config/gh (gh's own folder) is a link to a folder
// the app owns, <root>/gh-link/config:
//
//   - hosts.yml names the vault's login and the placeholder token
//     cv-vault-placeholder. The real token never leaves the vault.
//   - config.yml is a copy of the user's config.yml with http_unix_socket
//     added, so gh sends every request to the vault's proxy, which swaps
//     the placeholder for the token.
//
// The app writes both itself. From the plugin's export it takes the login
// name only, and only when it has the form of a GitHub login: no text of
// the plugin's reaches a file gh reads.
//
// The user's folder is renamed to ~/.config/gh.credential-vault-original
// and never opened for writing; a copy of it is kept in
// <root>/gh-link/backup. When no such vault is open (locked, two open,
// app quitting, or the app's next start after a crash) the link is
// removed and the folder is renamed back. Anything that is not the app's
// own link is left alone.

// The link follows the vaults every ghLinkEvery, and every ghLinkFast for
// ghLinkBurst after an engine event.
const (
	ghLinkEvery = 2 * time.Second
	ghLinkFast  = 250 * time.Millisecond
	ghLinkBurst = 5 * time.Second
)

type ghLinker struct {
	root  string
	ghDir string
	// open lists the open vaults' names.
	open func() ([]string, error)
	// nudge, when set, asks for a step now (a vault or plugin changed).
	nudge <-chan struct{}
	// notify, when set, tells the user what gh now uses: called when the
	// link goes up, moves to another vault, or comes down.
	notify func(text string)
	// shown is what notify last said gh uses ("" your own, or a vault).
	shown string

	mu      sync.Mutex
	lastErr string
}

func newGhLinker(root string, open func() ([]string, error)) (*ghLinker, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		dir = filepath.Join(home, ".config")
	}
	return &ghLinker{root: root, ghDir: filepath.Join(dir, "gh"), open: open}, nil
}

func (g *ghLinker) stateDir() string { return filepath.Join(g.root, "gh-link") }
func (g *ghLinker) linkDir() string  { return filepath.Join(g.stateDir(), "config") }
func (g *ghLinker) backup() string   { return filepath.Join(g.stateDir(), "backup") }
func (g *ghLinker) aside() string    { return g.ghDir + ".credential-vault-original" }
func (g *ghLinker) export(vault string) string {
	return ghExport(g.root, vault)
}

// run follows the vaults until ctx ends, then puts the user's folder back.
func (g *ghLinker) run(ctx context.Context) {
	g.step()
	t := time.NewTicker(ghLinkFast)
	defer t.Stop()
	var last, burstUntil time.Time
	for {
		select {
		case <-ctx.Done():
			g.report(g.unlink())
			return
		case <-g.nudge:
			// A vault or plugin changed. The export lands a moment after
			// a vault opens, so look again quickly for a few seconds.
			burstUntil = time.Now().Add(ghLinkBurst)
			g.step()
			last = time.Now()
		case now := <-t.C:
			if now.Before(burstUntil) || now.Sub(last) >= ghLinkEvery {
				g.step()
				last = now
			}
		}
	}
}

func (g *ghLinker) step() { g.report(g.reconcile()) }

// report logs an error once, not every tick.
func (g *ghLinker) report(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg != "" && msg != g.lastErr {
		log.Printf("gh link: %s", msg)
	}
	g.lastErr = msg
}

func (g *ghLinker) reconcile() error {
	names, err := g.open()
	if err != nil {
		return g.unlink()
	}
	var withGh []string
	for _, n := range names {
		// With the switch off, gh stays on your own login for that vault.
		if servesGh(g.root, n) {
			withGh = append(withGh, n)
		}
	}
	if len(withGh) == 1 {
		if err := g.link(withGh[0]); err != nil {
			return err
		}
		g.tell(withGh[0], "gh in Terminal now uses "+withGh[0]+"'s GitHub sign-in.")
		return nil
	}
	if err := g.unlink(); err != nil {
		return err
	}
	if len(withGh) > 1 {
		g.tell("+"+strings.Join(withGh, ","), "GitHub CLI is open in "+strings.Join(withGh, " and ")+", so gh in Terminal uses your own login.")
	} else if g.shownVault() {
		g.tell("", "gh in Terminal is back on your own login.")
	} else {
		g.tell("", "") // quietly: gh was already on your own login
	}
	return nil
}

// shownVault reports whether the last note said gh uses a vault.
func (g *ghLinker) shownVault() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.shown != "" && !strings.HasPrefix(g.shown, "+")
}

// tell notifies when what gh uses changed since the last note.
func (g *ghLinker) tell(using, text string) {
	g.mu.Lock()
	changed := using != g.shown
	g.shown = using
	g.mu.Unlock()
	if changed && text != "" && g.notify != nil {
		g.notify(text)
	}
}

// linked reports whether ghDir is the app's own link.
func (g *ghLinker) linked() bool {
	t, err := os.Readlink(g.ghDir)
	return err == nil && t == g.linkDir()
}

func (g *ghLinker) link(vault string) error {
	exp := g.export(vault)
	sockLine, err := socketLine(g.root, vault)
	if err != nil {
		return err
	}
	hosts := ghHosts(ghLoginOf(filepath.Join(exp, "hosts.yml"), vault))
	if !g.linked() {
		if err := g.moveAside(); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(g.linkDir(), 0o700); err != nil {
		return err
	}
	user, _ := os.ReadFile(filepath.Join(g.aside(), "config.yml"))
	cfg := stripSocket(user)
	if len(cfg) > 0 && !bytes.HasSuffix(cfg, []byte("\n")) {
		cfg = append(cfg, '\n')
	}
	cfg = append(cfg, []byte("# Added by Credential Vault while vault "+vault+" is open: gh's requests go\n# through the vault, which adds the token. Your own config.yml is untouched.\n"+sockLine+"\n")...)
	if err := writeIfChanged(filepath.Join(g.linkDir(), "config.yml"), cfg); err != nil {
		return err
	}
	if err := writeIfChanged(filepath.Join(g.linkDir(), "hosts.yml"), hosts); err != nil {
		return err
	}
	if g.linked() {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(g.ghDir), 0o755); err != nil {
		return err
	}
	if err := os.Symlink(g.linkDir(), g.ghDir); err != nil {
		// Put the user's folder back rather than leave gh with none.
		_ = g.unlink()
		return fmt.Errorf("link %s: %w", g.ghDir, err)
	}
	return nil
}

// moveAside renames the user's gh folder out of the way, after copying it
// to the backup. A missing folder is fine. Something that is neither a
// folder nor missing (a link of the user's, a file) is left alone.
func (g *ghLinker) moveAside() error {
	fi, err := os.Lstat(g.ghDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a folder; leaving it as it is", g.ghDir)
	}
	if _, err := os.Lstat(g.aside()); err == nil {
		return fmt.Errorf("%s already exists; leaving %s as it is", g.aside(), g.ghDir)
	}
	if err := os.MkdirAll(g.stateDir(), 0o700); err != nil {
		return err
	}
	tmp := g.backup() + ".tmp"
	_ = os.RemoveAll(tmp)
	if err := copyTree(g.ghDir, tmp); err != nil {
		_ = os.RemoveAll(tmp)
		return fmt.Errorf("back up %s: %w", g.ghDir, err)
	}
	_ = os.RemoveAll(g.backup())
	if err := os.Rename(tmp, g.backup()); err != nil {
		return err
	}
	return os.Rename(g.ghDir, g.aside())
}

// unlink removes the app's link and renames the user's folder back.
func (g *ghLinker) unlink() error {
	if g.linked() {
		if err := os.Remove(g.ghDir); err != nil {
			return err
		}
	}
	if _, err := os.Lstat(g.aside()); err != nil {
		return nil
	}
	if _, err := os.Lstat(g.ghDir); err == nil {
		return fmt.Errorf("%s exists again; your original is still at %s", g.ghDir, g.aside())
	}
	return os.Rename(g.aside(), g.ghDir)
}

// socketLine is the http_unix_socket line for vault: the GitHub CLI plugin's
// api socket, at the path the app itself opened it. Nothing in it comes from
// the plugin.
func socketLine(root, vault string) (string, error) {
	sock := filepath.ToSlash(filepath.Join(root, "sockets", vault, "github-cli", "api.sock"))
	for _, r := range sock {
		// One line of YAML, whatever the folder or the vault is called.
		if r < 0x20 || r == 0x7f || r == 0x85 || r == 0x2028 || r == 0x2029 || r == utf8.RuneError {
			return "", fmt.Errorf("vault %s: the path of its socket for gh cannot be written in gh's config", strconv.Quote(vault))
		}
	}
	sock = strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(sock)
	return `http_unix_socket: "` + sock + `"`, nil
}

// ghLogin is the form of a GitHub login: safe in YAML as it is.
var ghLogin = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}$`)

// maxGhHosts bounds what is read of the plugin's hosts.yml.
const maxGhHosts = 64 << 10

// ghLoginOf is the login the plugin's exported hosts.yml names for
// github.com. It is the one thing read from that file, and only a value in
// the form of a GitHub login counts. Without one (not signed in, or a file
// that is not the plugin's usual one) gh gets a made-up name: the vault
// decides who gh really is, whatever this says.
func ghLoginOf(path, vault string) string {
	if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() && fi.Size() <= maxGhHosts {
		if b, err := os.ReadFile(path); err == nil {
			for _, l := range strings.Split(string(b), "\n") {
				if user, ok := strings.CutPrefix(l, "    user: "); ok && ghLogin.MatchString(user) {
					return user
				}
			}
		}
	}
	if name := "vault-" + vault; ghLogin.MatchString(name) {
		return name
	}
	return "vault"
}

// ghHosts is gh's hosts.yml for login: github.com, over https, with the
// placeholder where gh keeps a token.
func ghHosts(login string) []byte {
	return []byte("github.com:\n" +
		"    users:\n" +
		"        " + login + ":\n" +
		"            oauth_token: cv-vault-placeholder\n" +
		"    oauth_token: cv-vault-placeholder\n" +
		"    user: " + login + "\n" +
		"    git_protocol: https\n")
}

// stripSocket drops top-level http_unix_socket lines from a gh config.
func stripSocket(b []byte) []byte {
	var out []byte
	for _, l := range bytes.SplitAfter(b, []byte("\n")) {
		if bytes.HasPrefix(l, []byte("http_unix_socket:")) {
			continue
		}
		out = append(out, l...)
	}
	return out
}

func writeIfChanged(path string, body []byte) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, body) {
		if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() {
			return nil
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// copyTree copies regular files and folders (links are copied as links).
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		out := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			return os.MkdirAll(out, 0o700)
		case info.Mode()&fs.ModeSymlink != 0:
			t, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(t, out)
		case info.Mode().IsRegular():
			in, err := os.Open(p)
			if err != nil {
				return err
			}
			defer in.Close()
			f, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, in); err != nil {
				f.Close()
				return err
			}
			return f.Close()
		default:
			return nil
		}
	})
}

// eventTee is the engine as the bridge sees it, with Events copied: each
// event also nudges the gh link (without blocking), so gh follows a vault
// as soon as it opens, its plugins start, or it locks.
type eventTee struct {
	*engine.Engine
	out chan engine.Event
}

func newEventTee(eng *engine.Engine, nudge chan<- struct{}) *eventTee {
	t := &eventTee{Engine: eng, out: make(chan engine.Event, 256)}
	go func() {
		defer close(t.out)
		for ev := range eng.Events() {
			select {
			case nudge <- struct{}{}:
			default:
			}
			select {
			case t.out <- ev:
			default: // as the engine does: drop the newest when full
			}
		}
	}()
	return t
}

// Events is the bridge's copy of the engine's events.
func (t *eventTee) Events() <-chan engine.Event { return t.out }
