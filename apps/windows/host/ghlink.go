//go:build windows

package host

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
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

	"golang.org/x/sys/windows"
)

// gh on the PC follows the vaults. While exactly one open vault has the
// GitHub CLI plugin, gh's own folder (%AppData%\GitHub CLI) is a junction to a
// folder the app owns, <root>\gh-link\config:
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
// The user's folder is renamed to "GitHub CLI.credential-vault-original" and
// never opened for writing; a copy of it is kept in <root>\gh-link\backup.
// When no such vault is open (locked, two open, app quitting, or the app's
// next start after a crash) the junction is removed and the folder is renamed
// back. Anything that is not the app's own junction is left alone.
//
// What touches the user's folder runs with the user's rights (asUser); the
// app's own folder is out of their reach but readable.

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

	asUser func(func() error) error

	mu      sync.Mutex
	lastErr string
}

// followGh keeps gh's folder on the open vault. The returned function puts the
// person's own folder back.
func (a *app) followGh(nudge <-chan struct{}) func() {
	g := &ghLinker{root: a.cfg.Root, open: a.openVaults, nudge: nudge, asUser: a.asPerson,
		notify: func(text string) { a.br.Notify("gh.changed", map[string]string{"text": text}) }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Where gh's folder is, is known once the person's window came.
		for g.ghDir == "" {
			if home, err := a.home(); err == nil {
				g.ghDir = filepath.Join(home, "AppData", "Roaming", "GitHub CLI")
				break
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(ghLinkFast):
			}
		}
		g.run(ctx)
	}()
	return func() { cancel(); <-done }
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

// linked reports whether ghDir is the app's own junction.
func (g *ghLinker) linked() bool {
	var t string
	err := g.asUser(func() (err error) { t, err = os.Readlink(g.ghDir); return err })
	return err == nil && strings.EqualFold(filepath.Clean(t), g.linkDir())
}

func (g *ghLinker) exists(path string) error {
	return g.asUser(func() error { _, err := os.Lstat(path); return err })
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
	var user []byte
	_ = g.asUser(func() (err error) { user, err = os.ReadFile(filepath.Join(g.aside(), "config.yml")); return err })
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
	if err := g.asUser(func() error {
		if err := os.MkdirAll(filepath.Dir(g.ghDir), 0o755); err != nil {
			return err
		}
		return junction(g.linkDir(), g.ghDir)
	}); err != nil {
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
	var fi os.FileInfo
	err := g.asUser(func() (err error) { fi, err = os.Lstat(g.ghDir); return err })
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a folder; leaving it as it is", g.ghDir)
	}
	if g.exists(g.aside()) == nil {
		return fmt.Errorf("%s already exists; leaving %s as it is", g.aside(), g.ghDir)
	}
	files := map[string][]byte{}
	if err := g.asUser(func() error { return readTree(g.ghDir, files) }); err != nil {
		return fmt.Errorf("back up %s: %w", g.ghDir, err)
	}
	tmp := g.backup() + ".tmp"
	_ = os.RemoveAll(tmp)
	for rel, body := range files {
		p := filepath.Join(tmp, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(p, body, 0o600); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	_ = os.RemoveAll(g.backup())
	if err := os.Rename(tmp, g.backup()); err != nil {
		return err
	}
	return g.asUser(func() error { return os.Rename(g.ghDir, g.aside()) })
}

// unlink removes the app's junction and renames the user's folder back.
func (g *ghLinker) unlink() error {
	if g.linked() {
		if err := g.asUser(func() error { return os.Remove(g.ghDir) }); err != nil {
			return err
		}
	}
	if g.exists(g.aside()) != nil {
		return nil
	}
	if g.exists(g.ghDir) == nil {
		return fmt.Errorf("%s exists again; your original is still at %s", g.ghDir, g.aside())
	}
	return g.asUser(func() error { return os.Rename(g.aside(), g.ghDir) })
}

// maxGhFolder bounds the backup of gh's settings folder.
const maxGhFolder = 16 << 20

// readTree reads the regular files under dir.
func readTree(dir string, into map[string][]byte) error {
	total := 0
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		b, err := os.ReadFile(p)
		if total += len(b); err == nil && total > maxGhFolder {
			return errors.New("the folder is too large to back up")
		}
		into[rel] = b
		return err
	})
}

// junction makes name a junction to the folder target. Unlike a symlink it
// needs no special right.
func junction(target, name string) error {
	if err := os.Mkdir(name, 0o700); err != nil {
		return err
	}
	err := setJunction(target, name)
	if err != nil {
		_ = os.Remove(name)
	}
	return err
}

func setJunction(target, name string) error {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(n, windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	sub, err := windows.UTF16FromString(`\??\` + target)
	if err != nil {
		return err
	}
	shown, err := windows.UTF16FromString(target)
	if err != nil {
		return err
	}
	// REPARSE_DATA_BUFFER, mount point: offsets and lengths, then both names.
	le := binary.LittleEndian
	subLen, shownLen := uint16(2*(len(sub)-1)), uint16(2*(len(shown)-1))
	data := le.AppendUint16(nil, 0)
	data = le.AppendUint16(data, subLen)
	data = le.AppendUint16(data, subLen+2)
	data = le.AppendUint16(data, shownLen)
	for _, u := range append(sub, shown...) {
		data = le.AppendUint16(data, u)
	}
	buf := le.AppendUint32(nil, windows.IO_REPARSE_TAG_MOUNT_POINT)
	buf = le.AppendUint16(buf, uint16(len(data)))
	buf = append(le.AppendUint16(buf, 0), data...)
	var got uint32
	return windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &buf[0], uint32(len(buf)), nil, 0, &got, nil)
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
