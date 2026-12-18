package main

// "Use the vault's gh in Terminal": the app links this binary as
// ~/.cv/bin/gh and adds one line to the shell profile that puts ~/.cv/bin
// first on PATH. Like the ~/.gitconfig include lines (gitconfig.go), it only
// ever adds or removes its own line, marked with a comment; nothing else in
// the profile is touched. Check says what's missing, Fix makes it so,
// Remove takes both away.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/dlebee/credential-vault/src/core/vault"
)

const cliPathMark = "# credential-vault: vault CLIs (gh)"

func shimDir() string { return filepath.Join(vault.Home(), "bin") }

// shellProfiles: zsh's (ZDOTDIR or ~/.zshrc, macOS's default shell), and
// bash's ~/.bash_profile when it exists.
func shellProfiles() []string {
	home, _ := os.UserHomeDir()
	z := os.Getenv("ZDOTDIR")
	if z == "" {
		z = home
	}
	out := []string{filepath.Join(z, ".zshrc")}
	if _, err := os.Stat(filepath.Join(home, ".bash_profile")); err == nil {
		out = append(out, filepath.Join(home, ".bash_profile"))
	}
	return out
}

func cliPathLine() string {
	return `export PATH="` + shimDir() + `:$PATH" ` + cliPathMark
}

func readLines(p string) []string {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

// writeProfile replaces our line (or adds it, or removes it), keeping the
// rest of the file as it was, and its mode.
func writeProfile(p string, add bool) error {
	lines := readLines(p)
	var keep []string
	for _, l := range lines {
		if !strings.Contains(l, cliPathMark) {
			keep = append(keep, l)
		}
	}
	if add {
		keep = append(keep, cliPathLine())
	}
	if len(keep) == len(lines) && !add {
		return nil // nothing of ours there
	}
	mode := os.FileMode(0o644)
	if st, err := os.Stat(p); err == nil {
		mode = st.Mode().Perm()
	}
	text := strings.Join(keep, "\n")
	if text != "" {
		text += "\n"
	}
	tmp := p + ".cv-tmp"
	if err := os.WriteFile(tmp, []byte(text), mode); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func shimLinked(tool string) (bool, string) {
	l := filepath.Join(shimDir(), tool)
	target, err := os.Readlink(l)
	if err != nil {
		return false, "not installed"
	}
	if target != helperPath() {
		return false, "points at " + target + " (another copy of the app)"
	}
	return true, ""
}

// cliOn: the user turned it on (the shim link is there, even if stale).
func cliOn() bool {
	_, err := os.Lstat(filepath.Join(shimDir(), "gh"))
	return err == nil
}

func cliCheck() []checkItem {
	var items []checkItem
	add := func(n string, ok bool, detail string, fix bool) {
		items = append(items, checkItem{Name: n, OK: ok, Detail: detail, Fix: fix && !ok})
	}
	ok, why := shimLinked("gh")
	add("gh in "+shimDir(), ok, why, true)
	for _, p := range shellProfiles() {
		has := false
		for _, l := range readLines(p) {
			if l == cliPathLine() {
				has = true
			}
		}
		d := ""
		if !has {
			d = "PATH line missing: new Terminal windows won't use the vault's gh"
		}
		add("PATH line in "+p, has, d, true)
	}
	return items
}

func cliFix() error {
	if err := os.MkdirAll(shimDir(), 0o700); err != nil {
		return err
	}
	l := filepath.Join(shimDir(), "gh")
	os.Remove(l)
	if err := os.Symlink(helperPath(), l); err != nil {
		return err
	}
	var errs []error
	for _, p := range shellProfiles() {
		errs = append(errs, writeProfile(p, true))
	}
	return errors.Join(errs...)
}

func cliRemove() error {
	os.Remove(filepath.Join(shimDir(), "gh"))
	var errs []error
	for _, p := range shellProfiles() {
		errs = append(errs, writeProfile(p, false))
	}
	return errors.Join(errs...)
}
