package gitconfig

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func appendLine(line string) func(string) (string, error) {
	return func(text string) (string, error) { return text + line, nil }
}

// A config file that is a symbolic link stays one: the file it links to
// is the one written.
func TestEditWritesThroughALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need a privilege on Windows")
	}
	dir := t.TempDir()
	real := filepath.Join(dir, "dotfiles", "gitconfig")
	if err := os.MkdirAll(filepath.Dir(real), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(real, []byte("[user]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, ".gitconfig")
	if err := os.Symlink(filepath.Join("dotfiles", "gitconfig"), link); err != nil {
		t.Fatal(err)
	}
	if err := Edit(link, appendLine("[core]\n")); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was replaced by a file: %v %v", fi, err)
	}
	got, err := os.ReadFile(real)
	if err != nil || string(got) != "[user]\n[core]\n" {
		t.Fatalf("the linked file holds %q, %v", got, err)
	}
	if fi, _ := os.Stat(real); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode became %v", fi.Mode().Perm())
	}
	if _, err := os.Lstat(real + ".lock"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the lock file was left: %v", err)
	}

	// A link to a file that does not exist yet creates that file.
	fresh := filepath.Join(dir, "fresh")
	if err := os.Symlink(filepath.Join(dir, "dotfiles", "new"), fresh); err != nil {
		t.Fatal(err)
	}
	if err := Edit(fresh, appendLine("[core]\n")); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "dotfiles", "new")); err != nil || string(got) != "[core]\n" {
		t.Fatalf("the new linked file holds %q, %v", got, err)
	}
	if fi, err := os.Lstat(fresh); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link to a new file was replaced: %v %v", fi, err)
	}
}

// While another program holds the file's lock, as a running git config
// does, nothing is written; once it lets go, the edit goes through on what
// that program wrote.
func TestEditTakesGitsLock(t *testing.T) {
	old := lockWait
	lockWait = 150 * time.Millisecond
	defer func() { lockWait = old }()
	dir := t.TempDir()
	path := filepath.Join(dir, ".gitconfig")
	if err := os.WriteFile(path, []byte("[user]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lock := path + ".lock"
	if err := os.WriteFile(lock, []byte("[user]\n[alias]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	called := false
	err := Edit(path, func(text string) (string, error) {
		called = true
		return text + "[core]\n", nil
	})
	if !errors.Is(err, ErrLocked) || called {
		t.Fatalf("with the lock held: err %v, change called %v", err, called)
	}
	if got, _ := os.ReadFile(path); string(got) != "[user]\n" {
		t.Fatalf("the file changed under another program's lock: %q", got)
	}
	if got, _ := os.ReadFile(lock); string(got) != "[user]\n[alias]\n" {
		t.Fatalf("another program's lock file was touched: %q", got)
	}

	// The other program finishes as git does: its lock file becomes the file.
	lockWait = 3 * time.Second
	go func() {
		time.Sleep(100 * time.Millisecond)
		_ = os.Rename(lock, path)
	}()
	if err := Edit(path, appendLine("[core]\n")); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "[user]\n[alias]\n[core]\n" {
		t.Fatalf("the other program's change was lost: %q", got)
	}
}

// An edit that changes nothing, or fails, leaves the file and no lock.
func TestEditLeavesNoLock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".gitconfig")
	if err := Edit(path, func(text string) (string, error) { return text, nil }); err != nil {
		t.Fatal(err)
	}
	if err := Edit(path, func(string) (string, error) { return "", errors.New("no") }); err == nil {
		t.Fatal("the change's error was dropped")
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 0 {
		t.Fatalf("files left: %v", ents)
	}
	if err := Edit(path, appendLine("[core]\n")); err != nil {
		t.Fatal(err)
	}
	ents, _ = os.ReadDir(dir)
	if len(ents) != 1 || !strings.HasSuffix(ents[0].Name(), ".gitconfig") {
		t.Fatalf("files after an edit: %v", ents)
	}
}
