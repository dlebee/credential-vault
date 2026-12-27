package gitconfig

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ErrLocked means another program holds the lock of the config file: a
// git config command is running, or one crashed and left its lock file.
var ErrLocked = errors.New("gitconfig: the file is locked by another program")

// lockWait is how long Edit waits for another program's lock. A git
// config command holds it for milliseconds. A var for tests.
var lockWait = 3 * time.Second

// Target returns the file that path names: path itself, or what it links
// to when it is a symbolic link (a dotfile manager's ~/.gitconfig), also
// when that file does not exist yet. Writing to the target keeps the link.
func Target(path string) (string, error) {
	for range 8 {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			return path, nil
		}
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeSymlink == 0 {
			return path, nil
		}
		to, err := os.Readlink(path)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(to) {
			to = filepath.Join(filepath.Dir(path), to)
		}
		path = to
	}
	return "", fmt.Errorf("gitconfig: %s: too many links", path)
}

// Edit changes the git config file at path the way git does, so that it
// and a git config command running at the same moment cannot lose each
// other's change: the file's lock, <file>.lock, is created (it must not
// exist), the new text is written to it, and it is renamed over the file.
// The text is read and change is called while the lock is held. A path
// that is a symbolic link is followed and its target is written, so the
// link stays.
//
// change gets the file's text ("" when there is no file) and returns the
// new text. Returning the same text, or an error, leaves the file alone.
// The file keeps its mode (0644 for a new one).
func Edit(path string, change func(text string) (string, error)) (err error) {
	target, err := Target(path)
	if err != nil {
		return err
	}
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(target); err == nil {
		mode = fi.Mode().Perm()
	}
	lock := target + ".lock"
	var f *os.File
	for deadline := time.Now().Add(lockWait); ; {
		f, err = os.OpenFile(lock, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w: %s exists; if no git command is running, remove it", ErrLocked, lock)
		}
		time.Sleep(20 * time.Millisecond)
	}
	renamed := false
	defer func() {
		_ = f.Close()
		if !renamed {
			_ = os.Remove(lock)
		}
	}()
	raw, err := os.ReadFile(target)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	text, err := change(string(raw))
	if err != nil {
		return err
	}
	if text == string(raw) {
		return nil
	}
	if _, err := f.WriteString(text); err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(lock, target); err != nil {
		return err
	}
	renamed = true
	return nil
}
