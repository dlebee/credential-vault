//go:build windows

package engine

import (
	"errors"
	"fmt"
	"os"
	"slices"

	"github.com/dlebee/credential-vault/core/winsec"
)

// A new file on Windows takes the rights of its folder, whatever its mode.
// Whoever opens it before it gets others keeps what they opened, so these
// have the right ones from the start.

// createLike makes the new file path with the access rights of old.
func createLike(old, path string, _ os.FileMode) (*os.File, error) {
	return winsec.CreateLike(old, path)
}

// createPrivate makes a file only the person can open.
func createPrivate(path string) (*os.File, error) { return winsec.CreatePrivate(path) }

// privateDir makes the app's own folder dir, for the person only. One that
// others could change is made anew, unless it holds more than names.
func privateDir(dir string, names ...string) error {
	err := winsec.PersonDir(dir)
	if !errors.Is(err, winsec.ErrOpenDir) {
		return err
	}
	if other := otherThan(dir, names); other != "" {
		return fmt.Errorf("%w, and %s in it is not the app's. Move that folder away, then try again", err, other)
	}
	// RemoveAll does not go through links.
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return winsec.PersonDir(dir)
}

// otherThan is something in dir that is not one of names, or "".
func otherThan(dir string, names []string) string {
	in, err := os.ReadDir(dir)
	if err != nil {
		return "something"
	}
	for _, e := range in {
		if !slices.Contains(names, e.Name()) {
			return e.Name()
		}
	}
	return ""
}
