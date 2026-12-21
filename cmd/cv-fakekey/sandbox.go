//go:build fakes

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// markerName and markerText identify a folder this bench made. The bench
// only ever empties a folder that holds exactly this marker.
const (
	markerName = ".cv-fakekey-sandbox"
	markerText = "credential-vault FAKE FIDO2 test bench: everything here is fake and safe to delete\n"
	nameStart  = "cv-fakekey-sandbox"
)

// defaultRoot is where a session lives unless -root says otherwise.
func defaultRoot() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".cache", nameStart), nil
}

// realRoots are the folders of the real app that the bench must never touch.
func realRoots() []string {
	var out []string
	if h, err := os.UserHomeDir(); err == nil {
		out = append(out, filepath.Join(h, ".cv"), filepath.Join(h, ".cv-rewrite-setup"), filepath.Join(h, "Library"), h)
	}
	if v := os.Getenv("CV_ROOT"); v != "" {
		out = append(out, v)
	}
	return out
}

// resolve follows symlinks in the part of p that exists.
func resolve(p string) string {
	p = filepath.Clean(p)
	rest := ""
	for {
		if r, err := filepath.EvalSymlinks(p); err == nil {
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(p)
		if parent == p {
			return filepath.Join(p, rest)
		}
		rest = filepath.Join(filepath.Base(p), rest)
		p = parent
	}
}

func within(child, parent string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && (rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))))
}

// checkRoot refuses any root that could be real data. It does not touch the
// disk beyond looking.
func checkRoot(root string, real []string) error {
	if !filepath.IsAbs(root) {
		return errors.New("the sandbox root must be an absolute path")
	}
	root = filepath.Clean(root)
	if !strings.HasPrefix(filepath.Base(root), nameStart) {
		return fmt.Errorf("the sandbox folder's name must start with %q", nameStart)
	}
	if fi, err := os.Lstat(root); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("the sandbox root is a symlink")
	}
	res := resolve(root)
	for _, r := range real {
		rr := resolve(r)
		// Inside a real folder, or a real folder inside it. Home itself and
		// Library are listed too: the sandbox may sit below them, not be them.
		if res == rr {
			return fmt.Errorf("%s is real app data", r)
		}
		if within(rr, res) {
			return fmt.Errorf("%s (real app data) is inside the sandbox root", r)
		}
		if (filepath.Base(r) == ".cv" || filepath.Base(r) == ".cv-rewrite-setup" || r == os.Getenv("CV_ROOT")) && within(res, rr) {
			return fmt.Errorf("the sandbox root is inside %s (real app data)", r)
		}
	}
	return nil
}

// prepare makes root an empty bench folder. A folder with anything in it
// and no marker is refused: it is not ours.
func prepare(root string, real []string) error {
	if err := checkRoot(root, real); err != nil {
		return err
	}
	fi, err := os.Lstat(root)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(root, 0o700); err != nil {
			return err
		}
	case err != nil:
		return err
	case !fi.IsDir():
		return errors.New("the sandbox root is not a folder")
	default:
		ents, err := os.ReadDir(root)
		if err != nil {
			return err
		}
		if len(ents) > 0 {
			b, err := os.ReadFile(filepath.Join(root, markerName))
			if err != nil || string(b) != markerText {
				return errors.New("the folder is not empty and is not a fake-key sandbox: refusing to use or empty it")
			}
			for _, e := range ents {
				if e.Name() == markerName {
					continue
				}
				if err := os.RemoveAll(filepath.Join(root, e.Name())); err != nil {
					return err
				}
			}
		}
	}
	return os.WriteFile(filepath.Join(root, markerName), []byte(markerText), 0o600)
}
