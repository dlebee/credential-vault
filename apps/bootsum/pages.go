package bootsum

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// The app's pages (HTML, scripts, styles) are files in the app's folder
// too, and a script put there runs in the app's own window. A packaged
// app is linked with one digest over all of them:
//
//	-X github.com/dlebee/credential-vault/apps/bootsum.pages=<sha256 hex>
//
// The digest is the SHA-256 of one line per file, sorted by path:
//
//	<sha256 hex of the file>  <path with forward slashes>\n
//
// which is what packaging/page-pin.sh prints with find, sort and shasum.

// pages is the link-time digest of the page files, as lowercase hex.
var pages string

// ErrNoPagePin means a packaged build was linked without its pages'
// digest.
var ErrNoPagePin = errors.New("this build does not know the pages it was made with")

// ErrPages means the page files are not the ones this build was made
// with.
var ErrPages = errors.New("the app's pages are not the ones this app was built with")

// skipped is a file Finder leaves in any folder it has shown. It is not
// part of the pages: not hashed, not loaded, never served.
const skipped = ".DS_Store"

// BuiltPages returns the digest this build's pages must have. nil with a
// nil error means a development build with none: its pages are served as
// they are.
func BuiltPages() (*[sha256.Size]byte, error) { return DecidePages(pages, Required) }

// DecidePages is BuiltPages for the given link-time value and kind of
// build.
func DecidePages(value string, required bool) (*[sha256.Size]byte, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		if required {
			return nil, ErrNoPagePin
		}
		return nil, nil
	}
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != sha256.Size {
		return nil, errors.New("bootsum: bad digest for the pages")
	}
	return (*[sha256.Size]byte)(raw), nil
}

// TreeDigest is the digest of a set of files by path (forward slashes,
// relative).
func TreeDigest(files map[string][]byte) ([sha256.Size]byte, error) {
	names := make([]string, 0, len(files))
	for name := range files {
		if name == "" || strings.ContainsAny(name, "\n\r\\") || strings.HasPrefix(name, "/") {
			return [sha256.Size]byte{}, fmt.Errorf("bootsum: a page file's name cannot be %q", name)
		}
		names = append(names, name)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, name := range names {
		sum := sha256.Sum256(files[name])
		fmt.Fprintf(h, "%s  %s\n", hex.EncodeToString(sum[:]), name)
	}
	return [sha256.Size]byte(h.Sum(nil)), nil
}

// Limits for ReadTree: a folder of pages is a few megabytes.
const (
	MaxTreeFiles = 4096
	MaxTreeBytes = 256 << 20
)

// ReadTree reads every file under dir into memory, once each, keyed by
// its path below dir with forward slashes. Anything that is neither a
// regular file nor a folder (a link, a pipe) is an error: it could not
// have been there when the digest was made.
func ReadTree(dir string) (map[string][]byte, error) {
	files := map[string][]byte{}
	var total int64
	var walk func(abs, rel string, depth int) error
	walk = func(abs, rel string, depth int) error {
		if depth > 32 {
			return fmt.Errorf("bootsum: %s is nested too deep", rel)
		}
		ents, err := os.ReadDir(abs)
		if err != nil {
			return err
		}
		for _, e := range ents {
			name := e.Name()
			at, below := filepath.Join(abs, name), name
			if rel != "" {
				below = rel + "/" + name
			}
			switch {
			case e.IsDir():
				if err := walk(at, below, depth+1); err != nil {
					return err
				}
			case name == skipped:
			case e.Type().IsRegular():
				if len(files) >= MaxTreeFiles {
					return errors.New("bootsum: too many page files")
				}
				b, err := readPlain(at, MaxTreeBytes-total)
				if err != nil {
					return fmt.Errorf("bootsum: %s: %w", below, err)
				}
				total += int64(len(b))
				files[below] = b
			default:
				return fmt.Errorf("bootsum: %s is not a file", below)
			}
		}
		return nil
	}
	if err := walk(dir, "", 0); err != nil {
		return nil, err
	}
	return files, nil
}

// readPlain reads one regular file of at most max bytes without following
// a link or waiting on a pipe put in its place.
func readPlain(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|openGuard, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if st.Size() > max {
		return nil, errors.New("the page files are too large")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("the page files are too large")
	}
	return b, nil
}

// LoadPages reads the pages under dir once and checks them against want.
// What it returns is what was checked: serve from it, not from dir.
func LoadPages(dir string, want [sha256.Size]byte) (map[string][]byte, error) {
	files, err := ReadTree(dir)
	if err != nil {
		return nil, fmt.Errorf("%w (%v)", ErrPages, err)
	}
	got, err := TreeDigest(files)
	if err != nil {
		return nil, fmt.Errorf("%w (%v)", ErrPages, err)
	}
	if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
		return nil, ErrPages
	}
	return files, nil
}
