package exports

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"unicode"

	"github.com/dlebee/credential-vault/core/dirsync"
)

// safeRel reports whether name is a relative export path that cannot
// escape the plugin directory. It does not consult the manifest.
func safeRel(name string) error {
	if name == "" || len(name) > maxRelBytes {
		return ErrTraversal
	}
	if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "\\") || strings.HasPrefix(name, "~") {
		return ErrTraversal
	}
	if strings.Contains(name, "\\") || strings.ContainsRune(name, 0) {
		return ErrTraversal
	}
	if strings.ContainsFunc(name, func(r rune) bool {
		return unicode.IsControl(r) || unicode.IsSpace(r)
	}) {
		return ErrTraversal
	}
	if filepath.IsAbs(name) {
		return ErrTraversal
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || part == "." || part == ".." {
			return ErrTraversal
		}
	}
	if pathCleanSlash(name) != name {
		return ErrTraversal
	}
	return nil
}

// pathCleanSlash cleans a slash-separated path without touching the
// platform separator, so a check on Windows matches the manifest.
func pathCleanSlash(name string) string {
	if name == "" {
		return ""
	}
	parts := strings.Split(name, "/")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		switch part {
		case "", ".":
			return name + "/."
		case "..":
			if len(out) == 0 {
				return ".."
			}
			out = out[:len(out)-1]
		default:
			out = append(out, part)
		}
	}
	return strings.Join(out, "/")
}

func (s *Store) full(plugin, name string) (string, error) {
	full := filepath.Join(s.root, plugin, filepath.FromSlash(name))
	rel, err := filepath.Rel(s.root, full)
	if err != nil {
		return "", fmt.Errorf("exports: path: %w", err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", ErrTraversal
	}
	plug := filepath.Join(s.root, plugin)
	under, err := filepath.Rel(plug, full)
	if err != nil {
		return "", fmt.Errorf("exports: path: %w", err)
	}
	if under == ".." || strings.HasPrefix(under, ".."+string(filepath.Separator)) {
		return "", ErrTraversal
	}
	return full, nil
}

// chain walks root/plugin/name one component at a time. A symlink at any
// component is [ErrSymlink]. When create is set, missing parent directories
// are created at 0700. The leaf file is not created.
func (s *Store) chain(plugin, name string, create bool) (string, error) {
	if err := s.checkRoot(); err != nil {
		return "", err
	}
	full, err := s.full(plugin, name)
	if err != nil {
		return "", err
	}
	parts := append([]string{plugin}, strings.Split(name, "/")...)
	cur := s.root
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		last := i == len(parts)-1
		info, err := os.Lstat(cur)
		if errors.Is(err, os.ErrNotExist) {
			if last {
				if create {
					return cur, nil
				}
				return "", err
			}
			if !create {
				return "", err
			}
			if err := os.Mkdir(cur, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
				return "", fmt.Errorf("exports: mkdir %s: %w", part, err)
			}
			info, err = os.Lstat(cur)
			if err != nil {
				return "", fmt.Errorf("exports: stat %s: %w", part, err)
			}
		} else if err != nil {
			return "", fmt.Errorf("exports: stat %s: %w", part, err)
		}
		if isLink(info) {
			return "", fmt.Errorf("%w: %s", ErrSymlink, part)
		}
		if last {
			if info.IsDir() {
				return "", fmt.Errorf("exports: %s is a directory", name)
			}
			if !info.Mode().IsRegular() {
				return "", fmt.Errorf("exports: %s is not a regular file", name)
			}
			return cur, nil
		}
		if !info.IsDir() {
			return "", fmt.Errorf("exports: %s is not a directory", part)
		}
		if create {
			if err := os.Chmod(cur, 0o700); err != nil {
				return "", fmt.Errorf("exports: chmod %s: %w", part, err)
			}
		}
	}
	return full, nil
}

func (s *Store) checkRoot() error {
	info, err := os.Lstat(s.root)
	if err != nil {
		return fmt.Errorf("exports: root: %w", err)
	}
	if isLink(info) {
		return fmt.Errorf("%w: root", ErrSymlink)
	}
	if !info.IsDir() {
		return fmt.Errorf("exports: root is not a directory")
	}
	return nil
}

func (s *Store) readExport(plugin, name string) ([]byte, error) {
	full, err := s.chain(plugin, name, false)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(full)
	if err != nil {
		return nil, err
	}
	if isLink(info) {
		return nil, fmt.Errorf("%w: %s", ErrSymlink, name)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("exports: %s is not a regular file", name)
	}
	if info.Size() > MaxFileBytes {
		return nil, fmt.Errorf("%w: %s is %d bytes", ErrTooLarge, name, info.Size())
	}
	f, err := os.Open(full)
	if err != nil {
		return nil, fmt.Errorf("exports: open %s: %w", name, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("exports: stat %s: %w", name, err)
	}
	if !os.SameFile(info, st) {
		return nil, fmt.Errorf("exports: %s changed while reading", name)
	}
	if st.Size() > MaxFileBytes {
		return nil, fmt.Errorf("%w: %s is %d bytes", ErrTooLarge, name, st.Size())
	}
	buf := make([]byte, st.Size())
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, fmt.Errorf("exports: read %s: %w", name, err)
	}
	return buf, nil
}

// writeAtomic replaces full by renaming a complete temp file in the same
// directory. The bytes are fsynced before the rename. full's parent must
// already exist and must not be a symlink.
func writeAtomic(full string, data []byte) error {
	if int64(len(data)) > MaxFileBytes {
		return fmt.Errorf("%w: %d bytes", ErrTooLarge, len(data))
	}
	dir := filepath.Dir(full)
	tmp, err := os.CreateTemp(dir, ".cvwrite-*")
	if err != nil {
		return fmt.Errorf("exports: temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return fmt.Errorf("exports: chmod temp: %w", err)
	}
	if err := writeFull(tmp, data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("exports: sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("exports: close: %w", err)
	}
	if err := os.Rename(tmpName, full); err != nil {
		return fmt.Errorf("exports: rename: %w", err)
	}
	cleanup = false
	if err := os.Chmod(full, 0o600); err != nil {
		return fmt.Errorf("exports: chmod: %w", err)
	}
	if err := syncDir(dir); err != nil {
		return err
	}
	return nil
}

func writeFull(f *os.File, data []byte) error {
	for len(data) > 0 {
		n, err := f.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return fmt.Errorf("exports: write: %w", err)
		}
		if n == 0 {
			return fmt.Errorf("exports: write: %w", io.ErrShortWrite)
		}
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("exports: open dir: %w", err)
	}
	syncErr := dirsync.Sync(d)
	closeErr := d.Close()
	if syncErr != nil && !ignorableDirSync(syncErr) {
		return fmt.Errorf("exports: sync dir: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("exports: close dir: %w", closeErr)
	}
	return nil
}

func ignorableDirSync(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	return errno == syscall.EINVAL || errno == syscall.EPERM
}

// removeExport deletes one regular file. A missing file is not an error
// and reports exists=false. A symlink is [ErrSymlink] and is left in place.
func (s *Store) removeExport(plugin, name string) (size int64, exists bool, err error) {
	full, err := s.chain(plugin, name, false)
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	info, err := os.Lstat(full)
	if errors.Is(err, os.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("exports: stat %s: %w", name, err)
	}
	if isLink(info) {
		return 0, false, fmt.Errorf("%w: %s", ErrSymlink, name)
	}
	if !info.Mode().IsRegular() {
		return 0, false, fmt.Errorf("exports: %s is not a regular file", name)
	}
	size = info.Size()
	if err := os.Remove(full); err != nil {
		return 0, false, fmt.Errorf("exports: remove %s: %w", name, err)
	}
	if err := syncDir(filepath.Dir(full)); err != nil {
		return 0, false, err
	}
	s.removeEmptyDirs(plugin, name)
	return size, true, nil
}

// removeEmptyDirs removes directories left empty above a deleted file,
// stopping at root. A directory that still holds a file stays.
func (s *Store) removeEmptyDirs(plugin, name string) {
	dir := filepath.Dir(filepath.Join(s.root, plugin, filepath.FromSlash(name)))
	for {
		if dir == s.root || dir == string(filepath.Separator) {
			return
		}
		rel, err := filepath.Rel(s.root, dir)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return
		}
		info, err := os.Lstat(dir)
		if err != nil || isLink(info) || !info.IsDir() {
			return
		}
		if err := os.Remove(dir); err != nil {
			return
		}
		dir = filepath.Dir(dir)
	}
}

// removeEmptyTree removes dir and every empty directory under it.
// Call it only after the files are gone. A symlink is not followed.
func removeEmptyTree(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if isLink(info) {
		return fmt.Errorf("%w: %s", ErrSymlink, filepath.Base(dir))
	}
	var dirs []string
	err = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == dir {
			return nil
		}
		st, err := d.Info()
		if err != nil {
			return err
		}
		if isLink(st) {
			return fmt.Errorf("%w: %s", ErrSymlink, filepath.Base(path))
		}
		if st.IsDir() {
			dirs = append(dirs, path)
		}
		if !st.IsDir() {
			return fmt.Errorf("exports: %s still exists", path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	slices.SortFunc(dirs, func(a, b string) int {
		return strings.Count(b, string(filepath.Separator)) - strings.Count(a, string(filepath.Separator))
	})
	for _, path := range dirs {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.Remove(dir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func cloneBytes(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

func cloneFiles(in map[string][]byte) map[string][]byte {
	out := make(map[string][]byte, len(in))
	for k, v := range in {
		out[k] = cloneBytes(v)
	}
	return out
}

func clip(s string) string {
	if len(s) <= maxNameBytes {
		return s
	}
	return s[:maxNameBytes]
}

// isLink reports a symlink, or a Windows junction (Go calls it irregular).
func isLink(info os.FileInfo) bool {
	return info.Mode()&os.ModeSymlink != 0 || runtime.GOOS == "windows" && info.Mode()&os.ModeIrregular != 0
}
