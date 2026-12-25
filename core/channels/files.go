package channels

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/dlebee/credential-vault/core/dirsync"
	"github.com/dlebee/credential-vault/core/sockend"
)

const (
	portFileName = "port"
	maxPortBytes = 32
	maxCertBytes = 64 << 10
)

// mkdirUnder creates each element of parts under root at mode 0700.
// A symlink or a non-directory along the way is an error. parts must
// already be single path elements.
func mkdirUnder(root string, parts ...string) (string, error) {
	cur := root
	for _, part := range parts {
		if err := safePart(part); err != nil {
			return "", err
		}
		cur = filepath.Join(cur, part)
		if err := mkdirOne(cur); err != nil {
			return "", err
		}
	}
	rel, err := filepath.Rel(root, cur)
	if err != nil {
		return "", fmt.Errorf("channels: path: %w", err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("channels: path %q escapes the root", rel)
	}
	return cur, nil
}

func safePart(part string) error {
	if part == "" || part == "." || part == ".." || strings.ContainsAny(part, `/\`) {
		return fmt.Errorf("channels: path element %q is not allowed", part)
	}
	return nil
}

func mkdirOne(path string) error {
	err := os.Mkdir(path, 0o700)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("channels: mkdir %s: %w", path, err)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("channels: stat %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("channels: %s is a symlink", path)
	}
	if !info.IsDir() {
		return fmt.Errorf("channels: %s is not a directory", path)
	}
	if err := os.Chmod(path, 0o700); err != nil {
		return fmt.Errorf("channels: chmod %s: %w", path, err)
	}
	return nil
}

// listenTCP listens on 127.0.0.1. A port file in dir is reused. The first
// listen picks a free port and records it. A recorded port that will not
// bind is an error; the file is left in place.
func listenTCP(dir string) (net.Listener, int, error) {
	path := filepath.Join(dir, portFileName)
	info, err := os.Lstat(path)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, 0, fmt.Errorf("channels: %s is a symlink", path)
		}
		b, err := readRegular(path, maxPortBytes)
		if err != nil {
			return nil, 0, err
		}
		port, err := parsePort(b)
		if err != nil {
			return nil, 0, err
		}
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			return nil, 0, fmt.Errorf("channels: port %d: %w", port, err)
		}
		return ln, port, nil
	case errors.Is(err, os.ErrNotExist):
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, 0, fmt.Errorf("channels: listen: %w", err)
		}
		tcp, ok := ln.Addr().(*net.TCPAddr)
		if !ok || tcp.Port < 1 {
			ln.Close()
			return nil, 0, errors.New("channels: listener has no port")
		}
		if err := writeAtomic(path, []byte(strconv.Itoa(tcp.Port)+"\n")); err != nil {
			ln.Close()
			return nil, 0, err
		}
		return ln, tcp.Port, nil
	default:
		return nil, 0, fmt.Errorf("channels: port file: %w", err)
	}
}

func parsePort(b []byte) (int, error) {
	s := strings.TrimSuffix(string(b), "\n")
	if s == "" || strings.TrimSpace(s) != s {
		return 0, errors.New("channels: port file is invalid")
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("channels: port file %q is invalid", s)
	}
	return n, nil
}

func listenUnix(path string) (net.Listener, error) {
	limit := maxUnixPathLen()
	if len(path) > limit {
		return nil, fmt.Errorf("channels: socket path is %d bytes, over the %d byte limit", len(path), limit)
	}
	if err := removeStale(path); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("channels: listen %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		os.Remove(path)
		return nil, fmt.Errorf("channels: chmod socket: %w", err)
	}
	return sockend.Listener(ln), nil
}

func removeStale(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("channels: stat %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("channels: %s is a symlink", path)
	}
	if info.IsDir() {
		return fmt.Errorf("channels: %s is a directory", path)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("channels: remove %s: %w", path, err)
	}
	return nil
}

// maxUnixPathLen is the longest socket path the OS accepts, not counting
// the trailing NUL in sockaddr_un. darwin's sun_path is 104 bytes.
func maxUnixPathLen() int {
	switch runtime.GOOS {
	case "linux", "android":
		return 107
	default:
		return 103
	}
}

func readRegular(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("channels: stat %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("channels: %s is a symlink", path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("channels: %s is not a file", path)
	}
	if info.Size() > max {
		return nil, fmt.Errorf("channels: %s is %d bytes", path, info.Size())
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("channels: open %s: %w", path, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("channels: stat %s: %w", path, err)
	}
	if !os.SameFile(info, st) {
		return nil, fmt.Errorf("channels: %s changed while reading", path)
	}
	if st.Size() > max {
		return nil, fmt.Errorf("channels: %s is %d bytes", path, st.Size())
	}
	buf := make([]byte, st.Size())
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, fmt.Errorf("channels: read %s: %w", path, err)
	}
	return buf, nil
}

// writeAtomic replaces path by renaming a complete temp file in the same
// directory. The bytes are fsynced before the rename. The parent must exist.
func writeAtomic(path string, data []byte) error {
	if int64(len(data)) > maxCertBytes {
		return fmt.Errorf("channels: %s is %d bytes", path, len(data))
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("channels: temp file: %w", err)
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
		return fmt.Errorf("channels: chmod temp: %w", err)
	}
	if name := filepath.Base(path); name == caKeyName || name == serverKeyName {
		if err := hide(tmpName); err != nil {
			tmp.Close()
			return fmt.Errorf("channels: protect temp: %w", err)
		}
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("channels: write: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("channels: sync: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("channels: close: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("channels: rename: %w", err)
	}
	cleanup = false
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("channels: chmod: %w", err)
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("channels: open dir: %w", err)
	}
	syncErr := dirsync.Sync(d)
	closeErr := d.Close()
	if syncErr != nil && !ignorableDirSync(syncErr) {
		return fmt.Errorf("channels: sync dir: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("channels: close dir: %w", closeErr)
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

func closeListener(ep *endpoint) {
	if ep == nil || ep.ln == nil {
		return
	}
	_ = ep.ln.Close()
	if ep.unix != "" {
		_ = os.Remove(ep.unix)
	}
}
