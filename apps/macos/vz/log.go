package vz

import (
	"fmt"
	"io"
	"os"
	"sync"
)

// boundLog writes guest console bytes to path and keeps the file at most
// max bytes by dropping the oldest half when the cap is reached.
type boundLog struct {
	mu   sync.Mutex
	path string
	max  int64
	f    *os.File
	n    int64
}

func openBoundLog(path string, max int64) (*boundLog, error) {
	if max < 1 {
		max = DefaultConsoleMax
	}
	if err := os.MkdirAll(dirOf(path), 0o700); err != nil {
		return nil, err
	}
	f, err := openPlainFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	b := &boundLog{path: path, max: max, f: f, n: st.Size()}
	if b.n > max {
		if err := b.trimLocked(); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return b, nil
}

// openPlainFile opens a file that other programs of this user could have
// replaced. It returns at once whatever is at path (a pipe there would
// otherwise wait for its other end), follows no link, and takes nothing
// but a regular file.
func openPlainFile(path string, flag int, perm os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, flag|openGuard, perm)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return f, nil
}

func (b *boundLog) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.f == nil {
		return 0, io.ErrClosedPipe
	}
	n, err := b.f.Write(p)
	b.n += int64(n)
	if b.n > b.max {
		if terr := b.trimLocked(); terr != nil && err == nil {
			err = terr
		}
	}
	return n, err
}

func (b *boundLog) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.f == nil {
		return nil
	}
	err := b.f.Close()
	b.f = nil
	return err
}

// trimLocked keeps the newest half. It works through the open file: the
// path is not opened again, so nothing put there later is read or
// written.
func (b *boundLog) trimLocked() error {
	st, err := b.f.Stat()
	if err != nil {
		return err
	}
	keep := b.max / 2
	if keep < 1 {
		keep = b.max
	}
	size := st.Size()
	if size < keep {
		keep = size
	}
	tail := make([]byte, keep)
	if _, err := io.ReadFull(io.NewSectionReader(b.f, size-keep, keep), tail); err != nil {
		return err
	}
	if err := b.f.Truncate(0); err != nil {
		return err
	}
	// The file is open for appending: this lands at its new end.
	n, err := b.f.Write(tail)
	b.n = int64(n)
	return err
}

func dirOf(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' {
			if i == 0 {
				return "/"
			}
			return path[:i]
		}
	}
	return "."
}
