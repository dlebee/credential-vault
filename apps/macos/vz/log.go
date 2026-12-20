package vz

import (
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
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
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

func (b *boundLog) trimLocked() error {
	if err := b.f.Close(); err != nil {
		return err
	}
	raw, err := os.ReadFile(b.path)
	if err != nil {
		return err
	}
	keep := b.max / 2
	if keep < 1 {
		keep = b.max
	}
	if int64(len(raw)) > keep {
		raw = raw[int64(len(raw))-keep:]
	}
	if err := os.WriteFile(b.path, raw, 0o600); err != nil {
		return err
	}
	f, err := os.OpenFile(b.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	b.f = f
	b.n = int64(len(raw))
	return nil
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
