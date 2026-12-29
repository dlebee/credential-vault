//go:build vmtest && darwin && cgo

package vz_test

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// A connection into the vault closes only its own descriptor. When it closed
// the framework's too, the framework closed that number a second time, and by
// then it could belong to another connection or file of the app: that one was
// closed under its owner, and a lock could wait on it for good.
func TestConnectionsCloseOnlyTheirOwnDescriptors(t *testing.T) {
	m, _, _ := bootVault(t, "descriptors")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	const load = 10 * time.Second
	end := time.Now().Add(load)
	var dials, opened, lost atomic.Int64
	var first atomic.Pointer[error]
	bad := func(err error) {
		if errors.Is(err, syscall.EBADF) {
			lost.Add(1)
			first.CompareAndSwap(nil, &err)
		}
	}
	var wg sync.WaitGroup
	// Connections into the vault.
	for range 24 {
		wg.Go(func() {
			for time.Now().Before(end) {
				c, err := m.Dial(t.Context(), 1031)
				if err != nil {
					bad(err)
					continue
				}
				dials.Add(1)
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_, err = io.WriteString(c, "{\"op\":\"status\"}\n")
				bad(err)
				_, err = c.Read(make([]byte, 64))
				bad(err)
				bad(c.Close())
			}
		})
	}
	// The app's own sockets and files, opened and closed beside them.
	go func() {
		for {
			c, err := ln.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				bad(err)
				continue
			}
			bad(c.Close())
		}
	}()
	for range 8 {
		wg.Go(func() {
			for time.Now().Before(end) {
				if c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second); err != nil {
					bad(err)
				} else {
					bad(c.Close())
				}
				f, err := os.Open(os.DevNull)
				if err != nil {
					bad(err)
					continue
				}
				opened.Add(1)
				time.Sleep(200 * time.Microsecond)
				_, err = f.Stat()
				bad(err)
				bad(f.Close())
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(load + 20*time.Second):
		t.Fatalf("hung after %d connections, %d descriptors closed by someone else", dials.Load(), lost.Load())
	}
	t.Logf("%d connections into the vault, %d files opened", dials.Load(), opened.Load())
	if dials.Load() < 100 {
		t.Fatalf("only %d connections: the vault did not answer", dials.Load())
	}
	if n := lost.Load(); n > 0 {
		t.Fatalf("%d descriptors were closed by someone else, the first: %v", n, *first.Load())
	}
}
