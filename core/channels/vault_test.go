package channels

import (
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/spec/wire"
)

func TestVaultConnClosesWhenCloseWriteMissing(t *testing.T) {
	host, peer := net.Pipe()
	t.Cleanup(func() { _ = peer.Close() })
	v := &vaultConn{Conn: host}
	if _, ok := any(host).(interface{ CloseWrite() error }); ok {
		t.Fatal("net.Pipe has CloseWrite")
	}
	errc := make(chan error, 1)
	go func() {
		_, err := peer.Read(make([]byte, 1))
		errc <- err
	}()
	if err := v.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("peer read succeeded after close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("peer read stayed blocked")
	}
	if _, err := host.Write([]byte("x")); err == nil {
		t.Fatal("write on closed vsock succeeded")
	}
}

func TestSpliceHalfClosesVsock(t *testing.T) {
	mac, macPeer := unixPair(t)
	vsock, guest := unixPair(t)

	done := make(chan wire.Counts, 1)
	errc := make(chan error, 1)
	go func() {
		counts, err := wire.Splice(mac, &vaultConn{Conn: vsock})
		done <- counts
		errc <- err
	}()

	if _, err := macPeer.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if err := closeWrite(macPeer); err != nil {
		t.Fatal(err)
	}

	_ = guest.SetDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 5)
	if _, err := io.ReadFull(guest, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hello" {
		t.Fatalf("guest got %q", buf)
	}
	n, err := guest.Read(make([]byte, 1))
	if n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("guest after client shutdown n=%d err=%v", n, err)
	}
	if _, err := guest.Write([]byte("tail")); err != nil {
		t.Fatalf("guest write after half-close: %v", err)
	}
	if err := guest.Close(); err != nil {
		t.Fatal(err)
	}

	_ = macPeer.SetDeadline(time.Now().Add(2 * time.Second))
	tail := make([]byte, 4)
	if _, err := io.ReadFull(macPeer, tail); err != nil {
		t.Fatal(err)
	}
	if string(tail) != "tail" {
		t.Fatalf("client got %q", tail)
	}

	select {
	case counts := <-done:
		if err := <-errc; err != nil {
			t.Fatal(err)
		}
		if counts.AToB != 5 || counts.BToA != 4 {
			t.Fatalf("counts %+v", counts)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("splice did not return")
	}
}

func unixPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("unix", filepath.Join(t.TempDir(), "s.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	dialed, err := net.Dial("unix", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = dialed.Close()
		_ = accepted.Close()
	})
	return dialed, accepted
}

func closeWrite(c net.Conn) error {
	cw, ok := c.(interface{ CloseWrite() error })
	if !ok {
		return errors.New("connection has no CloseWrite")
	}
	return cw.CloseWrite()
}
