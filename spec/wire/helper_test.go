package wire

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func unixPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	dir := t.TempDir()
	name := filepath.Join(dir, "s")
	if len(name) >= 104 {
		var err error
		dir, err = os.MkdirTemp("/tmp", "cvw")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		name = filepath.Join(dir, "s")
		if len(name) >= 104 {
			t.Fatalf("unix socket path too long (%d): %s", len(name), name)
		}
	}
	ln, err := net.Listen("unix", name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	type dialed struct {
		c   net.Conn
		err error
	}
	ch := make(chan dialed, 1)
	go func() {
		c, err := net.Dial("unix", name)
		ch <- dialed{c, err}
	}()
	srv, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	d := <-ch
	if d.err != nil {
		srv.Close()
		t.Fatal(d.err)
	}
	t.Cleanup(func() {
		srv.Close()
		d.c.Close()
	})
	client, ok := d.c.(*net.UnixConn)
	if !ok {
		t.Fatalf("dialed %T", d.c)
	}
	accepted, ok := srv.(*net.UnixConn)
	if !ok {
		t.Fatalf("accepted %T", srv)
	}
	return client, accepted
}

func setSoon(t *testing.T, conns ...net.Conn) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for _, c := range conns {
		if err := c.SetDeadline(deadline); err != nil {
			t.Fatal(err)
		}
	}
}

func closeWrite(t *testing.T, c net.Conn) {
	t.Helper()
	cw, ok := c.(interface{ CloseWrite() error })
	if !ok {
		t.Fatalf("%T has no CloseWrite", c)
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatal(err)
	}
}
