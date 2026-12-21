//go:build fakes && (darwin || linux) && cgo

package fido2

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/apps/macos/native/fido2/internal/virt"
	port "github.com/dlebee/credential-vault/core/ports/fido2"
)

// serveVirt carries 64-byte reports between a socket and a virtual key: the
// same stream the simulator speaks, with the lab's software key behind it.
func serveVirt(t *testing.T, dev *virt.Device) (path string, stop func()) {
	dir, err := os.MkdirTemp("", "cvsock")
	if err != nil {
		t.Fatal(err)
	}
	path = filepath.Join(dir, "k.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 64)
				for {
					if _, err := io.ReadFull(c, buf); err != nil {
						return
					}
					dev.Write(append([]byte{0}, buf...))
					for {
						out := make([]byte, 64)
						if dev.Read(out) == 0 {
							break
						}
						c.Write(out)
					}
				}
			}()
		}
	}()
	return path, func() { ln.Close(); os.RemoveAll(dir) }
}

// A key behind a socket, through the real libfido2: enrol, a stable secret,
// a PIN, and "unplugged" when nothing listens.
func TestSocketKey(t *testing.T) {
	dev := virt.New(func() bool { return true })
	path, stop := serveVirt(t, dev)
	tok := NewSocket(path)
	tok.timeoutMS = 3000
	if !tok.Present(bg) {
		t.Fatal("no key on the socket")
	}
	cred, err := tok.Enroll(bg, rp, nil)
	if err != nil {
		t.Fatalf("enrol: %v", err)
	}
	a, err := tok.Secret(bg, rp, cred, nil, salt(1))
	if err != nil {
		t.Fatal(err)
	}
	b, err := tok.Secret(bg, rp, cred, nil, salt(1))
	if err != nil || !bytes.Equal(a, b) {
		t.Fatalf("secret not stable: %v", err)
	}
	if c, err := tok.Secret(bg, rp, cred, nil, salt(2)); err != nil || bytes.Equal(a, c) {
		t.Fatalf("another salt gave the same secret (%v)", err)
	}

	stop()
	time.Sleep(50 * time.Millisecond)
	if tok.Present(bg) {
		t.Fatal("present with nothing listening")
	}
	if _, err := tok.Secret(bg, rp, cred, nil, salt(1)); !errors.Is(err, port.ErrNoKey) {
		t.Fatalf("secret with no key: %v", err)
	}
}
