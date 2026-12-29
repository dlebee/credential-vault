//go:build windows

package link

import (
	"io"
	"net"

	"github.com/dlebee/credential-vault/core/sockend"
)

// Relay opens the pipe name for one person in front of a unix socket. Windows'
// OpenSSH reaches an agent only through a pipe. Close stops new connections:
// the socket ends the ones there are.
func Relay(name, sid, sock string) (io.Closer, error) {
	ln, err := Listen(name, sid)
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				a, err := net.Dial("unix", sock)
				if err != nil {
					return
				}
				a = sockend.Conn(a)
				defer a.Close()
				go func() { _, _ = io.Copy(a, c); _ = a.Close() }()
				_, _ = io.Copy(c, a)
			}()
		}
	}()
	return ln, nil
}
