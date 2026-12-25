//go:build !windows

package sockend

import "net"

// Conn returns c: only Windows needs more.
func Conn(c net.Conn) net.Conn { return c }

// Listener returns ln: only Windows needs more.
func Listener(ln net.Listener) net.Listener { return ln }
