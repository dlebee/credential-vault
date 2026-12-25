package sockend

import "net"

// Conn returns c with reads that notice the end. Only unix connections need it.
func Conn(c net.Conn) net.Conn {
	if u, ok := c.(*net.UnixConn); ok {
		return &conn{UnixConn: u}
	}
	return c
}

// Listener returns ln with every connection it accepts passed through Conn.
func Listener(ln net.Listener) net.Listener { return listener{ln} }
