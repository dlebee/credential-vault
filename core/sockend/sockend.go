// Package sockend makes reads on unix sockets notice that the other end
// closed.
//
// Windows sometimes does not wake a read that waits on a unix socket when
// the other end closes, and the read then waits forever. Nothing sent is
// lost, and a new read finds the end at once. TCP does not have this.
package sockend

import (
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

// again is how long a read waits before it asks anew.
const again = time.Second

// conn is a unix connection whose waiting reads ask anew now and then.
type conn struct {
	*net.UnixConn
	mu       sync.Mutex
	deadline time.Time // the caller's own; zero is none
}

func (c *conn) Read(b []byte) (int, error) {
	for {
		c.mu.Lock()
		err := c.arm()
		c.mu.Unlock()
		if err != nil {
			return 0, err
		}
		n, err := c.UnixConn.Read(b)
		if n > 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
			return n, err
		}
		c.mu.Lock()
		over := !c.deadline.IsZero() && !time.Now().Before(c.deadline)
		c.mu.Unlock()
		if over {
			return 0, err
		}
	}
}

// arm sets the socket's deadline to the caller's or the next time to ask
// anew, whichever is first. c.mu is held.
func (c *conn) arm() error {
	t := time.Now().Add(again)
	if !c.deadline.IsZero() && c.deadline.Before(t) {
		t = c.deadline
	}
	return c.UnixConn.SetReadDeadline(t)
}

func (c *conn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadline = t
	return c.arm()
}

func (c *conn) SetDeadline(t time.Time) error {
	if err := c.SetReadDeadline(t); err != nil {
		return err
	}
	return c.SetWriteDeadline(t)
}

type listener struct{ net.Listener }

func (l listener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return Conn(c), nil
}
