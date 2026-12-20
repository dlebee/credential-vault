//go:build fakes

package vm

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"

	port "github.com/dlebee/credential-vault/core/ports/vm"
)

const listenBacklog = 32

var errBacklog = errors.New("listen backlog is full")

// side is which end of the vsock link owns a listener.
type side int

const (
	sideGuest side = iota
	sideHost
)

// vsockAddr is the address on one end of a fake vsock connection.
type vsockAddr struct {
	side string
	port uint32
}

func (a vsockAddr) Network() string { return "vsock" }

func (a vsockAddr) String() string {
	if a.port == 0 {
		return a.side
	}
	return fmt.Sprintf("%s:%d", a.side, a.port)
}

func guestAddr(port uint32) vsockAddr { return vsockAddr{side: "guest", port: port} }
func hostAddr(port uint32) vsockAddr  { return vsockAddr{side: "host", port: port} }

// pipeConn is one end of a net.Pipe. Crash marks it so later reads and
// writes return ErrReset instead of a clean close.
type pipeConn struct {
	c      net.Conn
	local  net.Addr
	remote net.Addr
	m      *Machine
	reset  atomic.Bool
	once   sync.Once
}

func newPipeConn(c net.Conn, local, remote net.Addr, m *Machine) *pipeConn {
	return &pipeConn{c: c, local: local, remote: remote, m: m}
}

func (p *pipeConn) Read(b []byte) (int, error) {
	if p.reset.Load() {
		return 0, resetErr()
	}
	n, err := p.c.Read(b)
	if p.reset.Load() {
		if n > 0 && err == nil {
			return n, nil
		}
		return 0, resetErr()
	}
	return n, err
}

func (p *pipeConn) Write(b []byte) (int, error) {
	if p.reset.Load() {
		return 0, resetErr()
	}
	n, err := p.c.Write(b)
	if p.reset.Load() {
		return n, resetErr()
	}
	return n, err
}

func (p *pipeConn) Close() error {
	var err error
	p.once.Do(func() {
		err = p.c.Close()
		if p.m != nil {
			p.m.untrack(p)
		}
	})
	return err
}

func (p *pipeConn) markReset() { p.reset.Store(true) }

func (p *pipeConn) Reset() error {
	p.markReset()
	return p.Close()
}

func (p *pipeConn) LocalAddr() net.Addr  { return p.local }
func (p *pipeConn) RemoteAddr() net.Addr { return p.remote }

func (p *pipeConn) SetDeadline(t time.Time) error {
	if p.reset.Load() {
		return resetErr()
	}
	return p.c.SetDeadline(t)
}

func (p *pipeConn) SetReadDeadline(t time.Time) error {
	if p.reset.Load() {
		return resetErr()
	}
	return p.c.SetReadDeadline(t)
}

func (p *pipeConn) SetWriteDeadline(t time.Time) error {
	if p.reset.Load() {
		return resetErr()
	}
	return p.c.SetWriteDeadline(t)
}

func resetErr() error { return fmt.Errorf("vm: %w", port.ErrReset) }

// memListener is an in-memory net.Listener. Accept waits on a condition
// variable so a connection queued before Accept is not lost.
type memListener struct {
	addr    net.Addr
	mu      sync.Mutex
	cond    *sync.Cond
	q       []*pipeConn
	closed  bool
	onClose func()
}

func newMemListener(addr net.Addr, onClose func()) *memListener {
	ln := &memListener{addr: addr, onClose: onClose}
	ln.cond = sync.NewCond(&ln.mu)
	return ln
}

func (l *memListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for len(l.q) == 0 && !l.closed {
		l.cond.Wait()
	}
	if len(l.q) == 0 {
		return nil, net.ErrClosed
	}
	c := l.q[0]
	l.q = l.q[1:]
	return c, nil
}

func (l *memListener) enqueue(c *pipeConn) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return net.ErrClosed
	}
	if len(l.q) >= listenBacklog {
		return errBacklog
	}
	l.q = append(l.q, c)
	l.cond.Signal()
	return nil
}

func (l *memListener) Close() error { return l.shutdown(false) }

func (l *memListener) shutdown(reset bool) error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return net.ErrClosed
	}
	l.closed = true
	q := l.q
	l.q = nil
	fn := l.onClose
	l.onClose = nil
	l.cond.Broadcast()
	l.mu.Unlock()
	for _, c := range q {
		if reset {
			_ = c.Reset()
		} else {
			_ = c.Close()
		}
	}
	if fn != nil {
		fn()
	}
	return nil
}

func (l *memListener) Addr() net.Addr { return l.addr }
