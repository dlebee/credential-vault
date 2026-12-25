//go:build windows

package whp

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/core/ports/vm"
)

// Vsock entirely inside this process: no Windows socket, pipe or port exists
// that another program could connect to.

const (
	hostCID, guestCID = 2, 3
	rxWindow          = 256 << 10
	hdrLen            = 44
	maxPending        = 64
	// maxData is the most data put in one packet: what fits the guest's
	// 4 KiB buffers less their bookkeeping. flush splits a larger one.
	maxData = 3700
	// closeLinger is how long a closed connection waits for the guest to
	// let go of it before it is reset.
	closeLinger = 10 * time.Second

	opRequest, opResponse, opRst, opShutdown, opRW, opCredit, opCreditReq = 1, 2, 3, 4, 5, 6, 7
	// Shutdown flags: the sender will not receive, will not send.
	shutRcv, shutSend = 1, 2
)

type vkey struct{ host, guest uint32 }

type vsock struct {
	dev     *device
	conns   map[vkey]*vconn
	accept  map[uint32]func(*vconn)
	pending [][]byte
	full    map[*vconn]struct{} // writers waiting for pending to drain
	next    uint32
	ready   chan struct{}
	once    sync.Once
}

// vconn is one connection. Everything in it is under the device lock.
type vconn struct {
	s    *vsock
	k    vkey
	cond *sync.Cond

	in       []byte
	up       bool  // the connection is established
	gone     bool  // the guest or the machine ended it: nothing more moves
	err      error // what a reader and writer see once gone; nil is a normal close
	peer     uint32
	wrClosed bool
	closed   bool

	fwd, lastFwd             uint32
	peerAlloc, peerFwd, sent uint32

	rd, wr deadline
	linger *time.Timer
}

type deadline struct {
	t    *time.Timer
	late bool
}

func newVsock(m *machine) *vsock {
	s := &vsock{conns: map[vkey]*vconn{}, accept: map[uint32]func(*vconn){}, full: map[*vconn]struct{}{},
		next: 50000, ready: make(chan struct{})}
	d := &device{vm: m, id: 19, q: make([]queue, 3), config: make([]byte, 8)}
	le.PutUint64(d.config, guestCID)
	d.onReady = func() { s.once.Do(func() { close(s.ready) }) }
	d.notify = func(q int) {
		switch q {
		case 0:
			s.flush()
		case 1:
			s.receive()
		}
	}
	s.dev = d
	return s
}

func (s *vsock) receive() {
	any := false
	for {
		h, bufs, ok := s.dev.pop(1)
		if !ok {
			break
		}
		n := 0
		for _, b := range bufs {
			n += len(b.b)
		}
		if n >= hdrLen && n <= maxTransfer {
			p := make([]byte, 0, n) // a copy: the guest may change its own
			for _, b := range bufs {
				p = append(p, b.b...)
			}
			s.packet(p)
		}
		s.dev.push(1, h, 0)
		any = true
	}
	if any {
		s.dev.kick()
	}
}

func (s *vsock) send(k vkey, op uint16, flags uint32, c *vconn, data []byte) {
	if s.dev.dead {
		return
	}
	p := make([]byte, hdrLen+len(data))
	le.PutUint64(p, hostCID)
	le.PutUint64(p[8:], guestCID)
	le.PutUint32(p[16:], k.host)
	le.PutUint32(p[20:], k.guest)
	le.PutUint32(p[24:], uint32(len(data)))
	le.PutUint16(p[28:], 1)
	le.PutUint16(p[30:], op)
	le.PutUint32(p[32:], flags)
	le.PutUint32(p[36:], rxWindow)
	if c != nil {
		le.PutUint32(p[40:], c.fwd)
		c.lastFwd = c.fwd
	}
	copy(p[hdrLen:], data)
	s.pending = append(s.pending, p)
	s.flush()
}

func (s *vsock) flush() {
	any := false
	for len(s.pending) > 0 {
		h, bufs, ok := s.dev.pop(0)
		if !ok {
			break
		}
		room := 0
		for _, b := range bufs {
			if b.write {
				room += len(b.b)
			}
		}
		p := s.pending[0]
		var rest []byte
		if len(p) > room && room > hdrLen {
			// The guest picks its buffer size (under 4 KiB on newer kernels):
			// send the data in more packets, each with its own length.
			rest = append(append(make([]byte, 0, hdrLen+len(p)-room), p[:hdrLen]...), p[room:]...)
			le.PutUint32(rest[24:], uint32(len(rest)-hdrLen))
			p = p[:room]
			le.PutUint32(p[24:], uint32(room-hdrLen))
		}
		n := 0
		for _, b := range bufs {
			if b.write {
				n += copy(b.b, p[n:])
			}
		}
		s.dev.push(0, h, n)
		if s.pending[0] = rest; rest == nil {
			s.pending = s.pending[1:]
		}
		any = true
	}
	if any {
		s.dev.kick()
	}
	if len(s.pending) <= maxPending && len(s.full) > 0 {
		for c := range s.full {
			c.cond.Broadcast()
		}
		clear(s.full)
	}
}

// drop ends c. What it already received can still be read.
func (s *vsock) drop(c *vconn, err error) {
	if c.gone {
		return
	}
	delete(s.conns, c.k)
	c.gone, c.err = true, err
	if c.linger != nil {
		c.linger.Stop()
	}
	c.cond.Broadcast()
}

// end drops every connection when the machine stops.
func (s *vsock) end(err error) {
	s.dev.mu.Lock()
	defer s.dev.mu.Unlock()
	for _, c := range s.conns {
		s.drop(c, err)
	}
	s.pending = nil
}

func (s *vsock) newConn(k vkey) *vconn {
	c := &vconn{s: s, k: k, cond: sync.NewCond(&s.dev.mu)}
	s.conns[k] = c
	return c
}

func (s *vsock) packet(p []byte) {
	k := vkey{host: le.Uint32(p[20:]), guest: le.Uint32(p[16:])}
	op, n := le.Uint16(p[30:]), uint64(le.Uint32(p[24:]))
	if n > uint64(len(p)-hdrLen) || le.Uint64(p[8:]) != hostCID {
		return
	}
	c := s.conns[k]
	if c == nil {
		if f := s.accept[k.host]; op == opRequest && f != nil {
			c = s.newConn(k)
			c.up = true
			c.credit(p)
			s.send(k, opResponse, 0, c, nil)
			f(c)
		} else if op != opRst {
			s.send(k, opRst, 0, nil, nil)
		}
		return
	}
	c.credit(p)
	switch op {
	case opResponse:
		c.up = true
	case opRst:
		s.drop(c, nil)
	case opShutdown:
		c.peer |= le.Uint32(p[32:]) & (shutRcv | shutSend)
		if c.peer == shutRcv|shutSend {
			s.send(k, opRst, 0, c, nil)
			s.drop(c, nil)
		}
	case opRW:
		// Data after Close has no reader. More than the window means the
		// guest ignored its credit.
		if c.closed || uint64(len(c.in))+n > rxWindow {
			s.send(k, opRst, 0, c, nil)
			s.drop(c, vm.ErrReset)
			return
		}
		c.in = append(c.in, p[hdrLen:hdrLen+n]...)
	case opCreditReq:
		s.send(k, opCredit, 0, c, nil)
	}
	c.cond.Broadcast()
}

func (c *vconn) credit(p []byte) { c.peerAlloc, c.peerFwd = le.Uint32(p[36:]), le.Uint32(p[40:]) }

// dial opens one connection to a guest port. cancel gives up.
func (s *vsock) dial(port uint32, cancel <-chan struct{}) (*vconn, error) {
	s.dev.mu.Lock()
	defer s.dev.mu.Unlock()
	if s.dev.dead {
		return nil, vm.ErrRefused
	}
	for {
		if s.next++; s.next < 50000 {
			s.next = 50000
		}
		if s.conns[vkey{s.next, port}] == nil {
			break
		}
	}
	c := s.newConn(vkey{s.next, port})
	late := false
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-cancel:
			s.dev.mu.Lock()
			late = true
			c.cond.Broadcast()
			s.dev.mu.Unlock()
		case <-done:
		}
	}()
	s.send(c.k, opRequest, 0, c, nil)
	for !c.up && !c.gone && !late {
		c.cond.Wait()
	}
	if c.up {
		return c, nil
	}
	if !c.gone {
		s.send(c.k, opRst, 0, c, nil)
		s.drop(c, nil)
	}
	return nil, vm.ErrRefused
}

func (c *vconn) Read(p []byte) (int, error) {
	c.s.dev.mu.Lock()
	defer c.s.dev.mu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	for {
		switch {
		case c.closed:
			return 0, net.ErrClosed
		case c.rd.late:
			return 0, os.ErrDeadlineExceeded
		case len(c.in) > 0:
			n := copy(p, c.in)
			if c.in = c.in[n:]; len(c.in) == 0 {
				c.in = nil
			}
			c.fwd += uint32(n)
			if c.fwd-c.lastFwd > rxWindow/4 && !c.gone {
				c.s.send(c.k, opCredit, 0, c, nil)
			}
			return n, nil
		case c.gone && c.err != nil:
			return 0, c.err
		case c.gone, c.peer&shutSend != 0:
			return 0, io.EOF
		}
		c.cond.Wait()
	}
}

func (c *vconn) Write(p []byte) (int, error) {
	c.s.dev.mu.Lock()
	defer c.s.dev.mu.Unlock()
	done := 0
	for done < len(p) {
		switch {
		case c.closed:
			return done, net.ErrClosed
		case c.gone && c.err != nil:
			return done, c.err
		case c.wrClosed, c.gone, c.peer&shutRcv != 0:
			return done, io.ErrClosedPipe
		case c.wr.late:
			return done, os.ErrDeadlineExceeded
		}
		free := int(int32(c.peerAlloc - (c.sent - c.peerFwd)))
		if len(c.s.pending) > maxPending {
			c.s.full[c] = struct{}{}
			c.cond.Wait()
			continue
		}
		if free <= 0 {
			c.cond.Wait()
			continue
		}
		n := min(len(p)-done, free, maxData)
		c.sent += uint32(n)
		c.s.send(c.k, opRW, 0, c, p[done:done+n])
		done += n
	}
	return done, nil
}

// CloseWrite tells the guest no more is coming; reading goes on.
func (c *vconn) CloseWrite() error {
	c.s.dev.mu.Lock()
	defer c.s.dev.mu.Unlock()
	if c.closed {
		return net.ErrClosed
	}
	if !c.wrClosed && !c.gone {
		c.s.send(c.k, opShutdown, shutSend, c, nil)
	}
	c.wrClosed = true
	c.cond.Broadcast()
	return nil
}

func (c *vconn) Close() error {
	c.s.dev.mu.Lock()
	defer c.s.dev.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	c.in = nil
	c.rd.stop()
	c.wr.stop()
	delete(c.s.full, c)
	if !c.gone {
		c.s.send(c.k, opShutdown, shutRcv|shutSend, c, nil)
		c.linger = time.AfterFunc(closeLinger, func() {
			c.s.dev.mu.Lock()
			defer c.s.dev.mu.Unlock()
			if !c.gone {
				c.s.send(c.k, opRst, 0, c, nil)
				c.s.drop(c, nil)
			}
		})
	}
	c.cond.Broadcast()
	return nil
}

func (d *deadline) stop() {
	if d.t != nil {
		d.t.Stop()
		d.t = nil
	}
}

func (c *vconn) arm(d *deadline, t time.Time) {
	d.stop()
	d.late = false
	if t.IsZero() || c.closed {
		return
	}
	if left := time.Until(t); left <= 0 {
		d.late = true
		c.cond.Broadcast()
	} else {
		var me *time.Timer
		me = time.AfterFunc(left, func() {
			c.s.dev.mu.Lock()
			defer c.s.dev.mu.Unlock()
			if d.t == me { // not replaced meanwhile
				d.late = true
				c.cond.Broadcast()
			}
		})
		d.t = me
	}
}

func (c *vconn) SetDeadline(t time.Time) error {
	c.s.dev.mu.Lock()
	defer c.s.dev.mu.Unlock()
	c.arm(&c.rd, t)
	c.arm(&c.wr, t)
	return nil
}

func (c *vconn) SetReadDeadline(t time.Time) error {
	c.s.dev.mu.Lock()
	defer c.s.dev.mu.Unlock()
	c.arm(&c.rd, t)
	return nil
}

func (c *vconn) SetWriteDeadline(t time.Time) error {
	c.s.dev.mu.Lock()
	defer c.s.dev.mu.Unlock()
	c.arm(&c.wr, t)
	return nil
}

type addr struct{ cid, port uint32 }

func (addr) Network() string  { return "vsock" }
func (a addr) String() string { return "vsock" }

func (c *vconn) LocalAddr() net.Addr  { return addr{hostCID, c.k.host} }
func (c *vconn) RemoteAddr() net.Addr { return addr{guestCID, c.k.guest} }

// listener hands out the connections the guest opens to one host port. It
// can exist before the machine does.
type listener struct {
	port   uint32
	mu     sync.Mutex
	cond   *sync.Cond
	queue  []*vconn
	closed bool
	forget func()
}

// maxBacklog is the most connections waiting for Accept.
const maxBacklog = 1024

func newListener(port uint32, forget func()) *listener {
	l := &listener{port: port, forget: forget}
	l.cond = sync.NewCond(&l.mu)
	return l
}

// offer runs under the device lock.
func (l *listener) offer(c *vconn) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed || len(l.queue) >= maxBacklog {
		c.s.send(c.k, opRst, 0, c, nil)
		c.s.drop(c, nil)
		return
	}
	l.queue = append(l.queue, c)
	l.cond.Signal()
}

func (l *listener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for len(l.queue) == 0 && !l.closed {
		l.cond.Wait()
	}
	if l.closed {
		return nil, net.ErrClosed
	}
	c := l.queue[0]
	l.queue = l.queue[1:]
	return c, nil
}

func (l *listener) Close() error {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return net.ErrClosed
	}
	l.closed = true
	left := l.queue
	l.queue = nil
	l.cond.Broadcast()
	l.mu.Unlock()
	l.forget()
	for _, c := range left {
		_ = c.Close()
	}
	return nil
}

func (l *listener) Addr() net.Addr { return addr{hostCID, l.port} }

var errNoGuest = errors.New("the guest stopped")

// listen sends what the guest opens to port to ln; nil stops that.
func (s *vsock) listen(port uint32, ln *listener) {
	s.dev.mu.Lock()
	defer s.dev.mu.Unlock()
	if ln == nil {
		delete(s.accept, port)
	} else {
		s.accept[port] = ln.offer
	}
}
