// Package vmux carries many connections between the Mac and a vault over a
// few vsock connections.
//
// Each vsock connection costs Apple's VM process
// (com.apple.Virtualization.VirtualMachine) one file descriptor, and that
// process inherits launchd's default soft limit of 256 open files, which
// the app cannot raise: at about 248 connections the process dies and the
// VM with it (measured, 20 Dec 2026). A Mac program can easily hold more than that through a
// channel (a cluster watcher keeps a watch per resource per cluster), and
// daemons in the vault open as many to the internet. So each side keeps a
// small Pool of vsock connections and opens one smux stream per
// connection; the other side serves each stream as it would a connection.
//
// A pooled vsock connection starts with the Preface line, then smux (v2,
// with per-stream flow control). Each stream then starts with the same
// first line a direct connection would have.
package vmux

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/xtaci/smux"
)

// Preface is the first line of a multiplexed vsock connection. It is a JSON
// object so a reader that decodes first lines as JSON sees a "mux" field.
const Preface = `{"mux":"cv-mux/1"}`

// DefaultSessions is how many vsock connections a Pool keeps.
const DefaultSessions = 4

// Config is the smux configuration both sides use.
func Config() *smux.Config {
	c := smux.DefaultConfig()
	c.Version = 2
	c.KeepAliveInterval = 10 * time.Second
	c.KeepAliveTimeout = 60 * time.Second
	c.MaxFrameSize = 32 << 10
	c.MaxReceiveBuffer = 16 << 20
	c.MaxStreamBuffer = 1 << 20
	return c
}

// Serve runs the server side of one multiplexed connection: conn has had
// its Preface line read. handle runs in its own goroutine per stream and
// must close the stream. Serve returns when the session ends.
func Serve(conn io.ReadWriteCloser, handle func(net.Conn)) error {
	sess, err := smux.Server(conn, Config())
	if err != nil {
		return err
	}
	defer sess.Close()
	for {
		st, err := sess.AcceptStream()
		if err != nil {
			if errors.Is(err, io.ErrClosedPipe) || sess.IsClosed() {
				return nil
			}
			return err
		}
		go handle(st)
	}
}

// Pool opens streams over up to Size sessions, each on a connection from
// Dial. A session that ends is replaced on the next Open.
type Pool struct {
	Dial func(ctx context.Context) (net.Conn, error)
	Size int

	mu       sync.Mutex
	sessions []*smux.Session
	next     int
	closed   bool
}

// ErrClosed is returned by Open after Close.
var ErrClosed = errors.New("vmux: pool closed")

// Open returns a new stream. The caller closes it.
func (p *Pool) Open(ctx context.Context) (net.Conn, error) {
	sess, err := p.session(ctx)
	if err != nil {
		return nil, err
	}
	st, err := sess.OpenStream()
	if err != nil {
		p.drop(sess)
		// One retry on a fresh session: the one picked may have just ended.
		if sess, err = p.session(ctx); err != nil {
			return nil, err
		}
		if st, err = sess.OpenStream(); err != nil {
			p.drop(sess)
			return nil, err
		}
	}
	return st, nil
}

func (p *Pool) session(ctx context.Context) (*smux.Session, error) {
	size := p.Size
	if size <= 0 {
		size = DefaultSessions
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, ErrClosed
	}
	live := p.sessions[:0]
	for _, s := range p.sessions {
		if !s.IsClosed() {
			live = append(live, s)
		}
	}
	p.sessions = live
	if len(p.sessions) >= size {
		s := p.sessions[p.next%len(p.sessions)]
		p.next++
		p.mu.Unlock()
		return s, nil
	}
	p.mu.Unlock()

	// Dial outside the lock; a dial can take a moment.
	conn, err := p.Dial(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(conn, Preface+"\n"); err != nil {
		conn.Close()
		return nil, err
	}
	s, err := smux.Client(conn, Config())
	if err != nil {
		conn.Close()
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		s.Close()
		return nil, ErrClosed
	}
	p.sessions = append(p.sessions, s)
	return s, nil
}

func (p *Pool) drop(s *smux.Session) {
	s.Close()
}

// Streams is how many streams are open across the pool's sessions.
func (p *Pool) Streams() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, s := range p.sessions {
		if !s.IsClosed() {
			n += s.NumStreams()
		}
	}
	return n
}

// Close ends every session and their streams.
func (p *Pool) Close() {
	p.mu.Lock()
	p.closed = true
	ss := p.sessions
	p.sessions = nil
	p.mu.Unlock()
	for _, s := range ss {
		s.Close()
	}
}
