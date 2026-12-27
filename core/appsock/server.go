package appsock

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dlebee/credential-vault/core/sockend"
)

const (
	openWait      = 10 * time.Second
	staleDialWait = 200 * time.Millisecond
	dirMode       = 0o700
	sockMode      = 0o600
	// writeWait is how long one write to a peer may take.
	writeWait = 30 * time.Second
)

var (
	// maxConns is how many connections that have shown who they are are
	// served at once: paired mcp sessions and approved shells.
	maxConns = 128
	// maxPending is how many connections may be open that have not done
	// so yet: one whose first line is still awaited, an mcp connection
	// whose pairing code was not accepted, a lookup or a status request
	// being answered. They are counted apart, so any number of them
	// leaves the paired sessions and shells their places. When one more
	// arrives, the one that has waited longest is closed to make room: a
	// program that opens connections and says nothing loses its own.
	maxPending = 32
	// mcpIdleWait is how long an mcp connection may send nothing before
	// it is closed. The launcher connects again on its next request.
	mcpIdleWait = 15 * time.Minute
	// unpairedWait is all the time an mcp connection gets until its
	// pairing code has been accepted. One that is refused is read and
	// answered within it, however slowly it sends.
	unpairedWait = 5 * time.Second

	// shellRefusals is how many shell requests in a row may go unapproved
	// before shell requests on the socket are paused for shellPause.
	shellRefusals = 3
	shellPause    = 10 * time.Minute
)

// ErrNotApproved is what a Handler's Shell returns when the person was
// asked and did not approve. The server counts those.
var ErrNotApproved = errors.New("the shell was not approved")

// Server is a listening app socket.
type Server struct {
	path    string
	ln      net.Listener
	handler Handler

	ctx    context.Context
	cancel context.CancelFunc

	mu    sync.Mutex
	conns map[net.Conn]struct{}
	// pending are the connections that have not shown who they are, with
	// the order they came in; served are the others.
	pending map[net.Conn]uint64
	served  map[net.Conn]struct{}
	seq     uint64
	wg      sync.WaitGroup
	closed  bool

	// One shell approval is asked at a time for the whole socket, and
	// shellRefusals in a row that were not approved pause the requests:
	// any program of this user can send one.
	shellAsking bool
	shellMisses int
	shellPaused time.Time
}

// Listen binds path and serves h. The parent directory must already
// exist, or Listen creates it 0700. A directory that is group- or
// world-writable, or owned by someone else, is refused. A leftover
// socket is removed only when nothing answers on it.
func Listen(path string, h Handler) (*Server, error) {
	if path == "" {
		return nil, errors.New("appsock: path is empty")
	}
	if h == nil {
		return nil, errors.New("appsock: nil handler")
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("appsock: path must be absolute")
	}
	if err := checkUnixPath(path); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := ensureDir(dir); err != nil {
		return nil, err
	}
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	if err := clearStale(path); err != nil {
		return nil, err
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("appsock: listen %s: %w", path, err)
	}
	if err := os.Chmod(path, sockMode); err != nil {
		ln.Close()
		os.Remove(path)
		return nil, fmt.Errorf("appsock: chmod socket: %w", err)
	}
	if err := checkSocket(path); err != nil {
		ln.Close()
		os.Remove(path)
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		path:    path,
		ln:      ln,
		handler: h,
		ctx:     ctx,
		cancel:  cancel,
		conns:   make(map[net.Conn]struct{}),
		pending: make(map[net.Conn]uint64),
		served:  make(map[net.Conn]struct{}),
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s, nil
}

// Close stops accepting, closes in-flight connections, waits for their
// goroutines, and removes the socket file.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.cancel()
	ln := s.ln
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()

	var err error
	if ln != nil {
		err = ln.Close()
	}
	s.wg.Wait()
	if s.path != "" {
		_ = os.Remove(s.path)
	}
	if err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			c.Close()
			return
		}
		if len(s.pending) >= maxPending {
			// The one that has waited longest goes. Its goroutine ends
			// when its next read or write fails.
			var oldest net.Conn
			for pc, n := range s.pending {
				if oldest == nil || n < s.pending[oldest] {
					oldest = pc
				}
			}
			delete(s.pending, oldest)
			_ = oldest.Close()
		}
		s.seq++
		s.pending[c] = s.seq
		s.conns[c] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.serveConn(c)
	}
}

// promote moves c from the connections that have not shown who they are
// to the served ones. It is false, and c is closed, when the server is
// closing, c was already closed to make room, or every served place is
// taken.
func (s *Server) promote(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.served[c]; ok {
		return true
	}
	if _, ok := s.pending[c]; !ok || s.closed || len(s.served) >= maxConns {
		delete(s.pending, c)
		_ = c.Close()
		return false
	}
	delete(s.pending, c)
	s.served[c] = struct{}{}
	return true
}

// shellBegin claims the socket's one shell approval. It returns "" or why
// the request is turned away without asking.
func (s *Server) shellBegin() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if now.Before(s.shellPaused) {
		return fmt.Sprintf("the last %d shell requests from a terminal were not approved, so they are paused until %s; a shell can still be opened in the app's window",
			shellRefusals, s.shellPaused.Format("15:04"))
	}
	if s.shellAsking {
		return "another shell request is waiting for approval; answer it first"
	}
	s.shellAsking = true
	return ""
}

// shellEnd gives the shell approval back and counts how it ended.
func (s *Server) shellEnd(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shellAsking = false
	switch {
	case err == nil:
		s.shellMisses = 0
	case errors.Is(err, ErrNotApproved):
		s.shellMisses++
		if s.shellMisses >= shellRefusals {
			s.shellMisses = 0
			s.shellPaused = time.Now().Add(shellPause)
		}
	}
}

func (s *Server) serveConn(c net.Conn) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
		delete(s.pending, c)
		delete(s.served, c)
		s.mu.Unlock()
		c.Close()
	}()

	uc, ok := c.(*net.UnixConn)
	if !ok {
		return
	}
	uid, err := peerUIDLookup(uc)
	if err != nil || uid != uint32(os.Geteuid()) {
		return
	}

	conn := sockend.Conn(c)
	_ = conn.SetDeadline(time.Now().Add(openWait))
	line, err := readLimitedLine(conn, MaxOpenLine)
	_ = conn.SetDeadline(time.Time{})
	if err != nil {
		return
	}
	// A peer that stops reading does not hold an answer forever.
	answer := func(v any, max int) error {
		_ = conn.SetWriteDeadline(time.Now().Add(writeWait))
		defer conn.SetWriteDeadline(time.Time{})
		return writeJSONLineMax(conn, v, max)
	}
	open, err := parseOpen(line)
	if err != nil {
		_ = answer(sshAgentReply{Error: oneLine(err.Error())}, MaxOpenLine)
		return
	}

	switch open.Op {
	case opMCP:
		// Until the handler says the pairing code was accepted, the
		// connection has unpairedWait in all and stays among the pending.
		stream := &mcpStream{c: conn, idle: mcpIdleWait, pid: peerPID(uc), until: time.Now().Add(unpairedWait)}
		stream.admit = func() bool { return s.promote(c) }
		_ = s.handler.MCP(s.ctx, open.Token, stream)
	case opSSHAgentFor:
		sock, err := s.handler.SSHAgentFor(s.ctx, open.PublicKey)
		if err != nil {
			_ = answer(sshAgentReply{Error: oneLine(err.Error())}, MaxOpenLine)
			return
		}
		if !filepath.IsAbs(sock) {
			_ = answer(sshAgentReply{Error: "socket is not an absolute path"}, MaxOpenLine)
			return
		}
		_ = answer(sshAgentReply{Socket: sock}, MaxOpenLine)
	case opShell:
		if why := s.shellBegin(); why != "" {
			_ = answer(sshAgentReply{Error: why}, MaxOpenLine)
			return
		}
		// The one request that may ask is not closed to make room while
		// the person reads the prompt.
		if !s.promote(c) {
			s.shellEnd(errors.New("no room"))
			return
		}
		run, err := s.handler.Shell(s.ctx, open.Vault, open.Cols, open.Rows)
		s.shellEnd(err)
		if err != nil {
			_ = answer(sshAgentReply{Error: oneLine(err.Error())}, MaxOpenLine)
			return
		}
		if err := answer(sshAgentReply{}, MaxOpenLine); err != nil {
			return
		}
		// A terminal may sit idle for as long as the person likes.
		_ = run(conn)
	case opStatus:
		st, err := s.handler.Status(s.ctx)
		if err != nil {
			_ = answer(sshAgentReply{Error: oneLine(err.Error())}, MaxOpenLine)
			return
		}
		_ = answer(st.normalized(), MaxStatusLine)
	default:
		_ = answer(sshAgentReply{Error: "unknown op"}, MaxOpenLine)
	}
}

// mcpStream is an mcp connection as the handler gets it.
//
// Until the handler calls Admitted, every read and write ends at until:
// one fixed time, which sending a byte now and then does not move. From
// then on a read waits at most idle for the peer to send something, and a
// write at most writeWait for the peer to take it.
type mcpStream struct {
	c    net.Conn
	idle time.Duration
	pid  int

	until    time.Time
	admit    func() bool
	admitted atomic.Bool
}

// Admitted is called by the handler once the connection's pairing code
// has been accepted. The connection becomes a served one, with the idle
// timer; when every served place is taken it is closed instead.
func (m *mcpStream) Admitted() {
	if m.admit == nil || m.admit() {
		m.admitted.Store(true)
	}
}

func (m *mcpStream) Read(p []byte) (int, error) {
	if m.admitted.Load() {
		_ = m.c.SetReadDeadline(time.Now().Add(m.idle))
	} else {
		_ = m.c.SetReadDeadline(m.until)
	}
	return m.c.Read(p)
}

func (m *mcpStream) Write(p []byte) (int, error) {
	if m.admitted.Load() {
		_ = m.c.SetWriteDeadline(time.Now().Add(writeWait))
	} else {
		_ = m.c.SetWriteDeadline(m.until)
	}
	return m.c.Write(p)
}

func (m *mcpStream) Close() error { return m.c.Close() }

// PeerPID is the process on the other end, or 0 when the OS does not say.
func (m *mcpStream) PeerPID() int { return m.pid }

// PeerPID returns the process on the other end of a stream a Handler was
// given, or 0 when it is not known.
func PeerPID(stream any) int {
	if p, ok := stream.(interface{ PeerPID() int }); ok {
		return p.PeerPID()
	}
	return 0
}

func ensureDir(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, dirMode); err != nil {
			return fmt.Errorf("appsock: mkdir %s: %w", dir, err)
		}
		if err := os.Chmod(dir, dirMode); err != nil {
			return fmt.Errorf("appsock: chmod %s: %w", dir, err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("appsock: stat %s: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("appsock: %s is a symlink", dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("appsock: %s is not a directory", dir)
	}
	return nil
}

func checkDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("appsock: stat %s: %w", dir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("appsock: %s is a symlink", dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("appsock: %s is not a directory", dir)
	}
	return checkDirOwner(dir, info)
}

func checkSocket(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("appsock: stat socket: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("appsock: %s is not a socket", path)
	}
	return checkSocketOwner(path, info)
}

func clearStale(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("appsock: stat %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("appsock: %s is a symlink", path)
	}
	if info.IsDir() {
		return fmt.Errorf("appsock: %s is a directory", path)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("appsock: %s exists and is not a socket", path)
	}
	conn, err := net.DialTimeout("unix", path, staleDialWait)
	if err == nil {
		conn.Close()
		return fmt.Errorf("appsock: %s is already in use", path)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("appsock: remove stale %s: %w", path, err)
	}
	return nil
}

func checkUnixPath(path string) error {
	limit := 103
	if runtime.GOOS == "linux" {
		limit = 107
	}
	if len(path) > limit {
		return fmt.Errorf("appsock: socket path is %d bytes, over the %d byte limit", len(path), limit)
	}
	return nil
}
