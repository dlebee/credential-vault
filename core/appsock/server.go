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
	"syscall"
	"time"
)

const (
	openWait      = 10 * time.Second
	staleDialWait = 200 * time.Millisecond
	dirMode       = 0o700
	sockMode      = 0o600
)

// Server is a listening app socket.
type Server struct {
	path    string
	ln      net.Listener
	handler Handler

	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
	closed bool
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
		s.conns[c] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.serveConn(c)
	}
}

func (s *Server) serveConn(c net.Conn) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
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

	_ = c.SetDeadline(time.Now().Add(openWait))
	line, err := readLimitedLine(c, MaxOpenLine)
	_ = c.SetDeadline(time.Time{})
	if err != nil {
		return
	}
	open, err := parseOpen(line)
	if err != nil {
		_ = writeJSONLine(c, sshAgentReply{Error: oneLine(err.Error())})
		return
	}

	switch open.Op {
	case opMCP:
		_ = s.handler.MCP(s.ctx, open.Token, uc)
	case opSSHAgentFor:
		sock, err := s.handler.SSHAgentFor(s.ctx, open.PublicKey)
		if err != nil {
			_ = writeJSONLine(c, sshAgentReply{Error: oneLine(err.Error())})
			return
		}
		if sock == "" || sock[0] != '/' {
			_ = writeJSONLine(c, sshAgentReply{Error: "socket is not an absolute path"})
			return
		}
		_ = writeJSONLine(c, sshAgentReply{Socket: sock})
	case opShell:
		run, err := s.handler.Shell(s.ctx, open.Vault, open.Cols, open.Rows)
		if err != nil {
			_ = writeJSONLine(c, sshAgentReply{Error: oneLine(err.Error())})
			return
		}
		if err := writeJSONLine(c, sshAgentReply{}); err != nil {
			return
		}
		_ = run(uc)
	case opStatus:
		st, err := s.handler.Status(s.ctx)
		if err != nil {
			_ = writeJSONLine(c, sshAgentReply{Error: oneLine(err.Error())})
			return
		}
		_ = writeJSONLineMax(c, st.normalized(), MaxStatusLine)
	default:
		_ = writeJSONLine(c, sshAgentReply{Error: "unknown op"})
	}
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
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("appsock: %s is group- or world-writable", dir)
	}
	uid, ok := fileUID(info)
	if !ok {
		return fmt.Errorf("appsock: cannot read owner of %s", dir)
	}
	if uid != uint32(os.Geteuid()) {
		return fmt.Errorf("appsock: %s is owned by someone else", dir)
	}
	return nil
}

func checkSocket(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("appsock: stat socket: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("appsock: %s is not a socket", path)
	}
	if info.Mode().Perm() != sockMode {
		return fmt.Errorf("appsock: socket mode is %o, want %o", info.Mode().Perm(), sockMode)
	}
	uid, ok := fileUID(info)
	if !ok {
		return fmt.Errorf("appsock: cannot read owner of %s", path)
	}
	if uid != uint32(os.Geteuid()) {
		return fmt.Errorf("appsock: %s is owned by someone else", path)
	}
	return nil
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

func fileUID(info os.FileInfo) (uint32, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
