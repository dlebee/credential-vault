//go:build fakes

package wstest

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/dlebee/credential-vault/core/bridge"
)

// Server serves UI files and one WebSocket on 127.0.0.1.
type Server struct {
	bridge *bridge.Bridge
	uiDir  string
	ln     net.Listener
	http   *http.Server

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	recv   func([]byte)
	closed bool

	// wmu serializes frame writes: the bridge sends replies, events and
	// shell output from several goroutines, and two frames must never
	// interleave on one socket.
	wmu sync.Mutex
}

// Config is everything [Start] needs.
type Config struct {
	// Bridge receives UI messages. Required.
	Bridge *bridge.Bridge
	// UIDir is the directory of UI files. Required and absolute.
	UIDir string
}

// Start listens on 127.0.0.1 with an ephemeral port.
func Start(cfg Config) (*Server, error) {
	if cfg.Bridge == nil {
		return nil, errors.New("wstest: nil bridge")
	}
	if cfg.UIDir == "" || !filepath.IsAbs(cfg.UIDir) {
		return nil, errors.New("wstest: UI dir must be an absolute path")
	}
	st, err := os.Stat(cfg.UIDir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return nil, errors.New("wstest: UI dir is not a directory")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &Server{
		bridge: cfg.Bridge,
		uiDir:  cfg.UIDir,
		ln:     ln,
		conns:  map[net.Conn]struct{}{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/bridge", s.serveWS)
	mux.Handle("/", http.FileServer(http.Dir(cfg.UIDir)))
	s.http = &http.Server{Handler: mux}
	if err := cfg.Bridge.Attach(s); err != nil {
		_ = ln.Close()
		return nil, err
	}
	go func() { _ = s.http.Serve(ln) }()
	return s, nil
}

// Addr is the loopback address, host:port.
func (s *Server) Addr() string {
	if s == nil || s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// URL is http:// plus [Server.Addr].
func (s *Server) URL() string {
	return "http://" + s.Addr()
}

// Send implements [bridge.Transport]. Every open socket gets the message.
func (s *Server) Send(msg []byte) error {
	if s == nil {
		return errors.New("wstest: nil server")
	}
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	var first error
	for _, c := range conns {
		s.wmu.Lock()
		err := writeFrame(c, opText, msg)
		s.wmu.Unlock()
		if err != nil && first == nil {
			first = err
		}
	}
	return first
}

// SetReceive implements [bridge.Transport]. The server reads sockets itself
// and forwards frames to the bridge Receive path stored on the bridge.
func (s *Server) SetReceive(fn func(msg []byte)) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.recv = fn
	s.mu.Unlock()
}

// Close shuts the listener and every socket.
func (s *Server) Close() error {
	if s == nil {
		return errors.New("wstest: nil server")
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	conns := s.conns
	s.conns = map[net.Conn]struct{}{}
	s.mu.Unlock()
	for c := range conns {
		_ = c.Close()
	}
	if s.http != nil {
		_ = s.http.Close()
	}
	if s.ln != nil {
		return s.ln.Close()
	}
	return nil
}

func (s *Server) serveWS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !loopbackHost(r.Host) {
		http.Error(w, "loopback only", http.StatusForbidden)
		return
	}
	if !originOK(r.Header.Get("Origin"), r.Host) {
		http.Error(w, "origin refused", http.StatusForbidden)
		return
	}
	conn, rw, err := upgrade(w, r)
	if err != nil {
		http.Error(w, "upgrade failed", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = conn.Close()
		return
	}
	s.conns[conn] = struct{}{}
	recv := s.recv
	s.mu.Unlock()
	go s.readLoop(conn, rw, recv)
}

func (s *Server) readLoop(conn net.Conn, rw *bufio.ReadWriter, recv func([]byte)) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()
	reader := io.Reader(conn)
	if rw != nil {
		reader = rw
	}
	for {
		op, payload, err := readFrame(reader, bridge.MaxMessageBytes)
		if err != nil {
			return
		}
		switch op {
		case opText:
			if recv != nil {
				recv(payload)
			}
		case opPing:
			s.wmu.Lock()
			_ = writeFrame(conn, opPong, payload)
			s.wmu.Unlock()
		case opClose:
			s.wmu.Lock()
			_ = writeFrame(conn, opClose, nil)
			s.wmu.Unlock()
			return
		case opPong:
		default:
			return
		}
	}
}

func loopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func originOK(origin, host string) bool {
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" {
		return false
	}
	if u.User != nil {
		return false
	}
	oh := u.Hostname()
	if oh != "127.0.0.1" && oh != "localhost" && oh != "::1" {
		return false
	}
	// Same host:port as the request, or localhost vs 127.0.0.1 on that port.
	_, reqPort, err := net.SplitHostPort(host)
	if err != nil {
		reqPort = "80"
	}
	op := u.Port()
	if op == "" {
		op = "80"
	}
	return op == reqPort
}
