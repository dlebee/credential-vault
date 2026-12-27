package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/guest/supervisor"
	"github.com/dlebee/credential-vault/spec/vmux"
	"github.com/dlebee/credential-vault/spec/wire"
)

// MaxToolBytes is the largest tool file the agent will accept.
const MaxToolBytes int64 = 256 << 20

// Config is the vault, where tools are installed, and the pieces tests replace.
type Config struct {
	// Vault is the vault name reported by status. Empty uses the supervisor's
	// vault. When both are set they must match.
	Vault string
	// ToolsDir is the absolute directory tool files are installed into.
	// Empty refuses tool installs.
	ToolsDir string
	// DaemonsDir is the absolute directory daemon binaries are installed
	// into, as <DaemonsDir>/<plugin>/<name>. Empty refuses daemon installs.
	DaemonsDir string
	// RuntimesDir is the absolute directory runtime layers are installed
	// into. Empty refuses runtime installs.
	RuntimesDir string
	// DataDir is the plugins' data root, the supervisor's DataDir. A tool's
	// env may name $DATA, which becomes <DataDir>/<plugin>.
	DataDir string
	// Supervisor routes control messages and channel pipes. Nil refuses
	// plugin opens.
	Supervisor *supervisor.Supervisor
	// Unlocker opens the encrypted disk. Nil refuses unlock.
	Unlocker Unlocker
	// MaxToolBytes caps a tool file. Empty means MaxToolBytes. A larger
	// value is brought down to MaxToolBytes.
	MaxToolBytes int64
	// DialHost opens the host egress port. Nil leaves daemon proxy ports
	// unlistened; the guest process sets this to vsock 3128.
	DialHost func() (net.Conn, error)
}

// Agent accepts the app's connections and routes them.
//
// Serve is safe to call once per listener. Handle one Agent from one Serve.
type Agent struct {
	vault    string
	tools    string
	daemons  string
	runtimes string
	dataDir  string
	outMu    sync.Mutex
	out      map[string]func(daemon string, msg []byte)
	maxTool  int64
	sup      *supervisor.Supervisor
	disk     Unlocker
	dialHost func() (net.Conn, error)

	mu       sync.Mutex
	unlocked bool
	toolMu   sync.Mutex
	// checked is, by tool or runtime layer, the manifest digest whose
	// files were read and found unchanged since this agent started.
	// wheels is, by tool, the wheel files pushed for the install that is
	// under way; layers is the runtime layers being installed. All three
	// are guarded by toolMu.
	checked map[string]string
	wheels  map[string]map[string]bool
	layers  map[string]bool
	// listed is set once the host has sent its whole list (expect) and
	// the root was built from it. toolMu guards it.
	listed bool

	proxyMu sync.Mutex
	proxies map[string]*proxyServe

	// sealKeys are the login box's one-use keys, by public key (seal.go).
	sealMu   sync.Mutex
	sealKeys map[string]*sealKey
}

type proxyServe struct {
	plugin string
	daemon string
	ln     net.Listener
	cancel context.CancelFunc
}

// New checks cfg and returns an agent that is not yet listening.
func New(cfg Config) (*Agent, error) {
	max := cfg.MaxToolBytes
	if max == 0 {
		max = MaxToolBytes
	}
	if max < 0 {
		return nil, errors.New("agent: negative tool limit")
	}
	if max > MaxToolBytes {
		max = MaxToolBytes
	}
	vault := cfg.Vault
	if cfg.Supervisor != nil {
		sv := cfg.Supervisor.Vault()
		if vault == "" {
			vault = sv
		} else if vault != sv {
			return nil, errors.New("agent: vault does not match supervisor")
		}
	}
	if cfg.ToolsDir != "" && !filepath.IsAbs(cfg.ToolsDir) {
		return nil, errors.New("agent: tools directory must be absolute")
	}
	if cfg.DaemonsDir != "" && !filepath.IsAbs(cfg.DaemonsDir) {
		return nil, errors.New("agent: daemons directory must be absolute")
	}
	if cfg.RuntimesDir != "" && !filepath.IsAbs(cfg.RuntimesDir) {
		return nil, errors.New("agent: runtimes directory must be absolute")
	}
	ag := &Agent{
		vault:    vault,
		tools:    cfg.ToolsDir,
		daemons:  cfg.DaemonsDir,
		runtimes: cfg.RuntimesDir,
		dataDir:  cfg.DataDir,
		maxTool:  max,
		sup:      cfg.Supervisor,
		disk:     cfg.Unlocker,
		dialHost: cfg.DialHost,
		proxies:  map[string]*proxyServe{},
		checked:  map[string]string{},
		wheels:   map[string]map[string]bool{},
		layers:   map[string]bool{},
	}
	if cfg.Supervisor != nil {
		cfg.Supervisor.SetIntegrationHook(ag.toControlOut)
	}
	return ag, nil
}

// Serve accepts connections until ctx is cancelled or ln is closed.
// Cancelling ctx closes ln. In-flight connections are closed and Serve
// waits for them. A nil listener or agent is an error.
func (a *Agent) Serve(ctx context.Context, ln net.Listener) error {
	if a == nil {
		return errors.New("agent: nil agent")
	}
	if ln == nil {
		return errors.New("agent: nil listener")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer a.closeProxies()
	go func() {
		<-sctx.Done()
		ln.Close()
	}()

	var wg sync.WaitGroup
	defer wg.Wait()
	var delay time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if sctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return fmt.Errorf("agent: accept: %w", err)
			}
			// Out of file descriptors or another passing error: wait
			// and keep serving. Returning would leave the vault with no
			// agent until it is locked.
			delay = AcceptBackoff(delay)
			time.Sleep(delay)
			continue
		}
		delay = 0
		wg.Add(1)
		go func() {
			defer wg.Done()
			a.serveConn(sctx, c)
		}()
	}
}

func (a *Agent) serveConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			conn.Close()
		case <-done:
		}
	}()
	defer close(done)

	br := bufio.NewReaderSize(conn, 32<<10)
	line, err := readFirstLine(br, wire.MaxOpenLine)
	if err != nil {
		if errors.Is(err, errLineTooLong) {
			_ = writeResult(conn, &wire.ReplyError{Reason: "line too long"})
		}
		return
	}
	cr := &connReader{Conn: conn, r: br}
	fields, ferr := decodeFields(line)
	if ferr != nil {
		_ = writeResult(conn, &wire.ReplyError{Reason: "malformed"})
		return
	}
	if _, ok := fields["mux"]; ok {
		// The Mac carries many connections over this one (see spec/vmux):
		// each stream is served as a connection of its own.
		if string(line) != vmux.Preface {
			_ = writeResult(conn, &wire.ReplyError{Reason: "unknown mux version"})
			return
		}
		_ = vmux.Serve(cr, func(st net.Conn) { a.serveConn(ctx, st) })
		return
	}
	if _, ok := fields["op"]; ok {
		req, aerr := parseAdmin(fields)
		if aerr != nil {
			drainSizedBody(br, fields)
			_ = writeResult(conn, aerr)
			return
		}
		a.serveAdmin(ctx, conn, br, req)
		return
	}
	if _, ok := fields["plugin"]; ok {
		open, oerr := wire.ReadOpen(bytes.NewReader(append(append([]byte(nil), line...), '\n')))
		if oerr != nil {
			_ = writeResult(conn, &wire.ReplyError{Reason: openReason(oerr)})
			return
		}
		a.serveOpen(ctx, cr, open)
		return
	}
	_ = writeResult(conn, &wire.ReplyError{Reason: "invalid request"})
}

// connReader reads from a buffered reader and writes to the connection.
// CloseWrite is forwarded so wire.Splice can half-close a unix socket.
type connReader struct {
	net.Conn
	r io.Reader
}

func (c *connReader) Read(p []byte) (int, error) { return c.r.Read(p) }

func (c *connReader) CloseWrite() error {
	w, ok := c.Conn.(interface{ CloseWrite() error })
	if !ok {
		return nil
	}
	return w.CloseWrite()
}

func drainSizedBody(r io.Reader, fields map[string]json.RawMessage) {
	size, err := parseSize(fields["size"])
	if err != nil || size <= 0 {
		return
	}
	_, _ = io.CopyN(io.Discard, r, size)
}

var errLineTooLong = errors.New("line too long")

func readFirstLine(r io.Reader, max int) ([]byte, error) {
	if r == nil {
		return nil, errors.New("agent: nil reader")
	}
	buf := make([]byte, 0, 64)
	var one [1]byte
	for {
		n, err := r.Read(one[:])
		if n == 1 {
			if one[0] == '\n' {
				return buf, nil
			}
			if len(buf) >= max {
				return nil, errLineTooLong
			}
			buf = append(buf, one[0])
			if err != nil {
				if err == io.EOF {
					return nil, io.ErrUnexpectedEOF
				}
				return nil, err
			}
			continue
		}
		if err != nil {
			if err == io.EOF {
				if len(buf) == 0 {
					return nil, io.EOF
				}
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		return nil, errors.New("agent: empty read")
	}
}

func decodeFields(line []byte) (map[string]json.RawMessage, error) {
	if len(bytes.TrimSpace(line)) == 0 {
		return nil, errors.New("empty")
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return nil, errors.New("expected object")
	}
	out := map[string]json.RawMessage{}
	for dec.More() {
		tok, err = dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errors.New("expected string key")
		}
		if _, dup := out[key]; dup {
			return nil, errors.New("duplicate field")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		out[key] = append(json.RawMessage(nil), raw...)
	}
	tok, err = dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok = tok.(json.Delim)
	if !ok || delim != '}' {
		return nil, errors.New("expected end")
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return out, nil
}

func writeResult(w io.Writer, err error) error {
	if err == nil {
		return wire.WriteReply(w, nil)
	}
	var re *wire.ReplyError
	if errors.As(err, &re) && re != nil {
		return wire.WriteReply(w, re)
	}
	return wire.WriteReply(w, &wire.ReplyError{Reason: oneLine(err.Error())})
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.TrimSpace(s)
	if s == "" {
		return "failed"
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func openReason(err error) string {
	switch {
	case errors.Is(err, wire.ErrInvalidName):
		return "invalid name"
	case errors.Is(err, wire.ErrBadOpen):
		return "invalid open"
	case errors.Is(err, wire.ErrLineTooLong):
		return "line too long"
	case errors.Is(err, wire.ErrMalformed):
		return "malformed"
	default:
		return "invalid open"
	}
}

func (a *Agent) isUnlocked() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.unlocked
}

// AcceptBackoff is the wait after a failed Accept: 5 ms doubling to 1 s.
func AcceptBackoff(d time.Duration) time.Duration {
	if d == 0 {
		return 5 * time.Millisecond
	}
	if d *= 2; d > time.Second {
		d = time.Second
	}
	return d
}
