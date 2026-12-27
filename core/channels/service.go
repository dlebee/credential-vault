package channels

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
	"github.com/dlebee/credential-vault/spec/vmux"
	"github.com/dlebee/credential-vault/spec/wire"
)

const (
	// SupervisorPort is the guest vsock port the vault supervisor listens
	// on. Every accepted channel dials this port and writes a channel open
	// line. Control connections use the same port; the open line tells them
	// apart.
	SupervisorPort uint32 = 1031

	// CAFile is the CA certificate copied into a TLS channel directory.
	CAFile = "ca.pem"
	// CertFile is the client certificate in a TLS channel directory.
	CertFile = "cert.pem"
	// KeyFile is the client private key in a TLS channel directory.
	KeyFile = "key.pem"

	// KindOpen is the audit kind written when a pipe starts.
	KindOpen = "channel.open"
	// KindClose is the audit kind written when a pipe ends.
	KindClose = "channel.close"
	// KindRefuse is the audit kind written when a connection is closed
	// before a pipe starts.
	KindRefuse = "channel.refuse"

	// FieldDaemon is the daemon name on a channel audit entry.
	FieldDaemon = "daemon"
	// FieldChannel is the channel name on a channel audit entry.
	FieldChannel = "channel"
	// FieldToVault is bytes copied from the Mac client to the vault.
	FieldToVault = "to_vault"
	// FieldFromVault is bytes copied from the vault to the Mac client.
	FieldFromVault = "from_vault"
	// FieldReason is a short token on a refusal, or "reset" when the
	// machine crashed. It is omitted on a clean close.
	FieldReason = "reason"

	// ReasonLocked means the vault was locked.
	ReasonLocked = "locked"
	// ReasonTLS means the TLS handshake failed.
	ReasonTLS = "tls"
	// ReasonDial means the supervisor could not be reached.
	ReasonDial = "dial"
	// ReasonRefused means the supervisor refused the open line.
	ReasonRefused = "refused"
	// ReasonOff means the vault has no machine.
	ReasonOff = "off"
	// ReasonReset means the machine crashed and the pipe was reset.
	ReasonReset = "reset"
	// ReasonBusy means the vault already had MaxPipesPerVault connections
	// open from the Mac: the client is told to come back later.
	ReasonBusy = "busy"
	// ReasonIdle means a client connected to a plain tcp channel and sent
	// nothing for firstDataTimeout.
	ReasonIdle = "idle"
	// FieldRepeats is on a refusal entry: how many more refusals of the
	// same kind on the same channel were not written since the last one.
	FieldRepeats = "repeats"

	handshakeTimeout = 10 * time.Second
)

// MaxPipesPerVault caps the connections open at once from the Mac into one
// vault, across its channels, when the engine has not set a cap sized by
// the vault's memory (SetMaxPipes). Connections travel as streams over a
// few vsock connections (spec/vmux), so the cap protects the vault's
// memory, not the VM's vsock limit. A client over the cap gets "busy"
// (503) and the vault keeps serving. A var for tests.
var MaxPipesPerVault = 1024

// firstDataTimeout is how long a connection to a plain tcp channel may
// stay silent after it connects. Any account on the computer can connect
// to a loopback port, so a connection reaches the vault and counts toward
// MaxPipesPerVault only once it has sent something. A tls channel has its
// handshake deadline instead.
const firstDataTimeout = handshakeTimeout

// refuseEvery is how often one kind of refusal on one channel is written
// to the audit log; the ones between are counted in the next entry.
var refuseEvery = 10 * time.Second

// nameRE is the intersection of a manifest id and a start-params slug:
// a letter, then letters, digits, or dashes, not ending in a dash.
var nameRE = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Errors returned by [Service], wrapped with the vault or plugin name.
var (
	// ErrNoAuditor means Start was called for a vault with no audit log.
	ErrNoAuditor = errors.New("channels: no auditor")
	// ErrClosed means the service has been closed.
	ErrClosed = errors.New("channels: closed")
	// ErrBusy means Start is already in progress for this plugin.
	ErrBusy = errors.New("channels: start in progress")
)

// Auditor records one channel event. *[audit.Log] implements Auditor.
type Auditor interface {
	// Append adds one entry and returns it with the log's timestamp.
	Append(audit.Entry) (audit.Entry, error)
}

// Service is the Mac-side listeners for one data root.
//
// Connections, SetLocked, and Close may run together. Start and Stop for
// one plugin run one at a time. Do not copy a Service.
type Service struct {
	mu      sync.Mutex
	root    string
	closed  bool
	vaults  map[string]*vaultState
	runs    map[string]*running
	pending map[string]bool
	pipes   map[*pipe]*endpoint
	// refused throttles refusal entries: key is endpoint key + reason.
	refused map[string]*refuseCount
	// firstData replaces firstDataTimeout when set. Tests set it.
	firstData time.Duration
}

type refuseCount struct {
	last   time.Time
	missed int
}

type vaultState struct {
	machine vm.Machine
	auditor Auditor
	locked  bool
	// pool carries this vault's channel connections as streams over a
	// few vsock connections (spec/vmux), so the number of Mac clients is
	// not bounded by the VM's vsock limit.
	pool *vmux.Pool
	// maxPipes caps open connections into this vault; 0 is
	// MaxPipesPerVault.
	maxPipes int
}

type running struct {
	stopped bool
	specs   []chanSpec
	wg      sync.WaitGroup
	ends    []*endpoint
	info    map[string]protocol.Channel
}

type endpoint struct {
	key     string
	vault   string
	plugin  string
	daemon  string
	channel string
	info    protocol.Channel
	ln      net.Listener
	tlsCfg  *tls.Config
	unix    string
	http    bool
}

type pipe struct {
	// waiting is true while the pipe is held for its first bytes and does
	// not count toward the vault's cap. Service.mu guards it.
	waiting bool

	mu     sync.Mutex
	closed bool
	c      net.Conn
	v      net.Conn
	cancel context.CancelFunc
	ctx    context.Context
}

func newPipe(c net.Conn) *pipe {
	ctx, cancel := context.WithCancel(context.Background())
	return &pipe{c: c, cancel: cancel, ctx: ctx}
}

func (p *pipe) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	p.closed = true
	p.cancel()
	if p.c != nil {
		_ = p.c.Close()
	}
	if p.v != nil {
		_ = p.v.Close()
	}
}

func (p *pipe) alive() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.closed
}

// setClient swaps the accepted connection for its TLS wrapper.
// The raw connection is not closed; the wrapper owns it.
// A closed pipe closes c and reports false.
func (p *pipe) setClient(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		_ = c.Close()
		return false
	}
	p.c = c
	return true
}

// vaultConn is the supervisor connection handed to [wire.Splice].
//
// Splice calls CloseWrite on this side when the client reaches a clean EOF.
// If the vsock already implements CloseWrite, that half-close is kept and
// the vault can still send. Otherwise CloseWrite closes the vsock so the
// vault peer unblocks and the splice returns. A macOS vsock is not
// guaranteed to implement CloseWrite, and the fake VM's pipe does not.
type vaultConn struct {
	net.Conn
}

// CloseWrite half-closes the vsock, or closes it when half-close is impossible.
func (v *vaultConn) CloseWrite() error {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := v.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return v.Conn.Close()
}

// setVsock records the supervisor connection.
// A closed pipe closes c and reports false.
func (p *pipe) setVsock(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		_ = c.Close()
		return false
	}
	p.v = c
	return true
}

type chanSpec struct {
	daemon string
	name   string
	tls    bool
	unix   bool
	http   bool
	http2  bool
}

// Open prepares root for channel listeners, certificates, and sockets.
// root is created at mode 0700 when it is missing. A symlink root is refused.
func Open(root string) (*Service, error) {
	if root == "" {
		return nil, errors.New("channels: root is empty")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("channels: root: %w", err)
	}
	info, err := os.Lstat(abs)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return nil, fmt.Errorf("channels: mkdir: %w", err)
		}
		info, err = os.Lstat(abs)
	}
	if err != nil {
		return nil, fmt.Errorf("channels: root: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("channels: root is a symlink")
	}
	if !info.IsDir() {
		return nil, errors.New("channels: root is not a directory")
	}
	if err := os.Chmod(abs, 0o700); err != nil {
		return nil, fmt.Errorf("channels: chmod root: %w", err)
	}
	return &Service{root: abs}, nil
}

// SetMachine records the vault VM. Dial uses [SupervisorPort].
// A nil machine means the vault is off: open pipes are closed and new
// connections are closed until a machine is set. Setting the same machine
// again leaves open pipes alone.
func (s *Service) SetMachine(vault string, m vm.Machine) error {
	if s == nil {
		return errors.New("channels: nil service")
	}
	if err := checkName(vault, "vault"); err != nil {
		return err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrClosed
	}
	v := s.ensureVault(vault)
	same := v.machine == m
	v.machine = m
	var pipes []*pipe
	var oldPool *vmux.Pool
	if !same {
		pipes = s.takePipes(vault, "")
		oldPool = v.pool
		v.pool = nil
		if m != nil {
			v.pool = &vmux.Pool{Dial: func(ctx context.Context) (net.Conn, error) {
				return m.Dial(ctx, SupervisorPort)
			}}
		}
	}
	s.mu.Unlock()
	for _, p := range pipes {
		p.close()
	}
	if oldPool != nil {
		oldPool.Close()
	}
	return nil
}

// SetMaxPipes sets the cap on open connections into one vault (sized by
// the vault's memory). Zero or less goes back to MaxPipesPerVault.
func (s *Service) SetMaxPipes(vault string, n int) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureVault(vault).maxPipes = n
}

// SetAuditor records the vault audit log. Start refuses a vault without one.
// A nil auditor is refused.
func (s *Service) SetAuditor(vault string, a Auditor) error {
	if s == nil {
		return errors.New("channels: nil service")
	}
	if a == nil {
		return errors.New("channels: nil auditor")
	}
	if err := checkName(vault, "vault"); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	s.ensureVault(vault).auditor = a
	return nil
}

// SetLocked marks the vault locked or unlocked.
// Locked closes every open pipe for the vault. New connections are closed
// with no bytes (an http channel answers 503) until SetLocked(vault,
// false). Listeners stay bound, tcp and unix alike, so the ports do not
// move and no other program can take a port while the vault is locked.
// Only Stop and Close release them.
func (s *Service) SetLocked(vault string, locked bool) error {
	if s == nil {
		return errors.New("channels: nil service")
	}
	if err := checkName(vault, "vault"); err != nil {
		return err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return ErrClosed
	}
	v := s.ensureVault(vault)
	v.locked = locked
	var pipes []*pipe
	if locked {
		pipes = s.takePipes(vault, "")
	}
	s.mu.Unlock()
	for _, p := range pipes {
		p.close()
	}
	return nil
}

// Start listens for every channel in m and returns the map for the plugin
// start method. A second Start for the same vault and plugin, while the
// first is still running, returns the same addresses and keeps the
// listeners: that is how an unlock finds the ports a lock left bound. If m
// declares other channels than the running ones (the plugin was updated),
// the old listeners are closed and new ones opened. Ports and certificates
// are remembered under the service root, so a later Open of the same root
// binds the same ports.
func (s *Service) Start(vault string, m *manifest.Manifest) (out map[string]protocol.Channel, err error) {
	if s == nil {
		return nil, errors.New("channels: nil service")
	}
	if err := checkName(vault, "vault"); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("channels: nil manifest")
	}
	if err := checkName(m.ID, "plugin"); err != nil {
		return nil, err
	}
	specs, err := channelSpecs(m)
	if err != nil {
		return nil, err
	}
	key := runKey(vault, m.ID)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrClosed
	}
	if v := s.vaults[vault]; v == nil || v.auditor == nil {
		s.mu.Unlock()
		return nil, fmt.Errorf("channels: %s: %w", vault, ErrNoAuditor)
	}
	if r := s.runs[key]; r != nil {
		if slices.Equal(r.specs, specs) {
			copied := copyChannels(r.info)
			s.mu.Unlock()
			return copied, nil
		}
		s.mu.Unlock()
		if err := s.stopRun(key, vault, m.ID); err != nil {
			return nil, err
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return nil, ErrClosed
		}
		if s.runs[key] != nil {
			s.mu.Unlock()
			return nil, fmt.Errorf("channels: %s/%s: %w", vault, m.ID, ErrBusy)
		}
	}
	if s.pending[key] {
		s.mu.Unlock()
		return nil, fmt.Errorf("channels: %s/%s: %w", vault, m.ID, ErrBusy)
	}
	if s.pending == nil {
		s.pending = map[string]bool{}
	}
	s.pending[key] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pending, key)
		s.mu.Unlock()
	}()

	var ends []*endpoint
	defer func() {
		if err != nil {
			for _, ep := range ends {
				closeListener(ep)
			}
		}
	}()

	info := map[string]protocol.Channel{}
	for _, sp := range specs {
		ep, buildErr := s.listenOne(vault, m.ID, key, sp)
		if buildErr != nil {
			return nil, buildErr
		}
		ends = append(ends, ep)
		info[sp.name] = ep.info
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrClosed
	}
	if s.runs == nil {
		s.runs = map[string]*running{}
	}
	r := &running{ends: ends, info: info, specs: specs}
	s.runs[key] = r
	for i := range ends {
		ep := ends[i]
		r.wg.Add(1)
		go func() {
			defer r.wg.Done()
			s.accept(ep)
		}()
	}
	copied := copyChannels(info)
	s.mu.Unlock()
	return copied, nil
}

// Stop closes the plugin's listeners and open pipes.
// Remembered ports and certificates stay. Stopping a plugin that is not
// running is not an error.
func (s *Service) Stop(vault, plugin string) error {
	if s == nil {
		return errors.New("channels: nil service")
	}
	if err := checkName(vault, "vault"); err != nil {
		return err
	}
	if err := checkName(plugin, "plugin"); err != nil {
		return err
	}
	return s.stopRun(runKey(vault, plugin), vault, plugin)
}

// Close stops every plugin. A second Close is not an error.
func (s *Service) Close() error {
	if s == nil {
		return errors.New("channels: nil service")
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	var all []*running
	for _, r := range s.runs {
		r.stopped = true
		all = append(all, r)
	}
	s.runs = nil
	pipes := s.takePipes("", "")
	var pools []*vmux.Pool
	for _, v := range s.vaults {
		if v.pool != nil {
			pools = append(pools, v.pool)
			v.pool = nil
		}
	}
	s.mu.Unlock()
	for _, r := range all {
		for _, ep := range r.ends {
			closeListener(ep)
		}
	}
	for _, p := range pipes {
		p.close()
	}
	for _, p := range pools {
		p.Close()
	}
	for _, r := range all {
		r.wg.Wait()
	}
	return nil
}

func (s *Service) stopRun(key, vault, plugin string) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	r := s.runs[key]
	if r == nil {
		s.mu.Unlock()
		return nil
	}
	delete(s.runs, key)
	r.stopped = true
	pipes := s.takePipes(vault, plugin)
	s.mu.Unlock()
	for _, ep := range r.ends {
		closeListener(ep)
	}
	for _, p := range pipes {
		p.close()
	}
	r.wg.Wait()
	return nil
}

func (s *Service) ensureVault(vault string) *vaultState {
	if s.vaults == nil {
		s.vaults = map[string]*vaultState{}
	}
	v := s.vaults[vault]
	if v == nil {
		v = &vaultState{}
		s.vaults[vault] = v
	}
	return v
}

func (s *Service) takePipes(vault, plugin string) []*pipe {
	var out []*pipe
	for p, ep := range s.pipes {
		if vault != "" && ep.vault != vault {
			continue
		}
		if plugin != "" && ep.plugin != plugin {
			continue
		}
		out = append(out, p)
		delete(s.pipes, p)
	}
	return out
}

func (s *Service) listenOne(vault, plugin, key string, sp chanSpec) (*endpoint, error) {
	ep := &endpoint{
		key:     key,
		vault:   vault,
		plugin:  plugin,
		daemon:  sp.daemon,
		channel: sp.name,
		http:    sp.http,
	}
	if sp.unix {
		dir, err := mkdirUnder(s.root, "sockets", vault, plugin)
		if err != nil {
			return nil, err
		}
		path := filepath.Join(dir, sp.name+".sock")
		ln, err := listenUnix(path)
		if err != nil {
			return nil, err
		}
		ep.ln = ln
		ep.unix = path
		ep.info = protocol.Channel{Address: filepath.ToSlash(path)}
	} else {
		dir, err := mkdirUnder(s.root, "channels", vault, plugin, sp.name)
		if err != nil {
			return nil, err
		}
		ln, port, err := listenTCP(dir)
		if err != nil {
			return nil, err
		}
		ep.ln = ln
		host := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		ep.info = protocol.Channel{Address: host}
		if sp.tls {
			cfg, ca, cert, key, err := prepareTLS(s.root, vault, plugin, sp.name)
			if err != nil {
				ln.Close()
				return nil, err
			}
			if sp.http2 {
				cfg = cfg.Clone()
				cfg.NextProtos = []string{"h2", "http/1.1"}
			}
			ep.tlsCfg = cfg
			ep.info = protocol.Channel{
				Address: "https://" + host,
				CA:      filepath.ToSlash(ca),
				Cert:    filepath.ToSlash(cert),
				Key:     filepath.ToSlash(key),
			}
		}
	}
	if err := ep.info.Validate(); err != nil {
		closeListener(ep)
		return nil, fmt.Errorf("channels: %s/%s/%s: %w", vault, plugin, sp.name, err)
	}
	return ep, nil
}

func (s *Service) accept(ep *endpoint) {
	delay := time.Duration(0)
	for {
		c, err := ep.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// Out of file descriptors, or another passing error: wait and
			// keep serving, so the channel never stops for good.
			delay = acceptBackoff(delay)
			time.Sleep(delay)
			continue
		}
		delay = 0
		if !s.spawn(ep, c) {
			_ = c.Close()
			return
		}
	}
}

// acceptBackoff is the wait after a failed Accept: 5 ms doubling to 1 s.
func acceptBackoff(d time.Duration) time.Duration {
	if d == 0 {
		return 5 * time.Millisecond
	}
	if d *= 2; d > time.Second {
		d = time.Second
	}
	return d
}

func (s *Service) spawn(ep *endpoint, c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	r := s.runs[ep.key]
	if r == nil || r.stopped {
		return false
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		s.serveConn(ep, c)
	}()
	return true
}

func (s *Service) serveConn(ep *endpoint, raw net.Conn) {
	p := newPipe(raw)
	client := net.Conn(raw)
	refuse := func(reason string) {
		if reason != "" {
			_ = s.audit(ep, KindRefuse, pipeFields(ep, 0, 0, reason))
		}
		// A tls channel has had no handshake yet: plain bytes there would
		// be noise, so only plain channels answer here.
		if reason == ReasonLocked && ep.tlsCfg == nil {
			httpRefuse(ep, client, "vault "+ep.vault+" is locked: unlock it in Credential Vault")
		}
		if reason == ReasonOff {
			httpRefuse(ep, client, "vault "+ep.vault+" is not running: unlock it in Credential Vault")
		}
		if reason == ReasonBusy {
			refuseBusy(ep, client)
		}
		_ = raw.Close()
	}
	if ep.plainTCP() {
		// Nothing is known about who connected. The connection is held,
		// outside the cap, until it sends something; a lock or a stop
		// closes it like any pipe.
		if ok, reason := s.hold(ep, p); !ok {
			refuse(reason)
			return
		}
		first, err := readFirst(raw, s.firstDataWait())
		if err != nil {
			s.untrack(p)
			var ne net.Error
			if !p.alive() {
				s.auditIfLocked(ep)
			} else if errors.As(err, &ne) && ne.Timeout() {
				_ = s.audit(ep, KindRefuse, pipeFields(ep, 0, 0, ReasonIdle))
			}
			p.close()
			return
		}
		client = &prefixConn{Conn: raw, first: first}
	}
	ok, reason := s.track(ep, p)
	if !ok {
		s.untrack(p)
		refuse(reason)
		return
	}
	defer s.untrack(p)
	defer p.close()

	if ep.tlsCfg != nil {
		_ = raw.SetDeadline(time.Now().Add(handshakeTimeout))
		tc := tls.Server(raw, ep.tlsCfg)
		// Handshake returns only after the client certificate is accepted.
		// TLS 1.3 can tell the client the server flight is done before that.
		// Nothing is spliced until Handshake returns.
		err := tc.Handshake()
		_ = raw.SetDeadline(time.Time{})
		if err != nil {
			_ = tc.Close()
			if p.alive() {
				_ = s.audit(ep, KindRefuse, pipeFields(ep, 0, 0, ReasonTLS))
			} else {
				s.auditIfLocked(ep)
			}
			return
		}
		if !p.setClient(tc) {
			s.auditIfLocked(ep)
			return
		}
		client = tc
	}
	if !p.alive() {
		s.auditIfLocked(ep)
		return
	}
	if s.isLocked(ep.vault) {
		_ = s.audit(ep, KindRefuse, pipeFields(ep, 0, 0, ReasonLocked))
		httpRefuse(ep, client, "vault "+ep.vault+" is locked: unlock it in Credential Vault")
		return
	}
	machine := s.machineOf(ep.vault)
	if machine == nil {
		if p.alive() {
			_ = s.audit(ep, KindRefuse, pipeFields(ep, 0, 0, ReasonOff))
			httpRefuse(ep, client, "vault "+ep.vault+" is not running: unlock it in Credential Vault")
		}
		return
	}
	vs, err := s.dialVault(p.ctx, ep.vault, machine)
	if err != nil {
		s.auditDial(ep, p)
		return
	}
	if !p.setVsock(vs) {
		s.auditIfLocked(ep)
		return
	}
	if err := wire.WriteOpen(vs, wire.Open{Plugin: ep.plugin, Daemon: ep.daemon, Channel: ep.channel}); err != nil {
		s.auditDial(ep, p)
		return
	}
	if err := wire.ReadReply(vs); err != nil {
		if !p.alive() {
			s.auditIfLocked(ep)
			return
		}
		if s.isLocked(ep.vault) {
			_ = s.audit(ep, KindRefuse, pipeFields(ep, 0, 0, ReasonLocked))
			return
		}
		reason := ReasonDial
		var refused *wire.ReplyError
		if errors.As(err, &refused) {
			reason = ReasonRefused
		}
		_ = s.audit(ep, KindRefuse, pipeFields(ep, 0, 0, reason))
		return
	}
	if !p.alive() || s.isLocked(ep.vault) {
		s.auditIfLocked(ep)
		return
	}
	if err := s.audit(ep, KindOpen, pipeFields(ep, 0, 0, "")); err != nil {
		return
	}
	// The client is the first argument, so Counts.AToB is bytes toward the vault.
	// vaultConn half-closes a vsock that implements CloseWrite, and closes one
	// that does not, so a client EOF ends the splice.
	counts, spliceErr := wire.Splice(client, &vaultConn{Conn: vs})
	reason = ""
	if errors.Is(spliceErr, vm.ErrReset) {
		reason = ReasonReset
	}
	_ = s.audit(ep, KindClose, pipeFields(ep, counts.AToB, counts.BToA, reason))
}

func (s *Service) auditDial(ep *endpoint, p *pipe) {
	if !p.alive() {
		s.auditIfLocked(ep)
		return
	}
	if s.isLocked(ep.vault) {
		_ = s.audit(ep, KindRefuse, pipeFields(ep, 0, 0, ReasonLocked))
		return
	}
	_ = s.audit(ep, KindRefuse, pipeFields(ep, 0, 0, ReasonDial))
}

func (s *Service) auditIfLocked(ep *endpoint) {
	if s.isLocked(ep.vault) {
		_ = s.audit(ep, KindRefuse, pipeFields(ep, 0, 0, ReasonLocked))
	}
}

// plainTCP reports whether ep is a loopback port without tls.
func (ep *endpoint) plainTCP() bool { return ep.unix == "" && ep.tlsCfg == nil }

// hold registers p while it waits for the client's first bytes. A held
// pipe is closed by a lock or a stop but does not count toward the vault's
// cap. As many pipes may be held as may be open; one more is busy.
func (s *Service) hold(ep *endpoint, p *pipe) (bool, string) {
	return s.register(ep, p, true)
}

// track counts p toward the vault's cap, whether or not it was held.
func (s *Service) track(ep *endpoint, p *pipe) (bool, string) {
	return s.register(ep, p, false)
}

func (s *Service) register(ep *endpoint, p *pipe, waiting bool) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false, ""
	}
	r := s.runs[ep.key]
	if r == nil || r.stopped {
		return false, ""
	}
	v := s.vaults[ep.vault]
	if v == nil || v.locked {
		return false, ReasonLocked
	}
	if v.machine == nil && ep.plainTCP() {
		return false, ReasonOff
	}
	if s.pipes == nil {
		s.pipes = map[*pipe]*endpoint{}
	}
	same := 0
	for other, at := range s.pipes {
		if at.vault == ep.vault && other != p && other.waiting == waiting {
			same++
		}
	}
	limit := MaxPipesPerVault
	if v.maxPipes > 0 {
		limit = v.maxPipes
	}
	if same >= limit {
		return false, ReasonBusy
	}
	p.waiting = waiting
	s.pipes[p] = ep
	return true, ""
}

func (s *Service) firstDataWait() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.firstData > 0 {
		return s.firstData
	}
	return firstDataTimeout
}

// readFirst waits up to d for the client's first bytes and returns them.
func readFirst(c net.Conn, d time.Duration) ([]byte, error) {
	buf := make([]byte, 4096)
	_ = c.SetReadDeadline(time.Now().Add(d))
	n, err := c.Read(buf)
	_ = c.SetReadDeadline(time.Time{})
	if n == 0 {
		if err == nil {
			err = io.ErrNoProgress
		}
		return nil, err
	}
	return buf[:n], nil
}

// prefixConn is a connection whose first bytes were already read.
type prefixConn struct {
	net.Conn
	first []byte
}

func (c *prefixConn) Read(b []byte) (int, error) {
	if len(c.first) > 0 {
		n := copy(b, c.first)
		c.first = c.first[n:]
		return n, nil
	}
	return c.Conn.Read(b)
}

// CloseWrite half-closes the connection, as [wire.Splice] asks.
func (c *prefixConn) CloseWrite() error {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (s *Service) untrack(p *pipe) {
	s.mu.Lock()
	delete(s.pipes, p)
	s.mu.Unlock()
}

func (s *Service) isLocked(vault string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.vaults[vault]
	return v == nil || v.locked
}

// Stats is what the relay holds for one vault: connections open from the
// Mac, the cap, and streams open on the vault's vsock pool.
type Stats struct {
	Open    int `json:"open"`
	Max     int `json:"max"`
	Streams int `json:"streams"`
}

// Stats reports the relay's connections into vault.
func (s *Service) Stats(vault string) Stats {
	if s == nil {
		return Stats{}
	}
	s.mu.Lock()
	st := Stats{Max: MaxPipesPerVault}
	var pool *vmux.Pool
	if v := s.vaults[vault]; v != nil {
		if v.maxPipes > 0 {
			st.Max = v.maxPipes
		}
		pool = v.pool
	}
	for p, ep := range s.pipes {
		if ep.vault == vault && !p.waiting {
			st.Open++
		}
	}
	s.mu.Unlock()
	if pool != nil {
		st.Streams = pool.Streams()
	}
	return st
}

// dialVault opens a connection into the vault: a stream on the vault's
// pool, or a vsock connection of its own when the pool cannot open one.
func (s *Service) dialVault(ctx context.Context, vault string, machine vm.Machine) (net.Conn, error) {
	s.mu.Lock()
	var pool *vmux.Pool
	if v := s.vaults[vault]; v != nil && v.machine == machine {
		pool = v.pool
	}
	s.mu.Unlock()
	if pool != nil {
		if st, err := pool.Open(ctx); err == nil {
			return st, nil
		}
	}
	return machine.Dial(ctx, SupervisorPort)
}

func (s *Service) machineOf(vault string) vm.Machine {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v := s.vaults[vault]; v != nil {
		return v.machine
	}
	return nil
}

func (s *Service) auditor(vault string) Auditor {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v := s.vaults[vault]; v != nil {
		return v.auditor
	}
	return nil
}

func (s *Service) audit(ep *endpoint, kind string, fields map[string]string) error {
	if kind == KindRefuse {
		write, missed := s.throttleRefuse(ep.key + "\x00" + fields[FieldReason])
		if !write {
			return nil
		}
		if missed > 0 {
			fields[FieldRepeats] = strconv.Itoa(missed)
		}
	}
	a := s.auditor(ep.vault)
	if a == nil {
		return ErrNoAuditor
	}
	_, err := a.Append(audit.Entry{
		Vault:  ep.vault,
		Plugin: ep.plugin,
		Kind:   kind,
		Fields: fields,
	})
	if err != nil {
		return fmt.Errorf("channels: audit %s: %w", kind, err)
	}
	return nil
}

// throttleRefuse says whether to write a refusal now, and how many of the
// same were skipped since the last one written.
func (s *Service) throttleRefuse(key string) (bool, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refused == nil {
		s.refused = map[string]*refuseCount{}
	}
	now := time.Now()
	rc := s.refused[key]
	if rc == nil {
		s.refused[key] = &refuseCount{last: now}
		return true, 0
	}
	if now.Sub(rc.last) < refuseEvery {
		rc.missed++
		return false, 0
	}
	missed := rc.missed
	rc.last, rc.missed = now, 0
	return true, missed
}

// refuseBusy answers a connection over the cap: a plain HTTP channel gets
// a 503 at once; a TLS channel gets its handshake first, so kubectl and
// other clients read the 503 instead of a dropped connection.
func refuseBusy(ep *endpoint, raw net.Conn) {
	msg := "vault " + ep.vault + " has too many connections open from this Mac; try again shortly"
	if ep.tlsCfg == nil {
		httpRefuse(ep, raw, msg)
		return
	}
	_ = raw.SetDeadline(time.Now().Add(handshakeTimeout))
	// HTTP/1.1 only, so the 503 below is what the client expects to read.
	cfg := ep.tlsCfg.Clone()
	cfg.NextProtos = []string{"http/1.1"}
	tc := tls.Server(raw, cfg)
	if tc.Handshake() != nil {
		return
	}
	writeRefusal(tc, msg)
	_ = tc.Close()
}

func pipeFields(ep *endpoint, to, from int64, reason string) map[string]string {
	fields := map[string]string{
		FieldDaemon:    ep.daemon,
		FieldChannel:   ep.channel,
		FieldToVault:   strconv.FormatInt(to, 10),
		FieldFromVault: strconv.FormatInt(from, 10),
	}
	if reason != "" {
		fields[FieldReason] = reason
	}
	return fields
}

func channelSpecs(m *manifest.Manifest) ([]chanSpec, error) {
	daemons := make([]string, 0, len(m.Daemons))
	for name := range m.Daemons {
		daemons = append(daemons, name)
	}
	sort.Strings(daemons)
	seen := map[string]string{}
	var out []chanSpec
	for _, daemon := range daemons {
		if err := checkName(daemon, "daemon"); err != nil {
			return nil, fmt.Errorf("channels: plugin %s: %w", m.ID, err)
		}
		names := make([]string, 0, len(m.Daemons[daemon].Channels))
		for name := range m.Daemons[daemon].Channels {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if prev, ok := seen[name]; ok {
				return nil, fmt.Errorf("channels: plugin %s: channel %q belongs to both %s and %s", m.ID, name, prev, daemon)
			}
			if err := checkName(name, "channel"); err != nil {
				return nil, fmt.Errorf("channels: plugin %s: %w", m.ID, err)
			}
			ch := m.Daemons[daemon].Channels[name]
			spec, err := specFrom(daemon, name, ch)
			if err != nil {
				return nil, fmt.Errorf("channels: plugin %s: %w", m.ID, err)
			}
			seen[name] = daemon
			out = append(out, spec)
		}
	}
	return out, nil
}

func specFrom(daemon, name string, ch manifest.Channel) (chanSpec, error) {
	switch ch.Type {
	case manifest.ChannelTCP:
		return chanSpec{daemon: daemon, name: name, tls: ch.TLS, http: ch.HTTP, http2: ch.HTTP2 && ch.TLS}, nil
	case manifest.ChannelUnix:
		if ch.TLS {
			return chanSpec{}, fmt.Errorf("channel %s: tls is only valid for tcp", name)
		}
		return chanSpec{daemon: daemon, name: name, unix: true, http: ch.HTTP}, nil
	default:
		return chanSpec{}, fmt.Errorf("channel %s: type %q is not tcp or unix", name, ch.Type)
	}
}

func checkName(name, what string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("channels: %s %q is not a name", what, name)
	}
	return nil
}

func runKey(vault, plugin string) string {
	return vault + "\x00" + plugin
}

func copyChannels(in map[string]protocol.Channel) map[string]protocol.Channel {
	out := make(map[string]protocol.Channel, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// httpRefuse answers an http channel's refused connection with 503 and a
// one-line JSON message, so the client can say why. Other channels get no
// bytes, as before. The request head is read first (briefly) so the client
// is not cut off mid-write.
func httpRefuse(ep *endpoint, c net.Conn, msg string) {
	if !ep.http || c == nil {
		return
	}
	writeRefusal(c, msg)
}

// writeRefusal reads the client's request and answers 503 with msg.
func writeRefusal(c net.Conn, msg string) {
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	req, _ := http.ReadRequest(bufio.NewReader(c))
	answer := map[string]any{"message": "credential-vault: " + msg}
	if req != nil && strings.HasPrefix(req.URL.Path, "/client/v4/") {
		// Cloudflare's API: wrangler shows only errors in its own shape.
		answer = map[string]any{"success": false, "result": nil, "messages": []any{},
			"errors": []any{map[string]any{"code": http.StatusServiceUnavailable, "message": "credential-vault: " + msg}}}
	}
	body, _ := json.Marshal(answer)
	_, _ = fmt.Fprintf(c, "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}
