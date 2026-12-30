package egress

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/rules"
)

const (
	// DefaultRing is how many connection records are kept per rule.
	DefaultRing = 64
	// DefaultPeekTimeout is how long Serve waits for the CONNECT headers
	// and, after the 200 reply, for the TLS ClientHello.
	DefaultPeekTimeout = 5 * time.Second
	// maxHeaderBytes is the largest CONNECT header block accepted.
	maxHeaderBytes = 8 << 10
	// maxReason is the longest refusal reason written to the client.
	maxReason = 180
	// maxLookup is the most addresses accepted from one lookup.
	maxLookup = 16
)

// Audit event kinds.
const (
	// EventAllowed is written when a tunnel is established.
	EventAllowed = "egress.allowed"
	// EventRefused is written when a connection is refused.
	EventRefused = "egress.refused"
)

// Identity is the daemon that opened one proxy connection.
type Identity struct {
	// Vault is the vault the daemon runs in.
	Vault string
	// Plugin is the plugin that owns the daemon.
	Plugin string
	// Daemon is the daemon name from the plugin manifest.
	Daemon string
}

// Options are per-rule switches the network rules file does not carry.
// Both default to false.
type Options struct {
	// Private allows RFC1918, carrier-grade NAT (100.64.0.0/10), and
	// IPv6 unique local (fc00::/7) addresses when this rule is an exact
	// host, with no wildcard, and it is the rule that allowed the
	// connection. Loopback, link-local, and the other always-refused
	// ranges stay closed.
	Private bool
	// Plain allows a connection that does not start with a TLS
	// ClientHello. A stream that is TLS is still checked for SNI.
	Plain bool
}

// LogFunc returns the open audit log for a vault.
//
// Return the same *audit.Log for a given vault for as long as the proxy
// uses it. Two logs on one directory are not safe; see core/audit.
type LogFunc func(vault string) (*audit.Log, error)

// DialContext opens the upstream connection. It has the same shape as
// [net.Dialer.DialContext].
type DialContext func(ctx context.Context, network, address string) (net.Conn, error)

// Resolver looks up the addresses of a hostname. [net.Resolver] implements it.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

// GenerationFunc returns the rules generation for a vault. The counter
// rises on each rules change. An error fails the connection closed.
type GenerationFunc func(vault string) (uint64, error)

// Option configures a [Proxy].
type Option func(*Proxy) error

// WithDialContext sets the function that opens the upstream connection.
//
// Serve calls it with the pinned IP and port, after the name has been
// resolved once and every address has been checked. The context carries
// the CONNECT hostname; read it with [DialHost]. A dialer must not look
// the name up again.
func WithDialContext(dial DialContext) Option {
	return func(p *Proxy) error {
		if dial == nil {
			return errors.New("egress: nil dialer")
		}
		p.dial = dial
		return nil
	}
}

// WithResolver sets the resolver used for the single lookup before a dial.
func WithResolver(r Resolver) Option {
	return func(p *Proxy) error {
		if r == nil {
			return errors.New("egress: nil resolver")
		}
		p.resolver = r
		return nil
	}
}

// WithGeneration sets the function that returns the vault's rules generation.
// A nil function is rejected. When the option is omitted, the generation is 0.
func WithGeneration(fn GenerationFunc) Option {
	return func(p *Proxy) error {
		if fn == nil {
			return errors.New("egress: nil generation")
		}
		p.gen = fn
		return nil
	}
}

// WithClock sets the clock used for activity times and for the one-minute
// refusal window. A nil clock is rejected. The clock may be called with
// the proxy lock held and must not call back into the proxy.
func WithClock(now func() time.Time) Option {
	return func(p *Proxy) error {
		if now == nil {
			return errors.New("egress: nil clock")
		}
		p.clock = now
		return nil
	}
}

// WithRingSize sets how many connection records are kept per rule.
// n must be positive.
func WithRingSize(n int) Option {
	return func(p *Proxy) error {
		if n < 1 {
			return fmt.Errorf("egress: ring size %d is invalid", n)
		}
		p.ring = n
		return nil
	}
}

// WithPeekTimeout sets how long Serve waits for the CONNECT headers and
// for the TLS ClientHello. d must be positive.
func WithPeekTimeout(d time.Duration) Option {
	return func(p *Proxy) error {
		if d <= 0 {
			return fmt.Errorf("egress: peek timeout %s is invalid", d)
		}
		p.peek = d
		return nil
	}
}

// AfterFunc schedules f to run after d. The returned function stops the
// timer and reports whether it was still pending. [time.AfterFunc] has
// this shape. Tests inject a clock-driven scheduler so a refusal window
// can end without a real sleep.
type AfterFunc func(d time.Duration, f func()) (stop func() bool)

// WithAfterFunc sets the scheduler used to write a coalesced refusal when
// its one-minute window ends. A nil function is rejected. When the option
// is omitted, [time.AfterFunc] is used.
func WithAfterFunc(fn AfterFunc) Option {
	return func(p *Proxy) error {
		if fn == nil {
			return errors.New("egress: nil after func")
		}
		p.after = fn
		return nil
	}
}

func defaultAfter(d time.Duration, f func()) func() bool {
	if d < 0 {
		d = 0
	}
	tm := time.AfterFunc(d, f)
	return tm.Stop
}

type hostKey struct{}
type pinKey struct{}

// DialHost returns the CONNECT hostname for the dial in progress.
// [DialContext] is called with a pinned IP, not this name.
func DialHost(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	h, ok := ctx.Value(hostKey{}).(string)
	return h, ok && h != ""
}

// PinnedIPs returns the addresses accepted for the dial in ctx.
// The slice is a copy.
func PinnedIPs(ctx context.Context) []net.IP {
	if ctx == nil {
		return nil
	}
	ips, _ := ctx.Value(pinKey{}).([]net.IP)
	if len(ips) == 0 {
		return nil
	}
	out := make([]net.IP, len(ips))
	for i, ip := range ips {
		out[i] = append(net.IP(nil), ip...)
	}
	return out
}

// Proxy is the egress proxy for every vault.
//
// A Proxy is safe for concurrent use. The rules owner calls [Proxy.Recheck]
// after every change to a vault's rules.
type Proxy struct {
	rules    *rules.Store
	logs     LogFunc
	dial     DialContext
	resolver Resolver
	gen      GenerationFunc
	clock    func() time.Time
	ring     int
	peek     time.Duration

	after    AfterFunc
	mu       sync.Mutex
	opts     map[string]Options
	passages map[*passage]struct{}
	stats    map[ruleKey]*ruleState
	refusals map[string][]Refusal
	buckets  map[refusalKey]*refusalBucket
	tunnels  map[string]map[*live]struct{}
	nextID   atomic.Uint64
	closed   bool
	stopTick func() bool
}

// live is one established tunnel.
type live struct {
	id       Identity
	host     string
	hostport string
	port     int
	rule     string
	ip       net.IP
	gen      uint64
	plain    bool
	way      *passage // the passage it went through, if not a rule
	client   net.Conn
	up       net.Conn
	started  time.Time
	bytesIn  atomic.Int64
	bytesOut atomic.Int64

	mu   sync.Mutex
	cut  bool
	done bool
	once sync.Once
}

// New returns a proxy that asks store whether a daemon may connect.
//
// logs is called for every audit entry. The dialer and the resolver are
// required: a missing one is an error, so the proxy never falls back to
// the network by accident. Tests pass the fake internet and a resolver
// that does not use DNS.
func New(store *rules.Store, logs LogFunc, opts ...Option) (*Proxy, error) {
	if store == nil {
		return nil, errors.New("egress: nil rules store")
	}
	if logs == nil {
		return nil, errors.New("egress: nil audit log")
	}
	p := &Proxy{
		rules:    store,
		logs:     logs,
		clock:    time.Now,
		ring:     DefaultRing,
		peek:     DefaultPeekTimeout,
		after:    defaultAfter,
		opts:     map[string]Options{},
		stats:    map[ruleKey]*ruleState{},
		refusals: map[string][]Refusal{},
		buckets:  map[refusalKey]*refusalBucket{},
		tunnels:  map[string]map[*live]struct{}{},
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, errors.New("egress: nil option")
		}
		if err := opt(p); err != nil {
			return nil, err
		}
	}
	if p.dial == nil {
		return nil, errors.New("egress: dialer is required")
	}
	if p.resolver == nil {
		return nil, errors.New("egress: resolver is required")
	}
	return p, nil
}

// SetOptions sets the per-rule options for vault. rule is the rule's
// host:port, the same string [rules.Rule.Host] uses. Options for a
// wildcard rule are stored, but Private is ignored unless the rule is an
// exact host. An empty vault or a rule that is not host:port is an error.
func (p *Proxy) SetOptions(vault, rule string, opts Options) error {
	if p == nil {
		return errors.New("egress: set options: nil proxy")
	}
	if vault == "" {
		return errors.New("egress: set options: vault is empty")
	}
	host, port, ok := splitRule(strings.ToLower(strings.TrimSpace(rule)))
	if !ok || host == "" || port == "" {
		return fmt.Errorf("egress: set options: rule %q is not host:port", rule)
	}
	if _, err := strconv.Atoi(port); err != nil {
		return fmt.Errorf("egress: set options: rule %q is not host:port", rule)
	}
	canon := strings.ToLower(host) + ":" + port
	p.mu.Lock()
	p.opts[vault+"\x00"+canon] = opts
	p.mu.Unlock()
	return nil
}

func (p *Proxy) options(vault, rule string) Options {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.opts[vault+"\x00"+strings.ToLower(rule)]
}

func (p *Proxy) now() time.Time {
	if p == nil || p.clock == nil {
		return time.Now().UTC()
	}
	t := p.clock()
	if t.IsZero() {
		return time.Now().UTC()
	}
	return t.UTC()
}

func (p *Proxy) generation(vault string) (uint64, error) {
	if p.gen == nil {
		return 0, nil
	}
	g, err := p.gen(vault)
	if err != nil {
		return 0, fmt.Errorf("rules generation: %w", err)
	}
	return g, nil
}

// Serve handles one connection from a vault daemon.
//
// Only HTTP CONNECT is accepted. A plain HTTP request is answered with
// 405. A refused destination is answered with 403 and a JSON body. An
// allowed destination is dialed, answered with 200, checked for a matching
// TLS SNI, and spliced. Serve returns nil after the connection has been
// answered, including a refusal. It returns an error when the connection
// could not be handled, or when the context is cancelled.
func (p *Proxy) Serve(ctx context.Context, conn net.Conn, id Identity) error {
	if p == nil {
		return errors.New("egress: serve: nil proxy")
	}
	if ctx == nil {
		return errors.New("egress: serve: nil context")
	}
	if conn == nil {
		return errors.New("egress: serve: nil connection")
	}
	if p.isClosed() {
		return errors.New("egress: serve: proxy is closed")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	if err := p.Flush(); err != nil {
		return err
	}

	br := bufio.NewReaderSize(conn, maxHeaderBytes)
	stopRead := armRead(conn, p.peek)
	method, target, err := readConnect(br)
	stopRead()
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_ = writeStatus(conn, 400, "Bad Request", "bad request\n")
		return nil
	}
	// What follows is written by the vault: a name that is not a plugin
	// or daemon name, a method, a target. None of it is recorded as it
	// came, and each kind of refusal is one audit entry a minute.
	if !validName(id.Plugin) || !validName(id.Daemon) {
		id = Identity{Vault: id.Vault}
		_ = p.auditMalformed(id, target, "the connection does not name a plugin and a daemon")
		_ = writeStatus(conn, 403, "Forbidden", "")
		return nil
	}
	if method != "CONNECT" {
		_ = p.auditMalformed(id, target, "method is not CONNECT")
		_ = writeStatus(conn, 405, "Method Not Allowed", "")
		return nil
	}
	host, port, err := splitTarget(target)
	if err != nil {
		_ = p.auditMalformed(id, target, "bad CONNECT target")
		_ = writeStatus(conn, 400, "Bad Request", "bad CONNECT target\n")
		return nil
	}
	hostport := hostPort(host, port)

	dec, err := p.decide(ctx, id, host, port)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	if !dec.allow {
		if err := p.refuse(conn, id, host, port, dec); err != nil {
			return err
		}
		return nil
	}

	up, used, err := p.dialPinned(ctx, host, port, dec.ips)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		dec.ip = used
		dec.reason = "dial failed: " + shortErr(err)
		dec.allow = false
		dec.coalesce = true
		if err := p.refuseStatus(conn, id, host, port, dec, 502, "Bad Gateway"); err != nil {
			return err
		}
		return nil
	}
	defer up.Close()

	if err := writeStatus(conn, 200, "Connection Established", ""); err != nil {
		return fmt.Errorf("egress: write CONNECT reply: %w", err)
	}

	if dec.plain {
		return p.servePlain(ctx, conn, br, up, id, host, port, hostport, used, dec)
	}

	record, err := peekHello(br, conn, host, false, p.peek)
	if err != nil {
		reason := err.Error()
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			reason = errNotTLS.Error()
		}
		dec.allow = false
		dec.reason = reason
		dec.ip = used
		dec.coalesce = true
		if aerr := p.auditRefusal(id, host, port, dec); aerr != nil {
			return aerr
		}
		return nil
	}

	// The tunnel is allowed. Record that before any client bytes leave.
	if err := p.auditAllowed(id, host, port, used, dec); err != nil {
		return err
	}

	t := &live{
		id:       id,
		host:     host,
		hostport: hostport,
		port:     port,
		rule:     dec.rule,
		ip:       append(net.IP(nil), used...),
		gen:      dec.gen,
		plain:    false,
		way:      dec.way,
		client:   conn,
		up:       up,
		started:  p.now(),
	}
	p.addTunnel(t)
	p.noteOpen(t)
	defer p.finish(t)

	// A rule change between the check and here closes the tunnel now.
	if ok, reason, gen := p.stillAllowed(t); !ok {
		if p.markCut(t, reason, gen) {
			_ = p.auditCut(t, reason, gen)
		}
		return nil
	}

	if len(record) > 0 {
		n, werr := up.Write(record)
		t.bytesOut.Add(int64(n))
		if werr != nil {
			return nil
		}
	}
	p.splice(ctx, t, br)
	return nil
}

// servePlain splices a tunnel whose rule allows a non-TLS stream.
//
// Upstream bytes are copied to the client immediately, so a server-first
// protocol can deliver its banner while the client is still silent. The
// first bytes the client sends are still checked: a TLS ClientHello must
// carry an SNI that matches the CONNECT host. A peek timeout is not used.
func (p *Proxy) servePlain(ctx context.Context, conn net.Conn, br *bufio.Reader, up net.Conn, id Identity, host string, port int, hostport string, used net.IP, dec decision) error {
	t := &live{
		id:       id,
		host:     host,
		hostport: hostport,
		port:     port,
		rule:     dec.rule,
		ip:       append(net.IP(nil), used...),
		gen:      dec.gen,
		plain:    true,
		way:      dec.way,
		client:   conn,
		up:       up,
		started:  p.now(),
	}
	p.addTunnel(t)
	p.noteOpen(t)
	defer p.finish(t)

	if ok, reason, gen := p.stillAllowed(t); !ok {
		if p.markCut(t, reason, gen) {
			_ = p.auditCut(t, reason, gen)
		}
		return nil
	}

	stop := context.AfterFunc(ctx, func() { t.close() })
	defer stop()

	upDone := make(chan struct{})
	go func() {
		defer close(upDone)
		_, _ = io.Copy(countWriter{w: t.client, n: &t.bytesIn}, t.up)
		closeWrite(t.client)
	}()

	// Read the client in parallel with the audit write. net.Pipe has no
	// buffer, so a client write must not wait behind the audit fsync.
	type firstBytes struct {
		prefix []byte
		record []byte
		err    error
	}
	firstc := make(chan firstBytes, 1)
	go func() {
		prefix, record, err := readPlainClient(br, host)
		firstc <- firstBytes{prefix: prefix, record: record, err: err}
	}()

	// The Plain tunnel is accepted before the client speaks, so a
	// server-first banner can flow and the allow is audited while the
	// client is still silent. A later TLS ClientHello is still checked.
	if err := p.auditAllowed(id, host, port, used, dec); err != nil {
		t.close()
		<-firstc
		<-upDone
		return err
	}

	first := <-firstc
	prefix, record, err := first.prefix, first.record, first.err
	if err != nil {
		if len(prefix) == 0 && len(record) == 0 && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe)) {
			// The client closed without sending. A server-first stream
			// that already delivered its banner is still an allowed tunnel.
			t.close()
			<-upDone
			return nil
		}
		reason := err.Error()
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			reason = errBadHello.Error()
		}
		dec.allow = false
		dec.reason = reason
		dec.ip = used
		dec.coalesce = true
		t.close()
		<-upDone
		if aerr := p.auditRefusal(id, host, port, dec); aerr != nil {
			return aerr
		}
		return nil
	}

	toUp := prefix
	if len(record) > 0 {
		t.plain = false
		toUp = record
	}
	if len(toUp) > 0 {
		n, werr := up.Write(toUp)
		t.bytesOut.Add(int64(n))
		if werr != nil {
			t.close()
			<-upDone
			return nil
		}
	}

	clientDone := make(chan struct{})
	go func() {
		defer close(clientDone)
		_, _ = io.Copy(countWriter{w: t.up, n: &t.bytesOut}, br)
		closeWrite(t.up)
	}()
	<-clientDone
	<-upDone
	return nil
}

func (p *Proxy) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

// decision is the outcome of the checks before a dial.
type decision struct {
	allow      bool
	failClosed bool
	coalesce   bool
	reason     string
	rule       string
	gen        uint64
	ip         net.IP
	ips        []net.IP
	plain      bool
	way        *passage
}

// decide applies the rules, the address policy, and the fail-closed rules.
// A context error is returned as err. A policy refusal is a decision with
// allow false and a nil error.
func (p *Proxy) decide(ctx context.Context, id Identity, host string, port int) (decision, error) {
	var dec decision
	dec.coalesce = true
	gen, err := p.generation(id.Vault)
	if err != nil {
		dec.failClosed = true
		dec.coalesce = false
		dec.reason = err.Error()
		return dec, nil
	}
	dec.gen = gen

	d, err := p.rules.Allowed(id.Vault, id.Plugin, id.Daemon, host, port)
	if err != nil {
		dec.failClosed = true
		dec.coalesce = false
		dec.reason = err.Error()
		return dec, nil
	}
	if d.Rule != nil {
		dec.rule = d.Rule.Host
	}
	if d.Rule == nil || !d.Rule.Blocked {
		if dec.way = p.passageFor(id, host, port); dec.way != nil {
			d = rules.Decision{Allow: true, Reason: passageReason}
			dec.rule = hostPort(host, port)
		}
	}

	// An IP literal is refused by the address policy before the rules
	// reason, so a loopback target is reported as loopback even though
	// rules also refuse IP addresses. Only a rule for that very address
	// (rules.AskAddresses) allows one, and then it may be a private one.
	ip, literal := parseLiteral(host)
	if literal {
		if _, why := screen([]net.IP{ip}, d.Allow); why != "" {
			dec.reason = why
			dec.ip = ip
			return dec, nil
		}
	}
	if !d.Allow {
		dec.reason = d.Reason
		if dec.reason == "" {
			dec.reason = "no matching rule"
		}
		return dec, nil
	}

	opts := p.options(id.Vault, dec.rule)
	dec.plain = opts.Plain || dec.way != nil && dec.way.Plain
	privateOK := (opts.Private || literal) && exactHost(dec.rule, host)

	ips := []net.IP{ip}
	if !literal {
		ips, err = p.lookup(ctx, host)
	}
	if err != nil {
		if ctx.Err() != nil {
			return dec, ctx.Err()
		}
		dec.reason = "resolve failed: " + shortErr(err)
		return dec, nil
	}
	if bad, why := screen(ips, privateOK); why != "" {
		dec.reason = why
		dec.ip = bad
		return dec, nil
	}
	dec.allow = true
	dec.reason = d.Reason
	dec.ips = ips
	if len(ips) > 0 {
		dec.ip = ips[0]
	}
	return dec, nil
}

func (p *Proxy) lookup(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := p.resolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, errors.New("name has no addresses")
	}
	if len(addrs) > maxLookup {
		return nil, errors.New("too many addresses")
	}
	out := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		if a.IP == nil {
			continue
		}
		out = append(out, append(net.IP(nil), a.IP...))
	}
	if len(out) == 0 {
		return nil, errors.New("name has no addresses")
	}
	return out, nil
}

func (p *Proxy) dialPinned(ctx context.Context, host string, port int, ips []net.IP) (net.Conn, net.IP, error) {
	var last error
	var lastIP net.IP
	pins := make([]net.IP, len(ips))
	for i, ip := range ips {
		pins[i] = append(net.IP(nil), ip...)
	}
	for _, ip := range ips {
		lastIP = ip
		addr := net.JoinHostPort(dialIP(ip), strconv.Itoa(port))
		dctx := context.WithValue(ctx, hostKey{}, host)
		dctx = context.WithValue(dctx, pinKey{}, pins)
		c, err := p.dial(dctx, "tcp", addr)
		if err == nil {
			if c == nil {
				return nil, ip, errors.New("dialer returned a nil connection")
			}
			return c, ip, nil
		}
		last = err
		if ctx.Err() != nil {
			return nil, ip, ctx.Err()
		}
	}
	if last == nil {
		last = errors.New("no address to dial")
	}
	return nil, lastIP, last
}

// dialIP is the address passed to the dialer. IPv4 is dotted, IPv6 is
// the canonical form, so the dialer connects to the pinned address.
func dialIP(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

// refuse writes a 403 and records the refusal.
func (p *Proxy) refuse(conn net.Conn, id Identity, host string, port int, dec decision) error {
	return p.refuseStatus(conn, id, host, port, dec, 403, "Forbidden")
}

func (p *Proxy) refuseStatus(conn net.Conn, id Identity, host string, port int, dec decision, code int, text string) error {
	if err := p.auditRefusal(id, host, port, dec); err != nil {
		// The client is still refused. The audit error is returned after
		// the response so the caller can see the log failed.
		_ = writeRefuse(conn, code, text, hostPort(host, port), dec.rule, dec.reason)
		return err
	}
	return writeRefuse(conn, code, text, hostPort(host, port), dec.rule, dec.reason)
}

// auditRefusal records a refusal. Fail-closed refusals are written at
// once. Other refusals are merged for one minute.
func (p *Proxy) auditRefusal(id Identity, host string, port int, dec decision) error {
	at := p.now()
	hostport := hostPort(host, port)
	p.noteRefusalActivity(id, hostport, dec.rule, dec.reason, dec.gen, at)
	entry := p.entry(id, EventRefused, host, port, dec.ip, dec.rule, dec.reason, dec.gen, "refused")
	if !dec.coalesce || dec.failClosed {
		entry.Fields["count"] = "1"
		return p.append(id.Vault, entry)
	}
	key := refusalKey{
		vault:    id.Vault,
		plugin:   id.Plugin,
		daemon:   id.Daemon,
		hostport: hostport,
		reason:   dec.reason,
	}
	return p.bucketRefusal(key, entry, at)
}

func (p *Proxy) auditAllowed(id Identity, host string, port int, ip net.IP, dec decision) error {
	entry := p.entry(id, EventAllowed, host, port, ip, dec.rule, dec.reason, dec.gen, "allowed")
	return p.append(id.Vault, entry)
}

// maxTargetShown is how much of a request's target a refusal keeps.
const maxTargetShown = 128

// maxNameLen is the longest plugin or daemon name a connection may give.
const maxNameLen = 64

// validName reports whether s has the shape of a plugin or daemon name.
func validName(s string) bool {
	if s == "" || len(s) > maxNameLen || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// clipTarget makes a request target safe to record: printable ASCII, cut
// to maxTargetShown bytes.
func clipTarget(target string) string {
	cut := false
	if len(target) > maxTargetShown {
		target, cut = target[:maxTargetShown], true
	}
	b := []byte(target)
	for i, c := range b {
		if c < 0x21 || c > 0x7e {
			b[i] = '?'
		}
	}
	if cut {
		return string(b) + "..."
	}
	return string(b)
}

// auditMalformed records a request refused before any rule was looked at.
// Every such request of one identity and one reason within a minute is one
// entry, whatever its target; the entry shows the latest target, clipped.
func (p *Proxy) auditMalformed(id Identity, target, reason string) error {
	if id.Vault == "" {
		return nil
	}
	gen, _ := p.generation(id.Vault)
	at := p.now()
	shown := clipTarget(target)
	p.noteRefusalActivity(id, shown, "", reason, gen, at)
	entry := p.entry(id, EventRefused, shown, 0, nil, "", reason, gen, "refused")
	key := refusalKey{vault: id.Vault, plugin: id.Plugin, daemon: id.Daemon, reason: reason}
	return p.bucketRefusal(key, entry, at)
}

func (p *Proxy) entry(id Identity, kind, host string, port int, ip net.IP, rule, reason string, gen uint64, disposition string) audit.Entry {
	req := strconv.FormatUint(p.nextID.Add(1), 10)
	portText := ""
	if port > 0 {
		portText = strconv.Itoa(port)
	}
	return audit.Entry{
		Vault:  id.Vault,
		Plugin: id.Plugin,
		Kind:   kind,
		Fields: map[string]string{
			"actor":            id.Vault + "/" + id.Plugin + "/" + id.Daemon,
			"dst_host":         host,
			"dst_ip":           formatIP(ip),
			"dst_port":         portText,
			"rule":             rule,
			"rules_generation": strconv.FormatUint(gen, 10),
			"disposition":      disposition,
			"status_detail":    reason,
			"request_id":       req,
		},
	}
}

// Recheck closes every live tunnel of vault that the current rules no
// longer allow. The rules owner calls it after every change.
//
// If the vault's rules cannot be loaded, every tunnel of that vault is
// closed and the error is returned. A tunnel that is still allowed stays
// open.
func (p *Proxy) Recheck(vault string) error {
	if p == nil {
		return errors.New("egress: recheck: nil proxy")
	}
	if vault == "" {
		return errors.New("egress: recheck: vault is empty")
	}
	if err := p.Flush(); err != nil {
		return err
	}
	list := p.snapshotTunnels(vault)
	var first error
	for _, t := range list {
		ok, reason, gen := p.stillAllowed(t)
		if ok {
			continue
		}
		if !p.markCut(t, reason, gen) {
			continue
		}
		t.close()
		if err := p.auditCut(t, reason, gen); err != nil && first == nil {
			first = err
		}
		if strings.Contains(reason, "rules: load") || strings.HasPrefix(reason, "rules generation:") {
			if first == nil {
				first = errors.New(reason)
			}
		}
	}
	// A load failure with no live tunnel is still reported, so the caller
	// knows the vault is failing closed.
	if len(list) == 0 {
		if _, err := p.rules.List(vault); err != nil {
			return fmt.Errorf("egress: recheck %s: %w", vault, err)
		}
	}
	if first != nil {
		return fmt.Errorf("egress: recheck %s: %w", vault, first)
	}
	return nil
}

func (p *Proxy) stillAllowed(t *live) (bool, string, uint64) {
	gen, err := p.generation(t.id.Vault)
	if err != nil {
		return false, err.Error(), 0
	}
	d, err := p.rules.Allowed(t.id.Vault, t.id.Plugin, t.id.Daemon, t.host, t.port)
	if err != nil {
		return false, err.Error(), gen
	}
	// A passage that has ended may have a rule in its place.
	if t.way != nil && (d.Rule == nil || !d.Rule.Blocked) && p.isOpen(t.way) {
		return true, "", gen
	}
	if !d.Allow {
		reason := d.Reason
		if t.way != nil {
			reason = "the sign-in is over"
		}
		if reason == "" {
			reason = "no matching rule"
		}
		return false, reason, gen
	}
	rule := ""
	if d.Rule != nil {
		rule = d.Rule.Host
	}
	opts := p.options(t.id.Vault, rule)
	if t.plain && !opts.Plain {
		return false, "non-TLS streams are not allowed", gen
	}
	_, literal := parseLiteral(t.host)
	privateOK := (opts.Private || literal) && exactHost(rule, t.host)
	if t.ip != nil {
		if _, why := screen([]net.IP{t.ip}, privateOK); why != "" {
			return false, why, gen
		}
	}
	return true, "", gen
}

func (p *Proxy) auditCut(t *live, reason string, gen uint64) error {
	dec := decision{
		reason: "closed: " + reason,
		rule:   t.rule,
		gen:    gen,
		ip:     t.ip,
	}
	// A cut is one event, not a burst of new connections.
	dec.coalesce = false
	dec.failClosed = true
	return p.auditRefusal(t.id, t.host, t.port, dec)
}

func (p *Proxy) addTunnel(t *live) {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := p.tunnels[t.id.Vault]
	if m == nil {
		m = map[*live]struct{}{}
		p.tunnels[t.id.Vault] = m
	}
	m[t] = struct{}{}
}

func (p *Proxy) snapshotTunnels(vault string) []*live {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := p.tunnels[vault]
	out := make([]*live, 0, len(m))
	for t := range m {
		out = append(out, t)
	}
	return out
}

func (p *Proxy) markCut(t *live, reason string, gen uint64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.done || t.cut {
		return false
	}
	t.cut = true
	_ = reason
	_ = gen
	return true
}

func (t *live) close() {
	t.once.Do(func() {
		if t.client != nil {
			_ = t.client.Close()
		}
		if t.up != nil {
			_ = t.up.Close()
		}
	})
}

func (p *Proxy) finish(t *live) {
	t.mu.Lock()
	if t.done {
		t.mu.Unlock()
		return
	}
	t.done = true
	cut := t.cut
	t.mu.Unlock()

	result := ResultClosed
	if cut {
		result = ResultCut
	}
	// Remove the tunnel and fold its bytes into the counters under one
	// lock, so Snapshot never sees the bytes twice or not at all.
	end := p.now()
	in := t.bytesIn.Load()
	out := t.bytesOut.Load()
	dur := end.Sub(t.started)
	if dur < 0 {
		dur = 0
	}
	rec := Record{
		Time:     t.started,
		Host:     t.hostport,
		Plugin:   t.id.Plugin,
		Daemon:   t.id.Daemon,
		BytesIn:  in,
		BytesOut: out,
		Duration: dur,
		Result:   result,
	}
	p.mu.Lock()
	if m := p.tunnels[t.id.Vault]; m != nil {
		delete(m, t)
	}
	st := p.statLocked(t.id.Vault, t.rule)
	st.bytesIn += in
	st.bytesOut += out
	if end.After(st.last) {
		st.last = end
	}
	st.ring = append([]Record{rec}, st.ring...)
	if len(st.ring) > p.ring {
		st.ring = st.ring[:p.ring]
	}
	p.mu.Unlock()

	t.close()
}

// splice copies bytes in both directions until either side ends or the
// tunnel is cut. It does not decrypt or terminate TLS.
func (p *Proxy) splice(ctx context.Context, t *live, br *bufio.Reader) {
	stop := context.AfterFunc(ctx, func() { t.close() })
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(countWriter{w: t.up, n: &t.bytesOut}, br)
		closeWrite(t.up)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(countWriter{w: t.client, n: &t.bytesIn}, t.up)
		closeWrite(t.client)
	}()
	wg.Wait()
}

type countWriter struct {
	w io.Writer
	n *atomic.Int64
}

func (c countWriter) Write(b []byte) (int, error) {
	n, err := c.w.Write(b)
	if n > 0 {
		c.n.Add(int64(n))
	}
	return n, err
}

type closeWriter interface {
	CloseWrite() error
}

func closeWrite(c net.Conn) {
	if c == nil {
		return
	}
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = c.Close()
}

// armRead bounds a read. Connections that support deadlines use them.
// A connection that does not, such as net.Pipe, is closed when the
// timeout fires so the read cannot block forever.
func armRead(conn net.Conn, d time.Duration) func() {
	if conn == nil || d <= 0 {
		return func() {}
	}
	if err := conn.SetReadDeadline(time.Now().Add(d)); err == nil {
		return func() { _ = conn.SetReadDeadline(time.Time{}) }
	}
	timer := time.AfterFunc(d, func() { _ = conn.Close() })
	return func() { timer.Stop() }
}

// readConnect reads one HTTP request head and returns the method and target.
func readConnect(br *bufio.Reader) (method, target string, err error) {
	var buf bytes.Buffer
	for {
		line, err := br.ReadSlice('\n')
		if len(line) > 0 {
			if buf.Len()+len(line) > maxHeaderBytes {
				return "", "", errors.New("header too large")
			}
			buf.Write(line)
		}
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				return "", "", errors.New("header too large")
			}
			return "", "", err
		}
		if bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) {
			break
		}
	}
	head := buf.String()
	line, _, _ := strings.Cut(head, "\n")
	line = strings.TrimRight(line, "\r")
	parts := strings.Fields(line)
	if len(parts) != 3 {
		return "", "", errors.New("bad request line")
	}
	if !strings.HasPrefix(parts[2], "HTTP/1.") {
		return "", "", errors.New("bad request line")
	}
	return parts[0], parts[1], nil
}

// splitTarget parses a CONNECT authority. The port is required.
func splitTarget(target string) (string, int, error) {
	if target == "" || strings.ContainsAny(target, " \t/\\@?#") {
		return "", 0, errors.New("bad CONNECT target")
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return "", 0, err
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return "", 0, errors.New("bad CONNECT target")
	}
	if len(portText) > 1 && portText[0] == '0' {
		return "", 0, errors.New("bad port")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, errors.New("bad port")
	}
	return host, port, nil
}

func writeStatus(conn net.Conn, code int, text, body string) error {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "HTTP/1.1 %d %s\r\n", code, text)
	if code == 405 {
		buf.WriteString("Allow: CONNECT\r\n")
	}
	if body != "" {
		fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(body))
		buf.WriteString("Content-Type: text/plain\r\n")
	}
	buf.WriteString("Connection: close\r\n\r\n")
	buf.WriteString(body)
	return writeAll(conn, buf.Bytes())
}

// writeRefuse writes a refusal. A 403 carries the JSON body the brief
// requires. Other codes carry the same body so a caller can read the reason.
func writeRefuse(conn net.Conn, code int, text, host, rule, reason string) error {
	body, err := json.Marshal(struct {
		Error  string `json:"error"`
		Reason string `json:"reason"`
		Host   string `json:"host"`
		Rule   string `json:"rule"`
	}{
		Error:  "refused",
		Reason: clipReason(reason),
		Host:   host,
		Rule:   rule,
	})
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "HTTP/1.1 %d %s\r\n", code, text)
	buf.WriteString("Content-Type: application/json\r\n")
	fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(body))
	buf.WriteString("Connection: close\r\n\r\n")
	buf.Write(body)
	return writeAll(conn, buf.Bytes())
}

func writeAll(conn net.Conn, b []byte) error {
	for len(b) > 0 {
		n, err := conn.Write(b)
		if n > 0 {
			b = b[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

// clipReason keeps a refusal reason short and free of control characters.
func clipReason(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "refused"
	}
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\r' || unicode.IsControl(r) {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
		if b.Len() >= maxReason {
			break
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return "refused"
	}
	return out
}

func shortErr(err error) string {
	if err == nil {
		return ""
	}
	return clipReason(err.Error())
}
