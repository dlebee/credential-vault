//go:build fakes

// Package vm is a fake hypervisor for tests (build tag fakes).
//
// The guest runs in this process. Host Dial and guest ListenVsock meet on
// an in-memory listener; each connection is a net.Pipe. The other direction,
// guest DialHost and host Listen, is the same. Nothing here opens a real
// vsock device or a disk file.
package vm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	port "github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/guest/agent"
)

// GuestEnv is the in-VM side of one machine. ListenVsock accepts host Dial.
// DialHost connects to a port the host opened with Listen. Both fail once
// the machine has finished.
//
// The guest function must return. Stop asks it to by closing Stopping.
// A guest that ignores Stopping and blocks without touching a connection
// is cut off when the grace timer fires; its goroutine stays until it
// unblocks. It must not panic.
type GuestEnv interface {
	// ListenVsock listens on a vsock port inside the guest.
	ListenVsock(port uint32) (net.Listener, error)
	// DialHost dials a port the host is listening on. It returns
	// immediately when nothing is listening.
	DialHost(port uint32) (net.Conn, error)
	// Stopping is closed when the host has asked the guest to exit.
	Stopping() <-chan struct{}
	// DiskKey returns a copy of the key read from the boot vsock
	// connection. It is nil until that read succeeds. The caller may
	// modify the copy.
	DiskKey() []byte
	// Vault is the vault name from the spec.
	Vault() string
}

// Hypervisor is the fake. Machines it creates share its guest function,
// start failure, grace period, and timer. Each machine has its own link.
//
// Hypervisor is safe for concurrent use. Do not copy it.
type Hypervisor struct {
	mu       sync.Mutex
	guest    func(GuestEnv)
	onStart  func(port.Machine)
	startErr error
	grace    time.Duration
	graceSet bool
	timer    func(time.Duration) <-chan time.Time
}

// New returns a hypervisor with no guest function. Start then runs a guest
// that only waits to be asked to exit. The disk key is still delivered.
func New() *Hypervisor { return &Hypervisor{} }

var _ port.Hypervisor = (*Hypervisor)(nil)

// SetGuest registers fn as the guest for later Start calls. A nil fn
// restores the default guest. The function runs in its own goroutine after
// the disk key has been delivered and the machine is Running.
func (h *Hypervisor) SetGuest(fn func(GuestEnv)) error {
	if h == nil {
		return errors.New("vm: guest: nil hypervisor")
	}
	h.mu.Lock()
	h.guest = fn
	h.mu.Unlock()
	return nil
}

// SetOnStart registers fn, called synchronously from Start once the state
// is Starting and before the disk key is sent. fn sees a nil DiskKey and
// Dial returns ErrNotRunning. fn may Listen so a host port is ready for
// the guest. fn must not call Start and must not block waiting for the
// guest. A nil fn clears the hook.
func (h *Hypervisor) SetOnStart(fn func(port.Machine)) error {
	if h == nil {
		return errors.New("vm: on start: nil hypervisor")
	}
	h.mu.Lock()
	h.onStart = fn
	h.mu.Unlock()
	return nil
}

// FailStart arms the next Start, on any machine of this hypervisor, to
// return err without booting. The arm is consumed by that call. A nil err
// becomes a plain start failure.
func (h *Hypervisor) FailStart(err error) error {
	if h == nil {
		return errors.New("vm: fail start: nil hypervisor")
	}
	if err == nil {
		err = errors.New("vm: start failed")
	}
	h.mu.Lock()
	h.startErr = err
	h.mu.Unlock()
	return nil
}

// SetGrace is how long Stop waits for the guest after asking it to exit.
// Zero forces power off as soon as the guest has been asked. A negative
// duration is refused. The default is port.StopGrace.
func (h *Hypervisor) SetGrace(d time.Duration) error {
	if h == nil {
		return errors.New("vm: grace: nil hypervisor")
	}
	if d < 0 {
		return fmt.Errorf("vm: grace %s is negative", d)
	}
	h.mu.Lock()
	h.grace = d
	h.graceSet = true
	h.mu.Unlock()
	return nil
}

// SetTimer replaces the clock Stop uses for the grace period. after is
// called with the grace duration and its channel is selected on. A nil
// after restores time.After. Tests close the channel immediately so a
// forced stop does not wait.
func (h *Hypervisor) SetTimer(after func(time.Duration) <-chan time.Time) error {
	if h == nil {
		return errors.New("vm: timer: nil hypervisor")
	}
	h.mu.Lock()
	h.timer = after
	h.mu.Unlock()
	return nil
}

func (h *Hypervisor) takeStartErr() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	err := h.startErr
	h.startErr = nil
	return err
}

func (h *Hypervisor) guestFn() func(GuestEnv) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.guest
}

func (h *Hypervisor) onStartFn() func(port.Machine) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.onStart
}

func (h *Hypervisor) stopGrace() time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.graceSet {
		return port.StopGrace
	}
	return h.grace
}

// after starts the grace timer. stop releases a default timer that is still
// waiting. A timer installed with SetTimer is not stopped; that function
// owns the channel.
func (h *Hypervisor) after(d time.Duration) (<-chan time.Time, func()) {
	if d <= 0 {
		return closedTime(), func() {}
	}
	h.mu.Lock()
	fn := h.timer
	h.mu.Unlock()
	if fn == nil {
		timer := time.NewTimer(d)
		return timer.C, func() { timer.Stop() }
	}
	ch := fn(d)
	if ch == nil {
		return closedTime(), func() {}
	}
	return ch, func() {}
}

var closedTimeCh = func() chan time.Time {
	ch := make(chan time.Time)
	close(ch)
	return ch
}()

func closedTime() <-chan time.Time { return closedTimeCh }

// Create implements port.Hypervisor. The returned concrete type is *Machine.
func (h *Hypervisor) Create(ctx context.Context, spec port.Spec) (port.Machine, error) {
	if h == nil {
		return nil, errors.New("vm: create: nil hypervisor")
	}
	if ctx == nil {
		return nil, errors.New("vm: create: nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("vm: create: %w", err)
	}
	if err := spec.Validate(); err != nil {
		return nil, fmt.Errorf("vm: create: %w", err)
	}
	spec.DiskKey = bytes.Clone(spec.DiskKey)
	return newMachine(h, spec), nil
}

// Machine is one fake vault VM. DiskKey, Spec, and Crash are test controls
// on top of port.Machine.
//
// Machine is safe for concurrent use. Do not copy it.
type Machine struct {
	h    *Hypervisor
	spec port.Spec

	mu          sync.Mutex
	state       port.State
	delivered   []byte
	finished    bool
	stopReq     bool
	guestStart  bool
	doReset     bool
	cancelBoot  context.CancelFunc
	guestLn     map[uint32]*memListener
	hostLn      map[uint32]*memListener
	conns       map[*pipeConn]struct{}
	env         *guestEnv
	stopping    chan struct{}
	done        chan struct{}
	guestDone   chan struct{}
	stopOnce    sync.Once
	guestOnce   sync.Once
	stoppingOne sync.Once
	doneOnce    sync.Once
}

var _ port.Machine = (*Machine)(nil)
var _ GuestEnv = (*guestEnv)(nil)

func newMachine(h *Hypervisor, spec port.Spec) *Machine {
	m := &Machine{
		h:         h,
		spec:      spec,
		state:     port.Stopped,
		guestLn:   map[uint32]*memListener{},
		hostLn:    map[uint32]*memListener{},
		conns:     map[*pipeConn]struct{}{},
		stopping:  make(chan struct{}),
		done:      make(chan struct{}),
		guestDone: make(chan struct{}),
	}
	m.env = &guestEnv{m: m}
	return m
}

type guestEnv struct{ m *Machine }

func (g *guestEnv) ListenVsock(vsockPort uint32) (net.Listener, error) {
	return g.m.listen(sideGuest, vsockPort)
}

func (g *guestEnv) DialHost(vsockPort uint32) (net.Conn, error) {
	return g.m.dial(context.Background(), sideHost, vsockPort, false)
}

func (g *guestEnv) Stopping() <-chan struct{} { return g.m.stopping }

func (g *guestEnv) DiskKey() []byte { return g.m.DiskKey() }

func (g *guestEnv) Vault() string { return g.m.spec.Vault }

// Spec returns a copy of the spec this machine was created with.
// DiskKey is the configured key, including before Start. [Machine.DiskKey]
// is the key the guest read, and is nil until that read succeeds.
func (m *Machine) Spec() port.Spec {
	if m == nil {
		return port.Spec{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.spec
	s.DiskKey = bytes.Clone(m.spec.DiskKey)
	return s
}

// DiskKey returns a copy of the key the guest read from the boot
// connection. It is nil before that delivery succeeds. Mutating the
// result does not change what a later call returns.
func (m *Machine) DiskKey() []byte {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return bytes.Clone(m.delivered)
}

// Start implements port.Machine. The disk key is delivered as the guest
// agent's JSON unlock op on vsock 1031, then the state becomes Running.
func (m *Machine) Start(ctx context.Context) error {
	if m == nil {
		return errors.New("vm: start: nil machine")
	}
	if ctx == nil {
		return errors.New("vm: start: nil context")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("vm: start: %w", err)
	}

	m.mu.Lock()
	if m.finished || m.stopReq {
		m.mu.Unlock()
		return fmt.Errorf("vm: start: %w", port.ErrDone)
	}
	if m.state != port.Stopped {
		m.mu.Unlock()
		return fmt.Errorf("vm: start: %w", port.ErrAlreadyStarted)
	}
	// Lock order is machine, then hypervisor.
	startErr := m.h.takeStartErr()
	if startErr != nil {
		m.mu.Unlock()
		return fmt.Errorf("vm: start: %w", startErr)
	}
	m.state = port.Starting
	bootCtx, cancel := context.WithCancel(ctx)
	m.cancelBoot = cancel
	m.mu.Unlock()
	defer cancel()

	if hook := m.h.onStartFn(); hook != nil {
		hook(m)
	}
	// A stop requested from the hook wins over the cancelled boot context
	// it used to cut the key delivery short.
	if m.blocked() {
		return m.failBoot(fmt.Errorf("vm: start: %w", port.ErrDone))
	}
	if err := bootCtx.Err(); err != nil {
		return m.failBoot(fmt.Errorf("vm: start: %w", err))
	}
	if err := m.deliverKey(bootCtx); err != nil {
		return m.failBoot(fmt.Errorf("vm: start: %w", err))
	}

	m.mu.Lock()
	if m.finished || m.stopReq {
		m.mu.Unlock()
		return m.failBoot(fmt.Errorf("vm: start: %w", port.ErrDone))
	}
	m.state = port.Running
	m.guestStart = true
	fn := m.h.guestFn()
	env := m.env
	m.mu.Unlock()
	go m.runGuest(fn, env)
	return nil
}

func (m *Machine) blocked() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.finished || m.stopReq
}

func (m *Machine) failBoot(err error) error {
	m.mu.Lock()
	done := m.finished || m.stopReq
	m.mu.Unlock()
	if !done {
		m.abortBoot()
	}
	return err
}

// abortBoot returns a machine that never reached Running to Stopped and
// drops connections opened during the attempt. Done stays open.
func (m *Machine) abortBoot() {
	m.mu.Lock()
	if m.finished || m.stopReq {
		m.mu.Unlock()
		return
	}
	m.state = port.Stopped
	m.delivered = nil
	conns, listeners := m.drainLocked()
	m.mu.Unlock()
	closeEnds(conns, listeners, false)
}

// Stop implements port.Machine. It asks the guest to exit, waits for it or
// for the grace timer or for ctx, then closes every connection.
func (m *Machine) Stop(ctx context.Context) error {
	if m == nil {
		return errors.New("vm: stop: nil machine")
	}
	if ctx == nil {
		return errors.New("vm: stop: nil context")
	}
	owned := false
	m.stopOnce.Do(func() { owned = true })
	if !owned {
		<-m.done
		return nil
	}

	m.mu.Lock()
	if m.finished {
		m.mu.Unlock()
		<-m.done
		return nil
	}
	started := m.guestStart
	m.stopReq = true
	if m.state == port.Running || m.state == port.Starting {
		m.state = port.Stopping
	}
	cancel := m.cancelBoot
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.stoppingOne.Do(func() { close(m.stopping) })
	if started {
		m.waitGrace(ctx)
	}
	m.terminate(false)
	return nil
}

func (m *Machine) waitGrace(ctx context.Context) {
	timer, stop := m.h.after(m.h.stopGrace())
	defer stop()
	select {
	case <-m.guestDone:
	case <-timer:
	case <-ctx.Done():
	case <-m.done:
	}
}

// Crash forces the machine off. Done is closed and open connections reset.
// Crash is refused unless the machine is Running or Stopping.
func (m *Machine) Crash() error {
	if m == nil {
		return errors.New("vm: crash: nil machine")
	}
	m.mu.Lock()
	if m.finished {
		m.mu.Unlock()
		return fmt.Errorf("vm: crash: %w", port.ErrDone)
	}
	if m.state != port.Running && m.state != port.Stopping {
		st := m.state
		m.mu.Unlock()
		return fmt.Errorf("vm: crash: state %s: %w", st, port.ErrNotRunning)
	}
	m.mu.Unlock()
	m.terminate(true)
	return nil
}

func (m *Machine) terminate(reset bool) {
	m.mu.Lock()
	if reset {
		m.doReset = true
	}
	if m.finished {
		m.mu.Unlock()
		return
	}
	m.finished = true
	reset = m.doReset
	m.state = port.Stopped
	conns, listeners := m.drainLocked()
	m.mu.Unlock()

	if reset {
		for c := range conns {
			c.markReset()
		}
	}
	closeEnds(conns, listeners, reset)
	m.stoppingOne.Do(func() { close(m.stopping) })
	m.doneOnce.Do(func() { close(m.done) })
}

// drainLocked removes connections and listeners. The caller holds m.mu.
func (m *Machine) drainLocked() (map[*pipeConn]struct{}, []*memListener) {
	conns := m.conns
	m.conns = map[*pipeConn]struct{}{}
	listeners := make([]*memListener, 0, len(m.guestLn)+len(m.hostLn))
	for _, ln := range m.guestLn {
		listeners = append(listeners, ln)
	}
	for _, ln := range m.hostLn {
		listeners = append(listeners, ln)
	}
	m.guestLn = map[uint32]*memListener{}
	m.hostLn = map[uint32]*memListener{}
	return conns, listeners
}

func closeEnds(conns map[*pipeConn]struct{}, listeners []*memListener, reset bool) {
	for _, ln := range listeners {
		_ = ln.shutdown(reset)
	}
	for c := range conns {
		if reset {
			_ = c.Reset()
		} else {
			_ = c.Close()
		}
	}
}

func (m *Machine) runGuest(fn func(GuestEnv), env GuestEnv) {
	defer m.guestOnce.Do(func() { close(m.guestDone) })
	if fn == nil {
		<-m.stopping
		return
	}
	fn(env)
}

// State implements port.Machine.
func (m *Machine) State() port.State {
	if m == nil {
		return ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

// Done implements port.Machine. The channel is closed after Stop or Crash.
// It stays open when Start fails before Running.
func (m *Machine) Done() <-chan struct{} {
	if m == nil {
		return closedTimeChDone()
	}
	return m.done
}

func closedTimeChDone() <-chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}

// Dial implements port.Machine. It fails unless the machine is Running, and
// it fails immediately when the guest is not listening on port.
func (m *Machine) Dial(ctx context.Context, vsockPort uint32) (net.Conn, error) {
	if m == nil {
		return nil, errors.New("vm: dial: nil machine")
	}
	return m.dial(ctx, sideGuest, vsockPort, false)
}

// Listen implements port.Machine. The guest reaches this listener with
// DialHost. It may be called before Start.
func (m *Machine) Listen(vsockPort uint32) (net.Listener, error) {
	if m == nil {
		return nil, errors.New("vm: listen: nil machine")
	}
	return m.listen(sideHost, vsockPort)
}

func (m *Machine) dial(ctx context.Context, to side, vsockPort uint32, boot bool) (net.Conn, error) {
	if ctx == nil {
		return nil, errors.New("vm: dial: nil context")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("vm: dial %d: %w", vsockPort, err)
	}
	m.mu.Lock()
	if m.finished {
		m.mu.Unlock()
		return nil, fmt.Errorf("vm: dial %d: %w", vsockPort, port.ErrDone)
	}
	if to == sideGuest {
		if m.state != port.Running && !(boot && m.state == port.Starting) {
			m.mu.Unlock()
			return nil, fmt.Errorf("vm: dial %d: %w", vsockPort, port.ErrNotRunning)
		}
	} else if m.state != port.Running && m.state != port.Starting {
		m.mu.Unlock()
		return nil, fmt.Errorf("vm: dial %d: %w", vsockPort, port.ErrNotRunning)
	}
	ln := m.table(to)[vsockPort]
	m.mu.Unlock()
	if ln == nil {
		return nil, fmt.Errorf("vm: dial %d: %w", vsockPort, port.ErrRefused)
	}
	c, err := m.connect(ln, to, vsockPort)
	if err != nil {
		return nil, fmt.Errorf("vm: dial %d: %w", vsockPort, err)
	}
	return c, nil
}

func (m *Machine) listen(owner side, vsockPort uint32) (net.Listener, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.finished {
		return nil, fmt.Errorf("vm: listen %d: %w", vsockPort, port.ErrDone)
	}
	if owner == sideGuest && m.state != port.Starting && m.state != port.Running {
		return nil, fmt.Errorf("vm: listen %d: %w", vsockPort, port.ErrNotRunning)
	}
	table := m.table(owner)
	if _, ok := table[vsockPort]; ok {
		return nil, fmt.Errorf("vm: listen %d: %w", vsockPort, port.ErrPortInUse)
	}
	addr := hostAddr(vsockPort)
	if owner == sideGuest {
		addr = guestAddr(vsockPort)
	}
	var ln *memListener
	ln = newMemListener(addr, func() { m.forget(owner, vsockPort, ln) })
	table[vsockPort] = ln
	return ln, nil
}

func (m *Machine) table(owner side) map[uint32]*memListener {
	if owner == sideGuest {
		return m.guestLn
	}
	return m.hostLn
}

func (m *Machine) forget(owner side, vsockPort uint32, ln *memListener) {
	m.mu.Lock()
	defer m.mu.Unlock()
	table := m.table(owner)
	if table[vsockPort] == ln {
		delete(table, vsockPort)
	}
}

func (m *Machine) connect(ln *memListener, to side, vsockPort uint32) (*pipeConn, error) {
	left, right := net.Pipe()
	var dialer, listener net.Addr
	if to == sideGuest {
		dialer = hostAddr(0)
		listener = guestAddr(vsockPort)
	} else {
		dialer = guestAddr(0)
		listener = hostAddr(vsockPort)
	}
	dialed := newPipeConn(left, dialer, listener, m)
	accepted := newPipeConn(right, listener, dialer, m)
	if err := m.track(dialed, accepted); err != nil {
		_ = dialed.Close()
		_ = accepted.Close()
		return nil, err
	}
	if err := ln.enqueue(accepted); err != nil {
		_ = dialed.Close()
		_ = accepted.Close()
		if errors.Is(err, errBacklog) {
			return nil, fmt.Errorf("listen backlog full: %w", port.ErrRefused)
		}
		return nil, err
	}
	return dialed, nil
}

func (m *Machine) track(cs ...*pipeConn) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.finished {
		return port.ErrDone
	}
	if m.conns == nil {
		m.conns = map[*pipeConn]struct{}{}
	}
	for _, c := range cs {
		m.conns[c] = struct{}{}
	}
	return nil
}

func (m *Machine) untrack(c *pipeConn) {
	m.mu.Lock()
	delete(m.conns, c)
	m.mu.Unlock()
}

func (m *Machine) deliverKey(ctx context.Context) error {
	ln, err := m.listen(sideGuest, agent.DefaultVsockPort)
	if err != nil {
		return fmt.Errorf("agent port: %w", err)
	}
	defer ln.Close()
	stopAccept := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stopAccept()

	type result struct {
		key []byte
		err error
	}
	got := make(chan result, 1)
	go func() {
		c, accErr := ln.Accept()
		if accErr != nil {
			if ctx.Err() != nil {
				got <- result{err: ctx.Err()}
				return
			}
			got <- result{err: accErr}
			return
		}
		defer c.Close()
		wake := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
		defer wake()
		key, readErr := readUnlock(c)
		if readErr != nil {
			got <- result{err: readErr}
			return
		}
		if _, ackErr := io.WriteString(c, "ok\n"); ackErr != nil {
			got <- result{err: ackErr}
			return
		}
		got <- result{key: key}
	}()

	c, err := m.dial(ctx, sideGuest, agent.DefaultVsockPort, true)
	if err != nil {
		return fmt.Errorf("send disk key: %w", err)
	}
	defer c.Close()
	wake := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	defer wake()

	m.mu.Lock()
	key := bytes.Clone(m.spec.DiskKey)
	m.mu.Unlock()
	defer func() {
		for i := range key {
			key[i] = 0
		}
	}()
	if err := writeUnlock(c, key); err != nil {
		return fmt.Errorf("send disk key: %w", err)
	}
	if err := readUnlockAck(c); err != nil {
		return fmt.Errorf("send disk key: %w", err)
	}
	select {
	case r := <-got:
		if r.err != nil {
			return fmt.Errorf("disk key: %w", r.err)
		}
		if !bytes.Equal(r.key, key) {
			return errors.New("disk key the guest read does not match")
		}
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.finished || m.stopReq {
			return port.ErrDone
		}
		m.delivered = bytes.Clone(r.key)
		return nil
	case <-ctx.Done():
		return fmt.Errorf("send disk key: %w", ctx.Err())
	}
}

func writeUnlock(w io.Writer, key []byte) error {
	line, err := json.Marshal(map[string]string{
		"op":  "unlock",
		"key": base64.StdEncoding.EncodeToString(key),
	})
	if err != nil {
		return err
	}
	_, err = w.Write(append(line, '\n'))
	return err
}

func readUnlock(r io.Reader) ([]byte, error) {
	line, err := readLine(r, unlockLineMax)
	if err != nil {
		return nil, err
	}
	var req struct {
		Op  string `json:"op"`
		Key string `json:"key"`
	}
	if err := json.Unmarshal([]byte(line), &req); err != nil {
		return nil, fmt.Errorf("unlock: %w", err)
	}
	if req.Op != "unlock" {
		return nil, fmt.Errorf("unlock: op %q", req.Op)
	}
	key, err := base64.StdEncoding.Strict().DecodeString(req.Key)
	if err != nil {
		return nil, fmt.Errorf("unlock: %w", err)
	}
	if len(key) == 0 || len(key) > port.MaxDiskKey {
		return nil, errors.New("unlock: invalid key")
	}
	return key, nil
}

func readUnlockAck(r io.Reader) error {
	line, err := readLine(r, 16)
	if err != nil {
		return err
	}
	if line != "ok" {
		return fmt.Errorf("unlock ack %q", line)
	}
	return nil
}

// unlockLineMax fits {"op":"unlock","key":"<base64 of MaxDiskKey>"}.
const unlockLineMax = 8 << 10

func readLine(r io.Reader, max int) (string, error) {
	br := bufio.NewReader(r)
	var buf []byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			return string(buf), nil
		}
		if b == '\r' {
			return "", errors.New("carriage return in line")
		}
		if len(buf) >= max {
			return "", port.ErrLineTooLong
		}
		buf = append(buf, b)
	}
}
