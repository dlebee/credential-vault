package control

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/spec/protocol"
	"github.com/dlebee/credential-vault/spec/wire"
)

const (
	// DefaultPort is the guest vsock port the supervisor accepts control
	// connections on when [Config.Port] is zero. It sits above the previous
	// agent's service ports (1024–1030) and is not the disk-key port or the
	// egress port. The vault agent listens here; a test supervisor can too.
	DefaultPort uint32 = 1031

	// DefaultTimeout is the per-call budget when [Config.Timeout] is zero.
	// The call also ends when its context ends, whichever is first.
	// The clock is [Config.After].
	DefaultTimeout = 10 * time.Second

	// DefaultMaxInFlight is the most [Router.Call]s one plugin may have
	// waiting when [Config.MaxInFlight] is zero. A further call returns
	// [ErrBusy] without waiting.
	DefaultMaxInFlight = 32
)

// Errors returned by [Router]. They are wrapped with the plugin and daemon.
var (
	// ErrLocked means the vault is locked. A new call returns it
	// without dialing. A call that is already waiting fails with it too.
	ErrLocked = errors.New("vault is locked")
	// ErrUnknownPlugin means the plugin was not passed to [Router.Allow].
	ErrUnknownPlugin = errors.New("plugin is not registered")
	// ErrUnknownDaemon means the daemon is not one of the names Allow
	// recorded for that plugin.
	ErrUnknownDaemon = errors.New("daemon is not in the plugin manifest")
	// ErrBusy means the plugin already has MaxInFlight calls waiting.
	ErrBusy = errors.New("too many calls in flight")
	// ErrTimeout means the call's budget ran out before the daemon answered.
	ErrTimeout = errors.New("daemon call timed out")
	// ErrClosed means the router has been closed.
	ErrClosed = errors.New("control router is closed")
)

// Handler receives one notification from a daemon of one plugin.
// daemon is the name on the control wrapper. note has no id.
//
// The handler runs on that plugin's read loop. It must not call back into
// the same [Router]: Call, Allow, Remove, Lock, Unlock, SetMachine, or
// Close. It must return without waiting for another call on this router.
// The notification's bytes are its own; the handler may retain them.
type Handler func(daemon string, note protocol.Notification)

// Config is the vault this router dials.
type Config struct {
	// Machine is the vault VM. Required. Dial goes to the guest.
	Machine vm.Machine
	// Port is the guest vsock port the supervisor listens on.
	// Zero means [DefaultPort].
	Port uint32
	// Timeout is the budget for one call, including the dial.
	// Zero means [DefaultTimeout]. A negative timeout is refused.
	Timeout time.Duration
	// MaxInFlight is how many calls one plugin may have waiting.
	// Zero means [DefaultMaxInFlight]. A negative value is refused.
	MaxInFlight int
	// After is the clock. It is called once per call with the timeout and
	// returns the channel that ends the call. stop releases the timer when
	// the call returns first. Nil means time.NewTimer. stop may be nil.
	// A test closes the channel to fire the deadline without sleeping.
	After func(time.Duration) (<-chan time.Time, func())
}

// Router is one vault's control connections: one per plugin, opened on the
// first call and again after the connection or the machine is replaced.
//
// A Router is safe for concurrent use. Do not copy it.
type Router struct {
	mu          sync.Mutex
	machine     vm.Machine
	port        uint32
	timeout     time.Duration
	maxInFlight int
	after       afterFunc
	locked      bool
	closed      bool
	epoch       atomic.Uint64
	watchCancel context.CancelFunc
	plugins     map[string]*session
}

type afterFunc func(time.Duration) (<-chan time.Time, func())

// New returns a router that dials cfg.Machine. The machine is not dialed
// until the first call.
func New(cfg Config) (*Router, error) {
	if cfg.Machine == nil {
		return nil, errors.New("control: machine is required")
	}
	if cfg.Timeout < 0 {
		return nil, fmt.Errorf("control: timeout %s is negative", cfg.Timeout)
	}
	if cfg.MaxInFlight < 0 {
		return nil, fmt.Errorf("control: max in flight %d is negative", cfg.MaxInFlight)
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.MaxInFlight == 0 {
		cfg.MaxInFlight = DefaultMaxInFlight
	}
	if cfg.Port == 0 {
		cfg.Port = DefaultPort
	}
	if cfg.After == nil {
		cfg.After = defaultAfter
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &Router{
		machine:     cfg.Machine,
		port:        cfg.Port,
		timeout:     cfg.Timeout,
		maxInFlight: cfg.MaxInFlight,
		after:       cfg.After,
		plugins:     map[string]*session{},
		watchCancel: cancel,
	}
	r.epoch.Store(1)
	go r.watch(ctx, cfg.Machine, 1)
	return r, nil
}

// Allow registers plugin and the daemon names it may call.
// Those names are the manifest id and the keys of the manifest's daemons
// map. notify receives notifications from those daemons. A nil notify
// discards them.
//
// Allow again for the same plugin replaces the record and drops the open
// connection. In-flight calls on it fail. Names that the wire format would
// refuse are an error and the previous record is left in place.
func (r *Router) Allow(plugin string, daemons []string, notify Handler) error {
	if r == nil {
		return errors.New("control: nil router")
	}
	if !validWireName(plugin) {
		return fmt.Errorf("control: plugin %q: %w", plugin, wire.ErrInvalidName)
	}
	set := make(map[string]struct{}, len(daemons))
	for _, name := range daemons {
		if !validWireName(name) {
			return fmt.Errorf("control: daemon %q: %w", name, wire.ErrInvalidName)
		}
		if _, ok := set[name]; ok {
			return fmt.Errorf("control: daemon %q is listed twice", name)
		}
		set[name] = struct{}{}
	}
	s := newSession(r, plugin, set, notify)
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return fmt.Errorf("control: allow %s: %w", plugin, ErrClosed)
	}
	// Set the bit before the session is in the map. Lock snapshots the map
	// under this same lock, so it cannot miss a session published locked.
	s.mu.Lock()
	s.locked = r.locked
	s.mu.Unlock()
	old := r.plugins[plugin]
	r.plugins[plugin] = s
	r.mu.Unlock()
	if old != nil {
		old.stop(errors.New("plugin registration replaced"))
	}
	return nil
}

// Remove drops plugin and closes its control connection.
// A plugin that was not registered is not an error. In-flight calls fail.
func (r *Router) Remove(plugin string) error {
	if r == nil {
		return errors.New("control: nil router")
	}
	r.mu.Lock()
	s := r.plugins[plugin]
	delete(r.plugins, plugin)
	r.mu.Unlock()
	if s != nil {
		s.stop(ErrClosed)
	}
	return nil
}

// Lock makes later calls return [ErrLocked] without dialing.
// Open control connections are closed and in-flight calls fail with
// ErrLocked. Lock on a locked router does nothing.
func (r *Router) Lock() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.locked = true
	list := r.snapshotLocked()
	r.mu.Unlock()
	for _, s := range list {
		s.setLocked(true)
	}
}

// Unlock clears a previous Lock. The next call dials again.
// Unlock on an unlocked router does nothing.
func (r *Router) Unlock() {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.locked = false
	list := r.snapshotLocked()
	r.mu.Unlock()
	for _, s := range list {
		s.setLocked(false)
	}
}

// SetMachine points later dials at m. Use it when the vault VM has been
// replaced: a machine that has stopped does not start again.
// Open connections are dropped. The next call opens a new one.
// A nil machine is refused.
func (r *Router) SetMachine(m vm.Machine) error {
	if r == nil {
		return errors.New("control: nil router")
	}
	if m == nil {
		return errors.New("control: nil machine")
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return fmt.Errorf("control: machine: %w", ErrClosed)
	}
	oldEpoch := r.epoch.Load()
	r.epoch.Store(oldEpoch + 1)
	r.machine = m
	if r.watchCancel != nil {
		r.watchCancel()
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.watchCancel = cancel
	epoch := r.epoch.Load()
	list := r.snapshotLocked()
	r.mu.Unlock()
	for _, s := range list {
		s.failIfEpoch(oldEpoch, errRestarted)
	}
	go r.watch(ctx, m, epoch)
	return nil
}

// Close drops every connection and rejects later calls.
// Close is safe to call more than once.
func (r *Router) Close() error {
	if r == nil {
		return errors.New("control: nil router")
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	list := r.snapshotLocked()
	r.plugins = map[string]*session{}
	cancel := r.watchCancel
	r.watchCancel = nil
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	for _, s := range list {
		s.stop(ErrClosed)
	}
	return nil
}

// Connect opens plugin's control connection without sending a call.
// Plugin start uses this so the guest agent dials the daemons before the
// first request. A locked vault returns ErrLocked. An unknown plugin
// returns ErrUnknownPlugin.
func (r *Router) Connect(ctx context.Context, plugin string) error {
	if r == nil {
		return errors.New("control: nil router")
	}
	if ctx == nil {
		return errors.New("control: nil context")
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return fmt.Errorf("control: connect %s: %w", plugin, ErrClosed)
	}
	if r.locked {
		r.mu.Unlock()
		return fmt.Errorf("control: connect %s: %w", plugin, ErrLocked)
	}
	s := r.plugins[plugin]
	timeout := r.timeout
	after := r.after
	r.mu.Unlock()
	if s == nil {
		return fmt.Errorf("control: connect %s: %w", plugin, ErrUnknownPlugin)
	}
	ctx, cancel := withTimeout(ctx, timeout, after)
	defer cancel()
	if _, err := s.ensure(ctx); err != nil {
		return fmt.Errorf("control: connect %s: %w", plugin, err)
	}
	return nil
}

// Call sends req to daemon on the plugin's control connection and returns
// the daemon's response.
//
// The JSON-RPC id on the wire is not req's id. Concurrent callers often
// reuse an id; the router assigns a fresh integer, and the response carries
// req's id again. A JSON-RPC error from the daemon is returned in the
// response with a nil error. A Go error means the call did not complete:
// the vault is locked, the daemon is not in the manifest, the budget ran
// out, or the connection failed.
//
// req is the daemon's own request (listContexts, status, …), not the
// plugin.wasm envelope whose method is "daemon". The engine unwraps that
// envelope and passes the inner call here.
func (r *Router) Call(ctx context.Context, plugin, daemon string, req protocol.Request) (protocol.Response, error) {
	if r == nil {
		return protocol.Response{}, errors.New("control: nil router")
	}
	if ctx == nil {
		return protocol.Response{}, errors.New("control: nil context")
	}
	if err := req.Validate(); err != nil {
		return protocol.Response{}, fmt.Errorf("control: call %s/%s: %w", plugin, daemon, err)
	}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return protocol.Response{}, callErr(plugin, daemon, ErrClosed)
	}
	if r.locked {
		r.mu.Unlock()
		return protocol.Response{}, callErr(plugin, daemon, ErrLocked)
	}
	s := r.plugins[plugin]
	timeout := r.timeout
	after := r.after
	r.mu.Unlock()
	if s == nil {
		return protocol.Response{}, callErr(plugin, daemon, ErrUnknownPlugin)
	}
	if !s.allows(daemon) {
		return protocol.Response{}, callErr(plugin, daemon, ErrUnknownDaemon)
	}
	if err := s.acquire(); err != nil {
		return protocol.Response{}, callErr(plugin, daemon, err)
	}
	defer s.release()

	ctx, cancel := withTimeout(ctx, timeout, after)
	defer cancel()

	var last error
	for attempt := 0; attempt < 2; attempt++ {
		resp, err, again := s.attempt(ctx, daemon, req)
		if err == nil {
			return resp, nil
		}
		last = err
		if !again || attempt == 1 || ctx.Err() != nil {
			break
		}
	}
	if ctx.Err() != nil && errors.Is(context.Cause(ctx), ErrTimeout) {
		return protocol.Response{}, callErr(plugin, daemon, ErrTimeout)
	}
	return protocol.Response{}, callErr(plugin, daemon, last)
}

func (r *Router) snapshotLocked() []*session {
	out := make([]*session, 0, len(r.plugins))
	for _, s := range r.plugins {
		out = append(out, s)
	}
	return out
}

func (r *Router) watch(ctx context.Context, m vm.Machine, epoch uint64) {
	if m == nil {
		return
	}
	select {
	case <-ctx.Done():
		return
	case <-m.Done():
	}
	if r.epoch.Load() != epoch {
		return
	}
	r.mu.Lock()
	if r.closed || r.epoch.Load() != epoch || r.machine != m {
		r.mu.Unlock()
		return
	}
	list := r.snapshotLocked()
	r.mu.Unlock()
	if r.epoch.Load() != epoch {
		return
	}
	for _, s := range list {
		s.failIfEpoch(epoch, vm.ErrDone)
	}
}

func (r *Router) dialTarget() (vm.Machine, uint32, uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, 0, 0, ErrClosed
	}
	if r.machine == nil {
		return nil, 0, 0, errors.New("no machine")
	}
	return r.machine, r.port, r.epoch.Load(), nil
}

func callErr(plugin, daemon string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("control: call %s/%s: %w", plugin, daemon, err)
}

func withTimeout(ctx context.Context, d time.Duration, after afterFunc) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancelCause(ctx)
	ch, stop := after(d)
	if ch == nil {
		ch = neverTime
	}
	go func() {
		select {
		case <-ch:
			cancel(ErrTimeout)
		case <-ctx.Done():
		}
		if stop != nil {
			stop()
		}
	}()
	return ctx, func() { cancel(context.Canceled) }
}

func defaultAfter(d time.Duration) (<-chan time.Time, func()) {
	if d <= 0 {
		return closedTime(), func() {}
	}
	timer := time.NewTimer(d)
	return timer.C, func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}
}

var neverTime = make(chan time.Time)

func closedTime() <-chan time.Time {
	ch := make(chan time.Time)
	close(ch)
	return ch
}

// validWireName reports whether s matches the wire package's name rule,
// [a-z0-9-]{1,63}.
func validWireName(s string) bool {
	if len(s) < 1 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '-':
		default:
			return false
		}
	}
	return true
}
