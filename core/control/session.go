package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/spec/protocol"
	"github.com/dlebee/credential-vault/spec/wire"
)

// errRestarted means SetMachine replaced the vault while a dial was in
// progress. The call tries once more on the new machine.
var errRestarted = errors.New("vault machine was replaced")

// errNotOpen means the control connection closed between dial and write.
var errNotOpen = errors.New("control connection is not open")

// session is one plugin's control connection and the calls waiting on it.
type session struct {
	r      *Router
	plugin string
	max    int

	mu        sync.Mutex
	daemons   map[string]struct{}
	notify    Handler
	locked    bool
	removed   bool
	nc        net.Conn
	enc       *wire.Encoder
	gen       uint64
	connEpoch uint64
	nextID    int64
	inflight  int
	waiters   map[int64]*waiter
	dialWait  chan struct{}

	// writeWait is a token channel: receive to take the write lock, send to release.
	writeWait chan struct{}
}

// testWriteQueued is set by tests to observe a call that is about to wait
// for the write lock. Nil means no observer.
var testWriteQueued atomic.Pointer[func()]

func notifyWriteQueued() {
	if p := testWriteQueued.Load(); p != nil {
		(*p)()
	}
}

type waiter struct {
	daemon string
	ch     chan callResult
}

type callResult struct {
	resp protocol.Response
	err  error
}

func newSession(r *Router, plugin string, daemons map[string]struct{}, notify Handler) *session {
	s := &session{
		r:         r,
		plugin:    plugin,
		max:       r.maxInFlight,
		daemons:   daemons,
		notify:    notify,
		waiters:   map[int64]*waiter{},
		writeWait: make(chan struct{}, 1),
	}
	s.writeWait <- struct{}{}
	return s
}

func (s *session) allows(daemon string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.daemons[daemon]
	return ok
}

func (s *session) acquire() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.removed {
		return ErrClosed
	}
	if s.locked {
		return ErrLocked
	}
	if s.inflight >= s.max {
		return ErrBusy
	}
	s.inflight++
	return nil
}

func (s *session) release() {
	s.mu.Lock()
	if s.inflight > 0 {
		s.inflight--
	}
	s.mu.Unlock()
}

func (s *session) setLocked(locked bool) {
	s.mu.Lock()
	s.locked = locked
	gen := s.gen
	s.mu.Unlock()
	if locked {
		s.fail(gen, ErrLocked)
	}
}

func (s *session) stop(cause error) {
	s.mu.Lock()
	s.removed = true
	gen := s.gen
	s.mu.Unlock()
	s.fail(gen, cause)
}

// attempt dials if needed, writes one request, and waits for its response.
// again is true when the connection failed before the request could be
// considered delivered, so the caller may try once more.
func (s *session) attempt(ctx context.Context, daemon string, req protocol.Request) (protocol.Response, error, bool) {
	gen, err := s.ensure(ctx)
	if err != nil {
		return protocol.Response{}, err, retryable(err)
	}
	id, w, err := s.register(gen, daemon)
	if err != nil {
		return protocol.Response{}, err, retryable(err)
	}
	raw, err := rewrite(req, id)
	if err != nil {
		s.abandon(gen, id)
		return protocol.Response{}, err, false
	}
	if err := s.write(ctx, gen, wire.Control{Daemon: daemon, Msg: raw}); err != nil {
		s.abandon(gen, id)
		return protocol.Response{}, err, retryable(err)
	}
	resp, err := s.wait(ctx, gen, id, w, req.ID)
	return resp, err, false
}

func (s *session) ensure(ctx context.Context) (uint64, error) {
	for {
		if err := ctx.Err(); err != nil {
			return 0, caused(ctx)
		}
		s.mu.Lock()
		if s.removed {
			s.mu.Unlock()
			return 0, ErrClosed
		}
		if s.locked {
			s.mu.Unlock()
			return 0, ErrLocked
		}
		if s.nc != nil {
			gen := s.gen
			s.mu.Unlock()
			return gen, nil
		}
		if s.dialWait != nil {
			wait := s.dialWait
			s.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return 0, caused(ctx)
			}
		}
		s.dialWait = make(chan struct{})
		wait := s.dialWait
		s.mu.Unlock()

		nc, enc, dec, epoch, err := s.dial(ctx)

		s.mu.Lock()
		s.dialWait = nil
		close(wait)
		if err != nil {
			s.mu.Unlock()
			return 0, err
		}
		if s.removed || s.locked || s.r.epoch.Load() != epoch {
			removed := s.removed
			locked := s.locked
			s.mu.Unlock()
			_ = nc.Close()
			switch {
			case removed:
				return 0, ErrClosed
			case locked:
				return 0, ErrLocked
			default:
				return 0, errRestarted
			}
		}
		s.gen++
		gen := s.gen
		s.nc = nc
		s.enc = enc
		s.connEpoch = epoch
		s.mu.Unlock()
		go s.readLoop(nc, dec, gen)
		return gen, nil
	}
}

func (s *session) dial(ctx context.Context) (net.Conn, *wire.Encoder, *wire.Decoder, uint64, error) {
	machine, port, epoch, err := s.r.dialTarget()
	if err != nil {
		return nil, nil, nil, 0, err
	}
	nc, err := machine.Dial(ctx, port)
	if err != nil {
		return nil, nil, nil, 0, fmt.Errorf("dial: %w", causedIf(ctx, err))
	}
	stop := context.AfterFunc(ctx, func() { _ = nc.Close() })
	defer stop()
	if err := wire.WriteOpen(nc, wire.Open{Plugin: s.plugin}); err != nil {
		_ = nc.Close()
		return nil, nil, nil, 0, fmt.Errorf("open: %w", causedIf(ctx, err))
	}
	if err := wire.ReadReply(nc); err != nil {
		_ = nc.Close()
		return nil, nil, nil, 0, fmt.Errorf("supervisor: %w", causedIf(ctx, err))
	}
	if !stop() {
		_ = nc.Close()
		return nil, nil, nil, 0, caused(ctx)
	}
	select {
	case <-machine.Done():
		_ = nc.Close()
		return nil, nil, nil, 0, vm.ErrDone
	default:
	}
	return nc, wire.NewEncoder(nc), wire.NewDecoder(nc), epoch, nil
}

func (s *session) register(gen uint64, daemon string) (int64, *waiter, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.removed {
		return 0, nil, ErrClosed
	}
	if s.locked {
		return 0, nil, ErrLocked
	}
	if s.gen != gen || s.nc == nil {
		return 0, nil, errNotOpen
	}
	if s.nextID >= math.MaxInt64 {
		return 0, nil, errors.New("no ids left")
	}
	s.nextID++
	id := s.nextID
	w := &waiter{daemon: daemon, ch: make(chan callResult, 1)}
	s.waiters[id] = w
	return id, w, nil
}

func (s *session) abandon(gen uint64, id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != gen {
		return
	}
	delete(s.waiters, id)
}

func (s *session) write(ctx context.Context, gen uint64, msg wire.Control) error {
	s.mu.Lock()
	if s.gen != gen || s.enc == nil || s.nc == nil || s.locked || s.removed {
		locked := s.locked
		removed := s.removed
		s.mu.Unlock()
		switch {
		case removed:
			return ErrClosed
		case locked:
			return ErrLocked
		default:
			return errNotOpen
		}
	}
	enc := s.enc
	nc := s.nc
	s.mu.Unlock()

	notifyWriteQueued()
	select {
	case <-ctx.Done():
		// Another call holds the write lock. Skip the write and leave
		// the connection up.
		return caused(ctx)
	case <-s.writeWait:
	}
	defer func() { s.writeWait <- struct{}{} }()

	if err := ctx.Err(); err != nil {
		return caused(ctx)
	}
	err := writeFrame(ctx, nc, enc, msg)
	if err != nil && !frameErr(err) {
		s.fail(gen, causedIf(ctx, err))
	}
	return causedIf(ctx, err)
}

// writeFrame encodes msg and, if ctx ends while the write is blocked,
// interrupts that write so the call can return. A write that already
// finished is left alone: the request is on the wire, so the connection
// stays up and the caller times out while waiting for the response.
func writeFrame(ctx context.Context, nc net.Conn, enc *wire.Encoder, msg wire.Control) error {
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(interrupted)
		if nc == nil {
			return
		}
		if err := nc.SetWriteDeadline(time.Now()); err != nil {
			_ = nc.Close()
		}
	})
	err := enc.Encode(msg)
	if !stop() {
		<-interrupted
	}
	if nc != nil {
		_ = nc.SetWriteDeadline(time.Time{})
	}
	return err
}

func (s *session) wait(ctx context.Context, gen uint64, id int64, w *waiter, orig protocol.ID) (protocol.Response, error) {
	select {
	case res := <-w.ch:
		return accept(res, orig)
	case <-ctx.Done():
	}
	select {
	case res := <-w.ch:
		return accept(res, orig)
	default:
	}
	s.abandon(gen, id)
	return protocol.Response{}, caused(ctx)
}

func accept(res callResult, orig protocol.ID) (protocol.Response, error) {
	if res.err != nil {
		return protocol.Response{}, res.err
	}
	res.resp.ID = orig
	if err := res.resp.Validate(); err != nil {
		return protocol.Response{}, err
	}
	return res.resp, nil
}

func (s *session) readLoop(nc net.Conn, dec *wire.Decoder, gen uint64) {
	err := s.read(dec, gen)
	if err == nil {
		err = io.EOF
	}
	s.fail(gen, err)
	_ = nc.Close()
}

func (s *session) read(dec *wire.Decoder, gen uint64) error {
	for {
		frame, err := dec.Decode()
		if err != nil {
			return err
		}
		msg, err := protocol.Decode(frame.Msg)
		if err != nil {
			return err
		}
		switch msg.Kind() {
		case protocol.KindResponse:
			resp, err := msg.Response()
			if err != nil {
				return err
			}
			s.deliver(gen, frame.Daemon, resp)
		case protocol.KindNotification:
			note, err := msg.Notification()
			if err != nil {
				return err
			}
			s.deliverNote(frame.Daemon, note)
		default:
			return errors.New("daemon sent a request")
		}
	}
}

func (s *session) deliver(gen uint64, daemon string, resp protocol.Response) {
	id, ok := resp.ID.Int()
	if !ok {
		return
	}
	s.mu.Lock()
	if s.gen != gen {
		s.mu.Unlock()
		return
	}
	w := s.waiters[id]
	if w != nil {
		delete(s.waiters, id)
	}
	s.mu.Unlock()
	if w == nil {
		return
	}
	if w.daemon != daemon {
		w.deliver(callResult{err: fmt.Errorf("response from daemon %q, call was %q", daemon, w.daemon)})
		return
	}
	w.deliver(callResult{resp: resp})
}

func (s *session) deliverNote(daemon string, note protocol.Notification) {
	s.mu.Lock()
	if s.removed || s.locked {
		s.mu.Unlock()
		return
	}
	_, ok := s.daemons[daemon]
	h := s.notify
	s.mu.Unlock()
	if !ok || h == nil {
		return
	}
	h(daemon, note)
}

func (w *waiter) deliver(res callResult) {
	select {
	case w.ch <- res:
	default:
	}
}

// fail closes the connection for gen and wakes its waiters.
// A second fail for the same gen does nothing.
func (s *session) fail(gen uint64, cause error) {
	if cause == nil {
		cause = io.EOF
	}
	s.mu.Lock()
	if s.gen != gen {
		s.mu.Unlock()
		return
	}
	nc := s.nc
	s.nc = nil
	s.enc = nil
	s.gen++
	waiters := s.waiters
	s.waiters = map[int64]*waiter{}
	s.mu.Unlock()
	if nc != nil {
		_ = nc.Close()
	}
	for _, w := range waiters {
		w.deliver(callResult{err: cause})
	}
}

func (s *session) failIfEpoch(epoch uint64, cause error) {
	s.mu.Lock()
	if s.connEpoch != epoch {
		s.mu.Unlock()
		return
	}
	gen := s.gen
	s.mu.Unlock()
	s.fail(gen, cause)
}

func rewrite(req protocol.Request, id int64) (json.RawMessage, error) {
	req.ID = protocol.NumberID(id)
	raw, err := req.MarshalJSON()
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func retryable(err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, ErrTimeout),
		errors.Is(err, ErrLocked),
		errors.Is(err, ErrClosed),
		errors.Is(err, ErrBusy),
		errors.Is(err, ErrUnknownDaemon),
		errors.Is(err, ErrUnknownPlugin),
		errors.Is(err, context.Canceled),
		errors.Is(err, context.DeadlineExceeded),
		errors.Is(err, vm.ErrDone),
		errors.Is(err, vm.ErrNotRunning),
		errors.Is(err, wire.ErrLineTooLong),
		errors.Is(err, wire.ErrInvalidName),
		errors.Is(err, wire.ErrMalformed):
		return false
	default:
		return true
	}
}

func frameErr(err error) bool {
	return errors.Is(err, wire.ErrLineTooLong) || errors.Is(err, wire.ErrInvalidName) || errors.Is(err, wire.ErrMalformed)
}

func caused(ctx context.Context) error {
	if ctx == nil {
		return context.Canceled
	}
	if c := context.Cause(ctx); c != nil && !errors.Is(c, context.Canceled) {
		return c
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return context.Canceled
}

// causedIf reports the context's cause when ctx is done, otherwise err.
func causedIf(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return caused(ctx)
	}
	return err
}
