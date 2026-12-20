//go:build fakes

package control_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/control"
	fakevm "github.com/dlebee/credential-vault/core/fakes/vm"
	port "github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/spec/protocol"
	"github.com/dlebee/credential-vault/spec/wire"
)

func spec() port.Spec {
	return port.Spec{
		Vault:    "prod",
		MemoryMB: 1024,
		CPUs:     2,
		DiskPath: "vault.img",
		DiskKey:  bytes.Repeat([]byte{0xab}, 32),
	}
}

type seen struct {
	plugin string
	daemon string
	method string
	id     int64
	params string
}

// supervisor is the guest side of one control port. It speaks spec/wire.
type supervisor struct {
	port uint32

	mu         sync.Mutex
	accepts    int
	conns      []net.Conn
	seen       []seen
	refuse     bool
	replyError bool
	handle     func(plugin string, msg wire.Control, req protocol.Request, enc *wire.Encoder) error
	bad        error
	stall      bool
	opened     chan struct{}
	hold       chan struct{}
}

func newSupervisor() *supervisor {
	return &supervisor{port: control.DefaultPort}
}

func (s *supervisor) serve(c net.Conn) {
	s.track(c)
	defer func() {
		s.untrack(c)
		_ = c.Close()
	}()
	open, err := wire.ReadOpen(c)
	if err != nil {
		return
	}
	s.mu.Lock()
	s.accepts++
	refuse := s.refuse
	s.mu.Unlock()
	if !open.IsControl() {
		s.setBad(errors.New("open was not a control connection"))
		_ = wire.WriteReply(c, errors.New("not control"))
		return
	}
	if refuse {
		_ = wire.WriteReply(c, errors.New("refused"))
		return
	}
	if err := wire.WriteReply(c, nil); err != nil {
		return
	}
	s.mu.Lock()
	stall := s.stall
	opened := s.opened
	hold := s.hold
	s.mu.Unlock()
	if stall {
		// Read one byte so the test knows the write has started, then
		// stop reading. The rest of the frame stays unread and the
		// connection stays open until the router closes it or the test
		// releases hold. A second Read would consume more of the blocked
		// write and let serve return, which races with the timeout.
		var b [1]byte
		n, _ := c.Read(b[:])
		if opened != nil && n > 0 {
			select {
			case opened <- struct{}{}:
			default:
			}
		}
		if hold != nil {
			<-hold
		}
		return
	}
	dec := wire.NewDecoder(c)
	enc := wire.NewEncoder(c)
	for {
		msg, err := dec.Decode()
		if err != nil {
			return
		}
		req, err := protocol.DecodeRequest(msg.Msg)
		if err != nil {
			s.setBad(err)
			return
		}
		s.record(open.Plugin, msg.Daemon, req)
		s.mu.Lock()
		h := s.handle
		rpcErr := s.replyError
		s.mu.Unlock()
		if h != nil {
			if err := h(open.Plugin, msg, req, enc); err != nil {
				return
			}
			continue
		}
		if rpcErr {
			if err := replyError(enc, msg.Daemon, req); err != nil {
				return
			}
			continue
		}
		id, _ := req.ID.Int()
		if err := reply(enc, msg.Daemon, req, echo{Wire: id}); err != nil {
			return
		}
	}
}

func (s *supervisor) record(plugin, daemon string, req protocol.Request) {
	id, _ := req.ID.Int()
	s.mu.Lock()
	s.seen = append(s.seen, seen{
		plugin: plugin,
		daemon: daemon,
		method: req.Method,
		id:     id,
		params: string(req.Params),
	})
	s.mu.Unlock()
}

func (s *supervisor) snapshot() (int, []seen) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accepts, append([]seen(nil), s.seen...)
}

func (s *supervisor) setReplyError(v bool) {
	s.mu.Lock()
	s.replyError = v
	s.mu.Unlock()
}

func (s *supervisor) setRefuse(v bool) {
	s.mu.Lock()
	s.refuse = v
	s.mu.Unlock()
}

func (s *supervisor) setHandle(h func(string, wire.Control, protocol.Request, *wire.Encoder) error) {
	s.mu.Lock()
	s.handle = h
	s.mu.Unlock()
}

func (s *supervisor) setBad(err error) {
	s.mu.Lock()
	if s.bad == nil {
		s.bad = err
	}
	s.mu.Unlock()
}

func (s *supervisor) problem() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bad
}

func (s *supervisor) track(c net.Conn) {
	s.mu.Lock()
	s.conns = append(s.conns, c)
	s.mu.Unlock()
}

func (s *supervisor) untrack(c net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.conns[:0]
	for _, cur := range s.conns {
		if cur != c {
			out = append(out, cur)
		}
	}
	s.conns = out
}

func (s *supervisor) drop() {
	s.mu.Lock()
	conns := s.conns
	s.conns = nil
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

type echo struct {
	Wire int64 `json:"wire"`
}

func reply(enc *wire.Encoder, daemon string, req protocol.Request, result any) error {
	resp, err := protocol.NewResult(req.ID, result)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	return enc.Encode(wire.Control{Daemon: daemon, Msg: raw})
}

func replyError(enc *wire.Encoder, daemon string, req protocol.Request) error {
	e, err := protocol.NewError(protocol.CodeMethodNotFound, "unknown method", nil)
	if err != nil {
		return err
	}
	resp, err := protocol.NewErrorResponse(req.ID, e)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	return enc.Encode(wire.Control{Daemon: daemon, Msg: raw})
}

type rig struct {
	t     *testing.T
	h     *fakevm.Hypervisor
	m     *fakevm.Machine
	sup   *supervisor
	r     *control.Router
	ready chan struct{}
}

func newRig(t *testing.T, tweak func(*control.Config)) *rig {
	t.Helper()
	h := fakevm.New()
	if err := h.SetGrace(0); err != nil {
		t.Fatal(err)
	}
	sup := newSupervisor()
	ready := make(chan struct{}, 4)
	if err := h.SetGuest(func(g fakevm.GuestEnv) {
		ln, err := g.ListenVsock(sup.port)
		if err != nil {
			return
		}
		defer ln.Close()
		go func() {
			<-g.Stopping()
			_ = ln.Close()
		}()
		ready <- struct{}{}
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go sup.serve(c)
		}
	}); err != nil {
		t.Fatal(err)
	}
	m := mustStart(t, h)
	waitReady(t, ready)
	cfg := control.Config{Machine: m, Port: sup.port}
	if tweak != nil {
		tweak(&cfg)
	}
	r, err := control.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Stop(context.Background()) })
	t.Cleanup(func() { _ = r.Close() })
	return &rig{t: t, h: h, m: m, sup: sup, r: r, ready: ready}
}

func (rg *rig) allow(plugin string, daemons ...string) {
	rg.t.Helper()
	if err := rg.r.Allow(plugin, daemons, nil); err != nil {
		rg.t.Fatal(err)
	}
}

func mustStart(t *testing.T, h *fakevm.Hypervisor) *fakevm.Machine {
	t.Helper()
	got, err := h.Create(context.Background(), spec())
	if err != nil {
		t.Fatal(err)
	}
	m := got.(*fakevm.Machine)
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return m
}

func waitReady(t *testing.T, ready <-chan struct{}) {
	t.Helper()
	<-ready
}

// manualClock is a Config.After that never fires until the test closes the
// channel. fire waits until Call has registered the timer.
type manualClock struct {
	ready chan chan time.Time
}

func newManualClock() *manualClock {
	return &manualClock{ready: make(chan chan time.Time, 8)}
}

func (c *manualClock) After(time.Duration) (<-chan time.Time, func()) {
	ch := make(chan time.Time)
	c.ready <- ch
	return ch, func() {}
}

func (c *manualClock) fire(t *testing.T) {
	t.Helper()
	close(<-c.ready)
}

func mustReq(t *testing.T, id protocol.ID, method string, params any) protocol.Request {
	t.Helper()
	req, err := protocol.NewRequest(id, method, params)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func mustString(t *testing.T, s string) protocol.ID {
	t.Helper()
	id, err := protocol.StringID(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func wireOf(t *testing.T, resp protocol.Response) int64 {
	t.Helper()
	var body echo
	if err := json.Unmarshal(resp.Result, &body); err != nil {
		t.Fatalf("result %s: %v", resp.Result, err)
	}
	return body.Wire
}

func TestRoundTrip(t *testing.T) {
	tests := []struct {
		name   string
		id     protocol.ID
		rpcErr bool
	}{
		{name: "number", id: protocol.NumberID(3)},
		{name: "string", id: mustString(t, "call-3")},
		{name: "zero", id: protocol.NumberID(0)},
		{name: "daemon error", id: protocol.NumberID(9), rpcErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rg := newRig(t, nil)
			rg.allow("kubernetes", "kubed")
			rg.sup.setReplyError(tt.rpcErr)
			req := mustReq(t, tt.id, "listContexts", map[string]string{"region": "eastus"})
			resp, err := rg.r.Call(context.Background(), "kubernetes", "kubed", req)
			if err != nil {
				t.Fatal(err)
			}
			if !resp.ID.Equal(tt.id) {
				t.Fatalf("response id %s, want %s", resp.ID, tt.id)
			}
			accepts, got := rg.sup.snapshot()
			if accepts != 1 {
				t.Fatalf("accepts %d, want 1", accepts)
			}
			if len(got) != 1 {
				t.Fatalf("seen %d messages", len(got))
			}
			if got[0].plugin != "kubernetes" || got[0].daemon != "kubed" || got[0].method != "listContexts" {
				t.Fatalf("supervisor saw %+v", got[0])
			}
			if got[0].params != `{"region":"eastus"}` {
				t.Fatalf("params %s", got[0].params)
			}
			if got[0].id == 0 {
				t.Fatal("wire id was not assigned")
			}
			if tt.rpcErr {
				if resp.Error == nil || resp.Error.Code != protocol.CodeMethodNotFound {
					t.Fatalf("error response %+v", resp.Error)
				}
				if len(resp.Result) != 0 {
					t.Fatalf("error response also has result %s", resp.Result)
				}
				return
			}
			if err := resp.Success(); err != nil {
				t.Fatal(err)
			}
			if wireOf(t, resp) != got[0].id {
				t.Fatalf("result wire %d, supervisor saw %d", wireOf(t, resp), got[0].id)
			}
			if n, ok := tt.id.Int(); ok && got[0].id == n && n != 1 {
				t.Fatalf("wire id %d was not rewritten from %d", got[0].id, n)
			}
		})
	}
}

func TestConcurrentIDRewrite(t *testing.T) {
	rg := newRig(t, func(cfg *control.Config) {
		cfg.MaxInFlight = 64
	})
	rg.allow("kubernetes", "kubed")
	const n = 32
	number := protocol.NumberID(7)
	text := mustString(t, "same")
	var wg sync.WaitGroup
	errs := make([]error, n)
	resps := make([]protocol.Response, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := number
			if i%2 == 1 {
				id = text
			}
			req := mustReq(t, id, "listContexts", nil)
			resps[i], errs[i] = rg.r.Call(context.Background(), "kubernetes", "kubed", req)
		}()
	}
	wg.Wait()
	wires := map[int64]struct{}{}
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("call %d: %v", i, errs[i])
		}
		want := number
		if i%2 == 1 {
			want = text
		}
		if !resps[i].ID.Equal(want) {
			t.Fatalf("call %d id %s, want %s", i, resps[i].ID, want)
		}
		w := wireOf(t, resps[i])
		if _, ok := wires[w]; ok {
			t.Fatalf("wire id %d reused", w)
		}
		wires[w] = struct{}{}
	}
	accepts, got := rg.sup.snapshot()
	if accepts != 1 {
		t.Fatalf("accepts %d, want one connection", accepts)
	}
	if len(got) != n {
		t.Fatalf("supervisor saw %d calls, want %d", len(got), n)
	}
	for _, s := range got {
		if _, ok := wires[s.id]; !ok {
			t.Fatalf("supervisor id %d was not in a response", s.id)
		}
		if s.plugin != "kubernetes" || s.daemon != "kubed" {
			t.Fatalf("supervisor saw %+v", s)
		}
	}
	if rg.sup.problem() != nil {
		t.Fatal(rg.sup.problem())
	}
}

func TestTimeout(t *testing.T) {
	clock := newManualClock()
	release := make(chan struct{})
	got := make(chan struct{})
	rg := newRig(t, func(cfg *control.Config) {
		cfg.After = clock.After
	})
	rg.allow("kubernetes", "kubed")
	var once sync.Once
	rg.sup.setHandle(func(_ string, msg wire.Control, req protocol.Request, enc *wire.Encoder) error {
		var first bool
		once.Do(func() { first = true })
		if first {
			close(got)
			<-release
		}
		id, _ := req.ID.Int()
		return reply(enc, msg.Daemon, req, echo{Wire: id})
	})

	errc := make(chan error, 1)
	go func() {
		req := mustReq(t, protocol.NumberID(3), "listContexts", nil)
		_, err := rg.r.Call(context.Background(), "kubernetes", "kubed", req)
		errc <- err
	}()
	<-got
	clock.fire(t)
	err := <-errc
	if !errors.Is(err, control.ErrTimeout) {
		t.Fatalf("got %v, want timeout", err)
	}

	close(release)
	req := mustReq(t, protocol.NumberID(3), "listContexts", nil)
	resp, err := rg.r.Call(context.Background(), "kubernetes", "kubed", req)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.ID.Equal(protocol.NumberID(3)) {
		t.Fatalf("id %s", resp.ID)
	}
	accepts, seen := rg.sup.snapshot()
	if accepts != 1 {
		t.Fatalf("timeout closed the connection: accepts %d", accepts)
	}
	if len(seen) != 2 {
		t.Fatalf("seen %d", len(seen))
	}
	if seen[0].id == seen[1].id {
		t.Fatalf("second call reused wire id %d", seen[0].id)
	}
	if wireOf(t, resp) != seen[1].id {
		t.Fatalf("result wire %d, want %d", wireOf(t, resp), seen[1].id)
	}
}

func TestTimeoutBlockedWrite(t *testing.T) {
	clock := newManualClock()
	opened := make(chan struct{}, 1)
	hold := make(chan struct{})
	rg := newRig(t, func(cfg *control.Config) {
		cfg.After = clock.After
	})
	rg.sup.mu.Lock()
	rg.sup.stall = true
	rg.sup.opened = opened
	rg.sup.hold = hold
	rg.sup.mu.Unlock()
	rg.allow("kubernetes", "kubed")
	defer close(hold)

	errc := make(chan error, 1)
	go func() {
		_, err := rg.r.Call(context.Background(), "kubernetes", "kubed", mustReq(t, protocol.NumberID(1), "listContexts", nil))
		errc <- err
	}()
	<-opened
	clock.fire(t)
	err := <-errc
	if !errors.Is(err, control.ErrTimeout) {
		t.Fatalf("got %v, want timeout", err)
	}

	rg.sup.mu.Lock()
	rg.sup.stall = false
	rg.sup.opened = nil
	rg.sup.hold = nil
	rg.sup.mu.Unlock()
	if _, err := rg.r.Call(context.Background(), "kubernetes", "kubed", mustReq(t, protocol.NumberID(2), "listContexts", nil)); err != nil {
		t.Fatal(err)
	}
	accepts, _ := rg.sup.snapshot()
	if accepts != 2 {
		t.Fatalf("blocked write timeout left the connection up: accepts %d", accepts)
	}
}

func TestCancelWaitingForWriteLock(t *testing.T) {
	clock := newManualClock()
	queued := make(chan struct{}, 4)
	control.SetTestWriteQueued(func() {
		queued <- struct{}{}
	})
	t.Cleanup(func() { control.SetTestWriteQueued(nil) })

	opened := make(chan struct{}, 1)
	hold := make(chan struct{})
	rg := newRig(t, func(cfg *control.Config) {
		cfg.After = clock.After
	})
	rg.sup.mu.Lock()
	rg.sup.stall = true
	rg.sup.opened = opened
	rg.sup.hold = hold
	rg.sup.mu.Unlock()
	rg.allow("kubernetes", "kubed")
	defer close(hold)

	errA := make(chan error, 1)
	go func() {
		_, err := rg.r.Call(context.Background(), "kubernetes", "kubed", mustReq(t, protocol.NumberID(1), "listContexts", nil))
		errA <- err
	}()
	<-opened
	<-queued

	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelB()
	errB := make(chan error, 1)
	go func() {
		_, err := rg.r.Call(ctxB, "kubernetes", "kubed", mustReq(t, protocol.NumberID(2), "listContexts", nil))
		errB <- err
	}()
	<-queued
	cancelB()
	err := <-errB
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want canceled", err)
	}
	if errors.Is(err, control.ErrTimeout) {
		t.Fatalf("cancel reported as timeout: %v", err)
	}
	accepts, _ := rg.sup.snapshot()
	if accepts != 1 {
		t.Fatalf("cancel while waiting for the write lock closed the connection: accepts %d", accepts)
	}

	clock.fire(t)
	if err := <-errA; !errors.Is(err, control.ErrTimeout) {
		t.Fatalf("blocked write: %v, want timeout", err)
	}
}

func TestNotification(t *testing.T) {
	rg := newRig(t, nil)
	var mu sync.Mutex
	var got []string
	if err := rg.r.Allow("hello", []string{"hellod"}, func(daemon string, note protocol.Notification) {
		mu.Lock()
		got = append(got, daemon+" "+note.Method)
		mu.Unlock()
	}); err != nil {
		t.Fatal(err)
	}
	rg.sup.setHandle(func(_ string, msg wire.Control, req protocol.Request, enc *wire.Encoder) error {
		note, err := protocol.NewNotification("progress", map[string]string{"text": "Reading kubeconfig"})
		if err != nil {
			return err
		}
		raw, err := json.Marshal(note)
		if err != nil {
			return err
		}
		if err := enc.Encode(wire.Control{Daemon: "other", Msg: raw}); err != nil {
			return err
		}
		if err := enc.Encode(wire.Control{Daemon: "hellod", Msg: raw}); err != nil {
			return err
		}
		id, _ := req.ID.Int()
		return reply(enc, msg.Daemon, req, echo{Wire: id})
	})
	req := mustReq(t, protocol.NumberID(1), "status", nil)
	resp, err := rg.r.Call(context.Background(), "hello", "hellod", req)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Success(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0] != "hellod progress" {
		t.Fatalf("notifications %q", got)
	}
}

func TestRefused(t *testing.T) {
	rg := newRig(t, nil)
	rg.allow("kubernetes", "kubed")
	rg.allow("git", "agent")
	good := mustReq(t, protocol.NumberID(1), "listContexts", nil)

	if _, err := rg.r.Call(context.Background(), "kubernetes", "kubed", good); err != nil {
		t.Fatal(err)
	}
	if _, err := rg.r.Call(context.Background(), "git", "agent", mustReq(t, protocol.NumberID(1), "sign", nil)); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		plugin  string
		daemon  string
		req     protocol.Request
		ctx     context.Context
		lock    bool
		want    error
		accepts int
	}{
		{
			name:    "unknown daemon",
			plugin:  "kubernetes",
			daemon:  "agent",
			req:     good,
			ctx:     context.Background(),
			want:    control.ErrUnknownDaemon,
			accepts: 2,
		},
		{
			name:    "unknown plugin",
			plugin:  "linode",
			daemon:  "cli",
			req:     good,
			ctx:     context.Background(),
			want:    control.ErrUnknownPlugin,
			accepts: 2,
		},
		{
			name:    "bad request",
			plugin:  "kubernetes",
			daemon:  "kubed",
			req:     protocol.Request{Method: ""},
			ctx:     context.Background(),
			accepts: 2,
		},
		{
			name:    "nil context",
			plugin:  "kubernetes",
			daemon:  "kubed",
			req:     good,
			accepts: 2,
		},
		{
			name:    "locked",
			plugin:  "kubernetes",
			daemon:  "kubed",
			req:     good,
			ctx:     context.Background(),
			lock:    true,
			want:    control.ErrLocked,
			accepts: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.lock {
				rg.r.Lock()
				t.Cleanup(rg.r.Unlock)
			}
			ctx := tt.ctx
			_, err := rg.r.Call(ctx, tt.plugin, tt.daemon, tt.req)
			if err == nil {
				t.Fatal("expected an error")
			}
			switch tt.name {
			case "nil context":
				if !strings.Contains(err.Error(), "nil context") {
					t.Fatal(err)
				}
			case "bad request":
				if errors.Is(err, control.ErrUnknownDaemon) || errors.Is(err, control.ErrLocked) {
					t.Fatal(err)
				}
			default:
				if !errors.Is(err, tt.want) {
					t.Fatalf("got %v, want %v", err, tt.want)
				}
			}
			accepts, _ := rg.sup.snapshot()
			if accepts != tt.accepts {
				t.Fatalf("accepts %d, want %d", accepts, tt.accepts)
			}
		})
	}
	if _, got := rg.sup.snapshot(); len(got) != 2 {
		t.Fatalf("supervisor saw %d calls", len(got))
	} else {
		plugins := map[string]string{got[0].plugin: got[0].daemon, got[1].plugin: got[1].daemon}
		if plugins["kubernetes"] != "kubed" || plugins["git"] != "agent" {
			t.Fatalf("opens %+v", got)
		}
	}
}

func holdFirst(got chan struct{}, release <-chan struct{}) func(string, wire.Control, protocol.Request, *wire.Encoder) error {
	var once sync.Once
	return func(_ string, msg wire.Control, req protocol.Request, enc *wire.Encoder) error {
		hold := false
		once.Do(func() {
			hold = true
			close(got)
		})
		if hold {
			<-release
		}
		id, _ := req.ID.Int()
		return reply(enc, msg.Daemon, req, echo{Wire: id})
	}
}

func TestBusy(t *testing.T) {
	release := make(chan struct{})
	got := make(chan struct{})
	rg := newRig(t, func(cfg *control.Config) { cfg.MaxInFlight = 1 })
	rg.allow("kubernetes", "kubed")
	rg.sup.setHandle(holdFirst(got, release))
	errc := make(chan error, 1)
	go func() {
		_, err := rg.r.Call(context.Background(), "kubernetes", "kubed", mustReq(t, protocol.NumberID(1), "listContexts", nil))
		errc <- err
	}()
	<-got
	_, err := rg.r.Call(context.Background(), "kubernetes", "kubed", mustReq(t, protocol.NumberID(2), "listContexts", nil))
	if !errors.Is(err, control.ErrBusy) {
		t.Fatalf("got %v, want busy", err)
	}
	close(release)
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if _, err := rg.r.Call(context.Background(), "kubernetes", "kubed", mustReq(t, protocol.NumberID(3), "listContexts", nil)); err != nil {
		t.Fatal(err)
	}
}

func TestContextCancel(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	got := make(chan struct{})
	rg := newRig(t, nil)
	rg.allow("kubernetes", "kubed")
	rg.sup.setHandle(holdFirst(got, release))
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() {
		_, err := rg.r.Call(ctx, "kubernetes", "kubed", mustReq(t, protocol.NumberID(1), "listContexts", nil))
		errc <- err
	}()
	<-got
	cancel()
	err := <-errc
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want canceled", err)
	}
	if errors.Is(err, control.ErrTimeout) {
		t.Fatalf("cancel reported as timeout: %v", err)
	}
}

func TestLockedAbortsInFlight(t *testing.T) {
	released := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(released) }) }
	defer release()
	got := make(chan struct{})
	rg := newRig(t, nil)
	rg.allow("kubernetes", "kubed")
	rg.sup.setHandle(holdFirst(got, released))
	errc := make(chan error, 1)
	go func() {
		_, err := rg.r.Call(context.Background(), "kubernetes", "kubed", mustReq(t, protocol.NumberID(1), "listContexts", nil))
		errc <- err
	}()
	<-got
	before, _ := rg.sup.snapshot()
	rg.r.Lock()
	if err := <-errc; !errors.Is(err, control.ErrLocked) {
		t.Fatalf("in flight: %v", err)
	}
	release()
	_, err := rg.r.Call(context.Background(), "kubernetes", "kubed", mustReq(t, protocol.NumberID(2), "listContexts", nil))
	if !errors.Is(err, control.ErrLocked) {
		t.Fatalf("after lock: %v", err)
	}
	after, _ := rg.sup.snapshot()
	if after != before {
		t.Fatalf("locked call dialed: accepts %d, was %d", after, before)
	}
	rg.r.Unlock()
	resp, err := rg.r.Call(context.Background(), "kubernetes", "kubed", mustReq(t, protocol.NumberID(4), "status", nil))
	if err != nil {
		t.Fatal(err)
	}
	if !resp.ID.Equal(protocol.NumberID(4)) {
		t.Fatalf("id %s", resp.ID)
	}
}

func TestReconnectAfterCrash(t *testing.T) {
	t.Run("connection", func(t *testing.T) {
		rg := newRig(t, nil)
		rg.allow("kubernetes", "kubed")
		req := mustReq(t, protocol.NumberID(1), "listContexts", nil)
		if _, err := rg.r.Call(context.Background(), "kubernetes", "kubed", req); err != nil {
			t.Fatal(err)
		}
		rg.sup.drop()
		resp, err := rg.r.Call(context.Background(), "kubernetes", "kubed", req)
		if err != nil {
			t.Fatal(err)
		}
		if !resp.ID.Equal(protocol.NumberID(1)) {
			t.Fatalf("id %s", resp.ID)
		}
		accepts, _ := rg.sup.snapshot()
		if accepts < 2 {
			t.Fatalf("accepts %d, want a new connection", accepts)
		}
	})

	t.Run("vm", func(t *testing.T) {
		rg := newRig(t, nil)
		rg.allow("kubernetes", "kubed")
		req := mustReq(t, protocol.NumberID(1), "listContexts", nil)
		if _, err := rg.r.Call(context.Background(), "kubernetes", "kubed", req); err != nil {
			t.Fatal(err)
		}
		if err := rg.m.Crash(); err != nil {
			t.Fatal(err)
		}
		_, err := rg.r.Call(context.Background(), "kubernetes", "kubed", req)
		if !errors.Is(err, port.ErrDone) && !errors.Is(err, port.ErrReset) {
			t.Fatalf("after crash: %v", err)
		}
		m2 := mustStart(t, rg.h)
		t.Cleanup(func() { _ = m2.Stop(context.Background()) })
		waitReady(t, rg.ready)
		if err := rg.r.SetMachine(m2); err != nil {
			t.Fatal(err)
		}
		resp, err := rg.r.Call(context.Background(), "kubernetes", "kubed", req)
		if err != nil {
			t.Fatal(err)
		}
		if !resp.ID.Equal(protocol.NumberID(1)) {
			t.Fatalf("id %s", resp.ID)
		}
	})
}

func TestSupervisorRefuses(t *testing.T) {
	rg := newRig(t, nil)
	rg.allow("kubernetes", "kubed")
	rg.sup.setRefuse(true)
	_, err := rg.r.Call(context.Background(), "kubernetes", "kubed", mustReq(t, protocol.NumberID(1), "listContexts", nil))
	if !errors.Is(err, wire.ErrRefused) {
		t.Fatalf("got %v, want refused", err)
	}
	rg.sup.setRefuse(false)
	if _, err := rg.r.Call(context.Background(), "kubernetes", "kubed", mustReq(t, protocol.NumberID(1), "listContexts", nil)); err != nil {
		t.Fatal(err)
	}
}

func TestWrongDaemonResponse(t *testing.T) {
	rg := newRig(t, nil)
	rg.allow("kubernetes", "kubed", "agent")
	rg.sup.setHandle(func(_ string, _ wire.Control, req protocol.Request, enc *wire.Encoder) error {
		id, _ := req.ID.Int()
		return reply(enc, "agent", req, echo{Wire: id})
	})
	_, err := rg.r.Call(context.Background(), "kubernetes", "kubed", mustReq(t, protocol.NumberID(1), "listContexts", nil))
	if err == nil {
		t.Fatal("expected a mismatch")
	}
	if errors.Is(err, control.ErrTimeout) {
		t.Fatal(err)
	}
}

func TestAllowRejects(t *testing.T) {
	h := fakevm.New()
	m, err := h.Create(context.Background(), spec())
	if err != nil {
		t.Fatal(err)
	}
	r, err := control.New(control.Config{Machine: m})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	tests := []struct {
		name    string
		plugin  string
		daemons []string
		want    error
	}{
		{name: "plugin", plugin: "Kubernetes", daemons: []string{"kubed"}, want: wire.ErrInvalidName},
		{name: "daemon", plugin: "kubernetes", daemons: []string{"Kube"}, want: wire.ErrInvalidName},
		{name: "empty daemon", plugin: "kubernetes", daemons: []string{""}, want: wire.ErrInvalidName},
		{name: "twice", plugin: "kubernetes", daemons: []string{"kubed", "kubed"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := r.Allow(tt.plugin, tt.daemons, nil)
			if err == nil {
				t.Fatal("expected an error")
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}
	if err := r.Allow("kubernetes", []string{"kubed"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	_, err = r.Call(context.Background(), "kubernetes", "kubed", mustReq(t, protocol.NumberID(1), "listContexts", nil))
	if !errors.Is(err, control.ErrClosed) {
		t.Fatalf("after close: %v", err)
	}
	if err := r.Allow("kubernetes", []string{"kubed"}, nil); !errors.Is(err, control.ErrClosed) {
		t.Fatalf("allow after close: %v", err)
	}
}

func TestNewRejects(t *testing.T) {
	h := fakevm.New()
	m, err := h.Create(context.Background(), spec())
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		cfg  control.Config
	}{
		{name: "nil machine", cfg: control.Config{}},
		{name: "negative timeout", cfg: control.Config{Machine: m, Timeout: -time.Millisecond}},
		{name: "negative inflight", cfg: control.Config{Machine: m, MaxInFlight: -1}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := control.New(tt.cfg); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
	r, err := control.New(control.Config{Machine: m, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestNilRouter(t *testing.T) {
	var r *control.Router
	if err := r.Allow("kubernetes", []string{"kubed"}, nil); err == nil {
		t.Fatal("allow")
	}
	if _, err := r.Call(context.Background(), "kubernetes", "kubed", protocol.Request{}); err == nil {
		t.Fatal("call")
	}
	if err := r.Close(); err == nil {
		t.Fatal("close")
	}
	r.Lock()
	r.Unlock()
}
