//go:build fakes

package vm_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/fakes/vm"
	port "github.com/dlebee/credential-vault/core/ports/vm"
)

func goodSpec() port.Spec {
	return port.Spec{
		Vault:    "prod",
		MemoryMB: 1024,
		CPUs:     2,
		DiskPath: "vault.img",
		DiskKey:  bytes.Repeat([]byte{0xab}, 32),
	}
}

func mustMachine(t *testing.T, h *vm.Hypervisor, spec port.Spec) *vm.Machine {
	t.Helper()
	got, err := h.Create(context.Background(), spec)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	m, ok := got.(*vm.Machine)
	if !ok {
		t.Fatalf("concrete type %T", got)
	}
	return m
}

func TestCreateRejects(t *testing.T) {
	tests := []struct {
		name string
		spec port.Spec
		ctx  context.Context
		want error
	}{
		{name: "nil key", spec: func() port.Spec {
			s := goodSpec()
			s.DiskKey = nil
			return s
		}(), ctx: context.Background(), want: port.ErrEmptyDiskKey},
		{name: "empty key", spec: func() port.Spec {
			s := goodSpec()
			s.DiskKey = []byte{}
			return s
		}(), ctx: context.Background(), want: port.ErrEmptyDiskKey},
		{name: "empty vault", spec: func() port.Spec {
			s := goodSpec()
			s.Vault = ""
			return s
		}(), ctx: context.Background(), want: port.ErrEmptyVault},
		{name: "cancelled", spec: goodSpec(), ctx: func() context.Context {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			return ctx
		}(), want: context.Canceled},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := vm.New().Create(tt.ctx, tt.spec)
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}
	if _, err := (*vm.Hypervisor)(nil).Create(context.Background(), goodSpec()); err == nil {
		t.Fatal("nil hypervisor")
	}
	if _, err := vm.New().Create(nil, goodSpec()); err == nil {
		t.Fatal("nil context")
	}
}

func TestStartStopAndDiskKey(t *testing.T) {
	h := vm.New()
	spec := goodSpec()
	original := bytes.Clone(spec.DiskKey)
	sawStart := make(chan port.State, 1)
	if err := h.SetOnStart(func(m port.Machine) {
		sawStart <- m.State()
		if _, err := m.Dial(context.Background(), 9); !errors.Is(err, port.ErrNotRunning) {
			t.Errorf("dial during start: %v", err)
		}
		if concrete, ok := m.(*vm.Machine); ok && concrete.DiskKey() != nil {
			t.Errorf("key visible before delivery: %x", concrete.DiskKey())
		}
	}); err != nil {
		t.Fatal(err)
	}
	guestKey := make(chan []byte, 1)
	if err := h.SetGuest(func(g vm.GuestEnv) {
		guestKey <- g.DiskKey()
		if g.Vault() != spec.Vault {
			t.Errorf("vault %q", g.Vault())
		}
		<-g.Stopping()
	}); err != nil {
		t.Fatal(err)
	}

	m := mustMachine(t, h, spec)
	spec.DiskKey[0] ^= 0xff
	if m.State() != port.Stopped {
		t.Fatalf("state %s", m.State())
	}
	select {
	case <-m.Done():
		t.Fatal("done closed before start")
	default:
	}
	if _, err := m.Dial(context.Background(), 9); !errors.Is(err, port.ErrNotRunning) {
		t.Fatalf("dial before start: %v", err)
	}
	if m.DiskKey() != nil {
		t.Fatal("key recorded before start")
	}

	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := <-sawStart; got != port.Starting {
		t.Fatalf("during start: %s", got)
	}
	if m.State() != port.Running {
		t.Fatalf("state %s", m.State())
	}
	if !bytes.Equal(m.DiskKey(), original) {
		t.Fatalf("delivered %x", m.DiskKey())
	}
	mut := m.DiskKey()
	mut[0] ^= 0xff
	if !bytes.Equal(m.DiskKey(), original) {
		t.Fatal("DiskKey returned its buffer")
	}
	select {
	case got := <-guestKey:
		if !bytes.Equal(got, original) {
			t.Fatalf("guest saw %x", got)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("guest did not run")
	}
	if err := m.Start(context.Background()); !errors.Is(err, port.ErrAlreadyStarted) {
		t.Fatalf("second start: %v", err)
	}

	if err := m.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m.State() != port.Stopped {
		t.Fatalf("after stop: %s", m.State())
	}
	select {
	case <-m.Done():
	case <-time.After(100 * time.Millisecond):
		t.Fatal("done not closed")
	}
	if _, err := m.Dial(context.Background(), 9); !errors.Is(err, port.ErrDone) {
		t.Fatalf("dial after stop: %v", err)
	}
	if _, err := m.Listen(port.EgressPort); !errors.Is(err, port.ErrDone) {
		t.Fatalf("listen after stop: %v", err)
	}
	if err := m.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background()); !errors.Is(err, port.ErrDone) {
		t.Fatalf("start after stop: %v", err)
	}
	if !bytes.Equal(m.Spec().DiskKey, original) {
		t.Fatal("spec key changed")
	}
	if m.Spec().MemoryMB != 1024 || m.Spec().CPUs != 2 || m.Spec().DiskPath != "vault.img" {
		t.Fatalf("spec %+v", m.Spec())
	}
}

func TestDialAndListen(t *testing.T) {
	tests := []struct {
		name string
		run  func(t *testing.T)
	}{
		{name: "host dials guest", run: testHostDialsGuest},
		{name: "guest dials host", run: testGuestDialsHost},
	}
	for _, tt := range tests {
		t.Run(tt.name, tt.run)
	}
}

func testHostDialsGuest(t *testing.T) {
	h := vm.New()
	ready := make(chan struct{})
	accepted := make(chan net.Conn, 1)
	if err := h.SetGuest(func(g vm.GuestEnv) {
		ln, err := g.ListenVsock(7)
		if err != nil {
			t.Error(err)
			close(ready)
			return
		}
		if ln.Addr().Network() != "vsock" {
			t.Errorf("network %s", ln.Addr().Network())
		}
		close(ready)
		c, err := ln.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		accepted <- c
		<-g.Stopping()
		_ = c.Close()
	}); err != nil {
		t.Fatal(err)
	}
	m := mustMachine(t, h, goodSpec())
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	select {
	case <-ready:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("guest not listening")
	}
	c, err := m.Dial(context.Background(), 7)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.RemoteAddr().String() != "guest:7" || c.LocalAddr().Network() != "vsock" {
		t.Fatalf("addrs local %s remote %s", c.LocalAddr(), c.RemoteAddr())
	}
	peer := <-accepted
	exchange(t, c, peer, "ping")
}

func testGuestDialsHost(t *testing.T) {
	h := vm.New()
	ready := make(chan struct{})
	if err := h.SetGuest(func(g vm.GuestEnv) {
		c, err := g.DialHost(port.EgressPort)
		if err != nil {
			t.Error(err)
			close(ready)
			return
		}
		if c.RemoteAddr().String() != "host:3128" {
			t.Errorf("remote %s", c.RemoteAddr())
		}
		close(ready)
		defer c.Close()
		if _, err := io.WriteString(c, "CONNECT"); err != nil {
			t.Error(err)
			return
		}
		buf := make([]byte, 7)
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Error(err)
			return
		}
		if string(buf) != "CONNECT" {
			t.Errorf("echo %q", buf)
		}
		<-g.Stopping()
	}); err != nil {
		t.Fatal(err)
	}
	m := mustMachine(t, h, goodSpec())
	ln, err := m.Listen(port.EgressPort)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer m.Stop(context.Background())
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	buf := make([]byte, 7)
	if _, err := io.ReadFull(peer, buf); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Write(buf); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ready:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("guest did not finish the echo")
	}
}

func exchange(t *testing.T, a, b net.Conn, payload string) {
	t.Helper()
	errc := make(chan error, 1)
	go func() {
		buf := make([]byte, len(payload))
		_, err := io.ReadFull(b, buf)
		if err != nil {
			errc <- err
			return
		}
		if string(buf) != payload {
			errc <- errors.New("payload " + string(buf))
			return
		}
		_, err = b.Write(buf)
		errc <- err
	}()
	if _, err := io.WriteString(a, payload); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(a, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != payload {
		t.Fatalf("echo %q", buf)
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
}

func TestDialBeforeRunning(t *testing.T) {
	tests := []struct {
		name string
		prep func(t *testing.T, h *vm.Hypervisor, m *vm.Machine)
		want error
	}{
		{name: "created", prep: func(*testing.T, *vm.Hypervisor, *vm.Machine) {}, want: port.ErrNotRunning},
		{name: "start refused", prep: func(t *testing.T, h *vm.Hypervisor, m *vm.Machine) {
			if err := h.FailStart(errors.New("no disk")); err != nil {
				t.Fatal(err)
			}
			if err := m.Start(context.Background()); !strings.Contains(err.Error(), "no disk") {
				t.Fatal(err)
			}
		}, want: port.ErrNotRunning},
		{name: "stopped", prep: func(t *testing.T, h *vm.Hypervisor, m *vm.Machine) {
			if err := m.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := m.Stop(context.Background()); err != nil {
				t.Fatal(err)
			}
		}, want: port.ErrDone},
		{name: "crashed", prep: func(t *testing.T, h *vm.Hypervisor, m *vm.Machine) {
			if err := m.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			if err := m.Crash(); err != nil {
				t.Fatal(err)
			}
		}, want: port.ErrDone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := vm.New()
			m := mustMachine(t, h, goodSpec())
			tt.prep(t, h, m)
			_, err := m.Dial(context.Background(), 1)
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if _, err := m.Dial(nil, 1); err == nil {
				t.Fatal("nil context")
			}
		})
	}
}

func TestFailStartThenRetry(t *testing.T) {
	h := vm.New()
	if err := h.FailStart(nil); err != nil {
		t.Fatal(err)
	}
	m := mustMachine(t, h, goodSpec())
	err := m.Start(context.Background())
	if err == nil || !strings.Contains(err.Error(), "start failed") {
		t.Fatalf("got %v", err)
	}
	if m.State() != port.Stopped || m.DiskKey() != nil {
		t.Fatalf("state %s key %x", m.State(), m.DiskKey())
	}
	select {
	case <-m.Done():
		t.Fatal("done closed after a refused start")
	default:
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m.DiskKey(), goodSpec().DiskKey) {
		t.Fatal("key missing after retry")
	}
	if err := m.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestStartCancel(t *testing.T) {
	h := vm.New()
	ctx, cancel := context.WithCancel(context.Background())
	entered := make(chan struct{})
	if err := h.SetOnStart(func(port.Machine) {
		close(entered)
		cancel()
	}); err != nil {
		t.Fatal(err)
	}
	m := mustMachine(t, h, goodSpec())
	err := m.Start(ctx)
	<-entered
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if m.State() != port.Stopped {
		t.Fatalf("state %s", m.State())
	}
	select {
	case <-m.Done():
		t.Fatal("done closed")
	default:
	}
	if err := h.SetOnStart(nil); err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatalf("retry: %v", err)
	}
	_ = m.Stop(context.Background())
}

func TestStopFromOnStart(t *testing.T) {
	h := vm.New()
	if err := h.SetOnStart(func(m port.Machine) {
		if err := m.Stop(context.Background()); err != nil {
			t.Errorf("stop: %v", err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	m := mustMachine(t, h, goodSpec())
	err := m.Start(context.Background())
	if !errors.Is(err, port.ErrDone) {
		t.Fatalf("got %v", err)
	}
	select {
	case <-m.Done():
	default:
		t.Fatal("done open")
	}
	if m.DiskKey() != nil {
		t.Fatal("key delivered after stop during start")
	}
}

func TestGracefulStopFlushes(t *testing.T) {
	var saw time.Duration
	h := vm.New()
	if err := h.SetTimer(func(d time.Duration) <-chan time.Time {
		saw = d
		return time.After(d)
	}); err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	if err := h.SetGuest(func(g vm.GuestEnv) {
		ln, err := g.ListenVsock(4)
		if err != nil {
			t.Error(err)
			return
		}
		close(ready)
		c, err := ln.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		<-g.Stopping()
		if _, err := c.Write([]byte("bye")); err != nil {
			t.Error(err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	m := mustMachine(t, h, goodSpec())
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ready:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("guest not listening")
	}
	c, err := m.Dial(context.Background(), 4)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	stopped := make(chan error, 1)
	go func() { stopped <- m.Stop(context.Background()) }()
	buf := make([]byte, 3)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "bye" {
		t.Fatalf("flush %q", buf)
	}
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	if saw != port.StopGrace {
		t.Fatalf("grace %s", saw)
	}
	if m.State() != port.Stopping && m.State() != port.Stopped {
		t.Fatalf("state %s", m.State())
	}
	if m.State() != port.Stopped {
		t.Fatalf("state %s", m.State())
	}
}

func TestStopClosesConnections(t *testing.T) {
	h := vm.New()
	if err := h.SetTimer(func(time.Duration) <-chan time.Time {
		return closedTimer()
	}); err != nil {
		t.Fatal(err)
	}
	listening := make(chan struct{})
	accepted := make(chan struct{})
	readDone := make(chan error, 1)
	release := make(chan struct{})
	if err := h.SetGuest(func(g vm.GuestEnv) {
		ln, err := g.ListenVsock(4)
		if err != nil {
			readDone <- err
			return
		}
		close(listening)
		c, err := ln.Accept()
		if err != nil {
			readDone <- err
			return
		}
		close(accepted)
		buf := make([]byte, 1)
		_, err = c.Read(buf)
		readDone <- err
		<-release
	}); err != nil {
		t.Fatal(err)
	}
	m := mustMachine(t, h, goodSpec())
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-listening:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("not listening")
	}
	c, err := m.Dial(context.Background(), 4)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case <-accepted:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("not accepted")
	}
	if err := m.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	close(release)
	select {
	case err := <-readDone:
		if err == nil {
			t.Fatal("read succeeded after stop")
		}
		if errors.Is(err, port.ErrReset) {
			t.Fatalf("stop reset the connection: %v", err)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("read still blocked")
	}
	if _, err := c.Write([]byte("x")); err == nil {
		t.Fatal("write succeeded after stop")
	}
}

func TestCrash(t *testing.T) {
	h := vm.New()
	listening := make(chan struct{})
	accepted := make(chan struct{})
	readDone := make(chan error, 1)
	release := make(chan struct{})
	if err := h.SetGuest(func(g vm.GuestEnv) {
		ln, err := g.ListenVsock(4)
		if err != nil {
			readDone <- err
			return
		}
		close(listening)
		c, err := ln.Accept()
		if err != nil {
			readDone <- err
			return
		}
		close(accepted)
		buf := make([]byte, 1)
		_, err = c.Read(buf)
		readDone <- err
		<-release
	}); err != nil {
		t.Fatal(err)
	}
	m := mustMachine(t, h, goodSpec())
	if err := m.Crash(); !errors.Is(err, port.ErrNotRunning) {
		t.Fatalf("crash before start: %v", err)
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-listening:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("not listening")
	}
	c, err := m.Dial(context.Background(), 4)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-accepted:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("not accepted")
	}
	if err := m.Crash(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-m.Done():
	default:
		t.Fatal("done open")
	}
	if m.State() != port.Stopped {
		t.Fatalf("state %s", m.State())
	}
	select {
	case err := <-readDone:
		if !errors.Is(err, port.ErrReset) {
			t.Fatalf("guest read: %v", err)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("read still blocked")
	}
	if _, err := c.Write([]byte("x")); !errors.Is(err, port.ErrReset) {
		t.Fatalf("write after crash: %v", err)
	}
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, port.ErrReset) {
		t.Fatalf("read after crash: %v", err)
	}
	if _, err := m.Dial(context.Background(), 4); !errors.Is(err, port.ErrDone) {
		t.Fatalf("dial after crash: %v", err)
	}
	if err := m.Crash(); !errors.Is(err, port.ErrDone) {
		t.Fatalf("second crash: %v", err)
	}
	close(release)
	if err := m.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestTwoMachines(t *testing.T) {
	h := vm.New()
	var mu sync.Mutex
	got := map[string][]byte{}
	arrived := make(chan struct{}, 2)
	if err := h.SetGuest(func(g vm.GuestEnv) {
		mu.Lock()
		got[g.Vault()] = bytes.Clone(g.DiskKey())
		mu.Unlock()
		arrived <- struct{}{}
		<-g.Stopping()
	}); err != nil {
		t.Fatal(err)
	}
	a := goodSpec()
	a.Vault = "a"
	a.DiskKey = bytes.Repeat([]byte{1}, 32)
	b := goodSpec()
	b.Vault = "b"
	b.DiskKey = bytes.Repeat([]byte{2}, 64)
	ma := mustMachine(t, h, a)
	mb := mustMachine(t, h, b)
	if err := ma.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := mb.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ma.DiskKey(), a.DiskKey) || !bytes.Equal(mb.DiskKey(), b.DiskKey) {
		t.Fatalf("a %x b %x", ma.DiskKey(), mb.DiskKey())
	}
	for i := 0; i < 2; i++ {
		select {
		case <-arrived:
		case <-time.After(100 * time.Millisecond):
			t.Fatal("guests did not both record keys")
		}
	}
	mu.Lock()
	if !bytes.Equal(got["a"], a.DiskKey) || !bytes.Equal(got["b"], b.DiskKey) {
		mu.Unlock()
		t.Fatalf("guest keys %x %x", got["a"], got["b"])
	}
	mu.Unlock()
	if err := ma.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := mb.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrent(t *testing.T) {
	const n = 8
	h := vm.New()
	ready := make([]chan struct{}, n)
	for i := range ready {
		ready[i] = make(chan struct{})
	}
	if err := h.SetGuest(func(g vm.GuestEnv) {
		var wg sync.WaitGroup
		wg.Add(n)
		for i := 0; i < n; i++ {
			go func(i int) {
				defer wg.Done()
				ln, err := g.ListenVsock(uint32(1000 + i))
				if err != nil {
					t.Error(err)
					close(ready[i])
					return
				}
				close(ready[i])
				c, err := ln.Accept()
				if err != nil {
					t.Error(err)
					return
				}
				defer c.Close()
				buf := make([]byte, 4)
				if _, err := io.ReadFull(c, buf); err != nil {
					t.Error(err)
					return
				}
				if _, err := c.Write(buf); err != nil {
					t.Error(err)
				}
			}(i)
		}
		wg.Wait()
		<-g.Stopping()
	}); err != nil {
		t.Fatal(err)
	}
	m := mustMachine(t, h, goodSpec())
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			<-ready[i]
			c, err := m.Dial(context.Background(), uint32(1000+i))
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Close()
			payload := []byte("ping")
			if _, err := c.Write(payload); err != nil {
				t.Error(err)
				return
			}
			buf := make([]byte, len(payload))
			if _, err := io.ReadFull(c, buf); err != nil {
				t.Error(err)
				return
			}
			if !bytes.Equal(buf, payload) {
				t.Errorf("echo %q", buf)
			}
			_ = m.State()
			_ = m.DiskKey()
		}(i)
	}
	wg.Wait()
	if err := m.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentStopAndDial(t *testing.T) {
	h := vm.New()
	if err := h.SetTimer(func(time.Duration) <-chan time.Time {
		return closedTimer()
	}); err != nil {
		t.Fatal(err)
	}
	listening := make(chan struct{})
	if err := h.SetGuest(func(g vm.GuestEnv) {
		ln, err := g.ListenVsock(7)
		if err != nil {
			t.Error(err)
			return
		}
		close(listening)
		go func() {
			<-g.Stopping()
			_ = ln.Close()
		}()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}); err != nil {
		t.Fatal(err)
	}
	m := mustMachine(t, h, goodSpec())
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-listening:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("guest never listened")
	}

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := m.Dial(context.Background(), 7)
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("hi"))
			_ = c.Close()
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := m.Stop(context.Background()); err != nil {
			t.Error(err)
		}
	}()
	wg.Wait()
	if m.State() != port.Stopped {
		t.Fatalf("state %s", m.State())
	}
	select {
	case <-m.Done():
	default:
		t.Fatal("done open")
	}
}

func TestRefusedAndInUse(t *testing.T) {
	h := vm.New()
	release := make(chan struct{})
	checked := make(chan struct{})
	if err := h.SetGuest(func(g vm.GuestEnv) {
		ln, err := g.ListenVsock(3)
		if err != nil {
			t.Error(err)
			close(checked)
			<-release
			return
		}
		if _, err := g.ListenVsock(3); !errors.Is(err, port.ErrPortInUse) {
			t.Errorf("second listen: %v", err)
		}
		if _, err := g.DialHost(9); !errors.Is(err, port.ErrRefused) {
			t.Errorf("dial host: %v", err)
		}
		close(checked)
		<-release
		_ = ln.Close()
		<-g.Stopping()
	}); err != nil {
		t.Fatal(err)
	}
	m := mustMachine(t, h, goodSpec())
	ln, err := m.Listen(port.EgressPort)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Listen(port.EgressPort); !errors.Is(err, port.ErrPortInUse) {
		t.Fatalf("second host listen: %v", err)
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-checked:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("guest did not check the link")
	}
	if _, err := m.Dial(context.Background(), 99); !errors.Is(err, port.ErrRefused) {
		t.Fatalf("dial: %v", err)
	}
	close(release)
	if err := m.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = ln.Close()
}

func TestBacklog(t *testing.T) {
	h := vm.New()
	listening := make(chan struct{})
	if err := h.SetGuest(func(g vm.GuestEnv) {
		if _, err := g.ListenVsock(5); err != nil {
			t.Error(err)
			return
		}
		close(listening)
		<-g.Stopping()
	}); err != nil {
		t.Fatal(err)
	}
	m := mustMachine(t, h, goodSpec())
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-listening:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("not listening")
	}
	var conns []net.Conn
	for i := 0; i < 32; i++ {
		c, err := m.Dial(context.Background(), 5)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		conns = append(conns, c)
	}
	if _, err := m.Dial(context.Background(), 5); !errors.Is(err, port.ErrRefused) {
		t.Fatalf("over backlog: %v", err)
	}
	if err := m.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func TestKeyPortReusable(t *testing.T) {
	h := vm.New()
	got := make(chan string, 1)
	listening := make(chan struct{})
	if err := h.SetGuest(func(g vm.GuestEnv) {
		ln, err := g.ListenVsock(port.KeyPort)
		if err != nil {
			t.Error(err)
			return
		}
		close(listening)
		c, err := ln.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Error(err)
		}
		got <- string(buf)
		_ = c.Close()
		<-g.Stopping()
	}); err != nil {
		t.Fatal(err)
	}
	m := mustMachine(t, h, goodSpec())
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-listening:
	case <-time.After(100 * time.Millisecond):
		t.Fatal("guest not listening")
	}
	c, err := m.Dial(context.Background(), port.KeyPort)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("more")); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	select {
	case msg := <-got:
		if msg != "more" {
			t.Fatalf("got %q", msg)
		}
	case <-time.After(100 * time.Millisecond):
		t.Fatal("key port not reusable")
	}
	_ = m.Stop(context.Background())
}

func TestNilMachine(t *testing.T) {
	var m *vm.Machine
	if err := m.Start(context.Background()); err == nil {
		t.Fatal("start")
	}
	if err := m.Stop(context.Background()); err == nil {
		t.Fatal("stop")
	}
	if err := m.Crash(); err == nil {
		t.Fatal("crash")
	}
	if _, err := m.Dial(context.Background(), 1); err == nil {
		t.Fatal("dial")
	}
	if _, err := m.Listen(1); err == nil {
		t.Fatal("listen")
	}
	if m.State() != "" {
		t.Fatal(m.State())
	}
	select {
	case <-m.Done():
	default:
		t.Fatal("nil done blocked")
	}
}

func TestSetGrace(t *testing.T) {
	h := vm.New()
	if err := h.SetGrace(-1); err == nil {
		t.Fatal("negative grace")
	}
	if err := (*vm.Hypervisor)(nil).SetGrace(0); err == nil {
		t.Fatal("nil")
	}
	if err := (*vm.Hypervisor)(nil).SetGuest(nil); err == nil {
		t.Fatal("nil guest")
	}
	if err := (*vm.Hypervisor)(nil).FailStart(nil); err == nil {
		t.Fatal("nil fail")
	}
	if err := (*vm.Hypervisor)(nil).SetTimer(nil); err == nil {
		t.Fatal("nil timer")
	}
	if err := (*vm.Hypervisor)(nil).SetOnStart(nil); err == nil {
		t.Fatal("nil hook")
	}
}

func closedTimer() <-chan time.Time {
	ch := make(chan time.Time)
	close(ch)
	return ch
}
