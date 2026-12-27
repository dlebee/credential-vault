package engine

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/ports/vm"
)

// A vault that answers a status request with an endless reply is read up
// to guestReplyMax and no further.
func TestAgentStatusStopsReadingAnEndlessReply(t *testing.T) {
	host, guest := net.Pipe()
	defer host.Close()
	var sent atomic.Int64
	go func() {
		defer guest.Close()
		_, _ = bufio.NewReader(guest).ReadString('\n')
		_, _ = guest.Write([]byte(`{"vault":"`))
		chunk := []byte(strings.Repeat("a", 32<<10))
		for {
			n, err := guest.Write(chunk)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()
	if _, err := (&Engine{}).agentStatus(host); err == nil {
		t.Fatal("an endless status reply was accepted")
	}
	if n := sent.Load(); n > guestReplyMax+64<<10 {
		t.Fatalf("read %d bytes of the reply, over the %d byte limit", n, guestReplyMax)
	}
}

// deadlineConn records the read deadlines set on it.
type deadlineConn struct {
	net.Conn
	set []time.Time
}

func (c *deadlineConn) SetReadDeadline(t time.Time) error {
	c.set = append(c.set, t)
	return c.Conn.SetReadDeadline(t)
}

// The first line of an egress connection is waited for with a time limit,
// and the limit is lifted once it has come.
func TestReadIdentityHasATimeLimit(t *testing.T) {
	host, guest := net.Pipe()
	defer host.Close()
	go func() {
		_, _ = guest.Write([]byte(`{"plugin":"git","daemon":"proxy"}` + "\n"))
	}()
	c := &deadlineConn{Conn: host}
	plugin, daemon, _, mux, err := readIdentity(c)
	if err != nil || plugin != "git" || daemon != "proxy" || mux {
		t.Fatalf("identity %q %q mux %v err %v", plugin, daemon, mux, err)
	}
	if len(c.set) != 2 || c.set[0].IsZero() || time.Until(c.set[0]) > agentQuick || !c.set[1].IsZero() {
		t.Fatalf("read deadlines %v", c.set)
	}
	guest.Close()
}

// silentMachine is a vault whose agent reads a request and never answers.
type silentMachine struct{ guest chan net.Conn }

func (m *silentMachine) Start(context.Context) error { return nil }
func (m *silentMachine) Stop(context.Context) error  { return nil }
func (m *silentMachine) State() vm.State             { return vm.Running }
func (m *silentMachine) Done() <-chan struct{}       { return nil }
func (m *silentMachine) Listen(uint32) (net.Listener, error) {
	return nil, errors.New("not listening")
}
func (m *silentMachine) Dial(context.Context, uint32) (net.Conn, error) {
	host, guest := net.Pipe()
	go func() {
		_, _ = bufio.NewReader(guest).ReadString('\n')
		m.guest <- guest
	}()
	return host, nil
}

// A vault that never answers "is this runtime ready" does not hold an
// unlock for good: the request ends when the unlock is ended.
func TestRuntimeReadyEndsWithItsUnlock(t *testing.T) {
	m := &silentMachine{guest: make(chan net.Conn, 1)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := (&Engine{}).agentReady(ctx, m, runtimeLayer{Name: "python", Version: "3.12"})
		done <- err
	}()
	guest := <-m.guest // the request was read; no answer comes
	defer guest.Close()
	select {
	case err := <-done:
		t.Fatalf("returned before the unlock ended: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("no answer was taken for a yes")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a vault that does not answer held the request after the unlock ended")
	}
}
