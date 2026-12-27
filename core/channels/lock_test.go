//go:build fakes

package channels_test

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/channels"
	"github.com/dlebee/credential-vault/spec/manifest"
)

// expectBound fails unless something already listens on address, so no
// other program can take the port.
func expectBound(t *testing.T, address, when string) {
	t.Helper()
	ln, err := net.Listen("tcp", address)
	if err == nil {
		ln.Close()
		t.Fatalf("%s: %s could be bound by someone else", when, address)
	}
}

// A plain tcp channel keeps its port while the vault is locked: a client
// is closed at once, nobody else can listen there, and an unlock serves on
// the same port without binding it again.
func TestLockedTCPPortStaysBound(t *testing.T) {
	sup := &supervisor{}
	env := newEnv(t, sup)
	m := oneDaemon("proxy", "git", manifest.ChannelTCP, false)
	got := env.start(m)
	addr := got["git"].Address
	c := dialRaw(t, got["git"])
	roundTrip(t, c, payload)
	c.Close()

	if err := env.svc.SetLocked("v", true); err != nil {
		t.Fatal(err)
	}
	if err := env.svc.SetMachine("v", nil); err != nil {
		t.Fatal(err)
	}
	expectBound(t, addr, "locked")
	start := time.Now()
	expectClosed(t, got["git"])
	if d := time.Since(start); d > time.Second {
		t.Fatalf("a locked client waited %s for its close", d)
	}
	if ev := env.wait(channels.KindRefuse); ev.Fields[channels.FieldReason] != channels.ReasonLocked {
		t.Fatalf("reason %q", ev.Fields[channels.FieldReason])
	}
	if st := env.svc.Stats("v"); st.Open != 0 {
		t.Fatalf("a locked client holds a pipe: %+v", st)
	}

	// Unlock: the machine comes back, the plugin starts again.
	if err := env.svc.SetMachine("v", boot(t, sup)); err != nil {
		t.Fatal(err)
	}
	if err := env.svc.SetLocked("v", false); err != nil {
		t.Fatal(err)
	}
	again, err := env.svc.Start("v", m)
	if err != nil {
		t.Fatalf("start after unlock: %v", err)
	}
	if again["git"].Address != addr {
		t.Fatalf("address moved from %s to %s", addr, again["git"].Address)
	}
	expectBound(t, addr, "unlocked")
	c = dialRaw(t, again["git"])
	defer c.Close()
	roundTrip(t, c, payload)
	if n := len(sup.snapshot().opens); n != 2 {
		t.Fatalf("opens = %d, want one before the lock and one after", n)
	}

	// Removing the plugin lets the port go.
	if err := env.svc.Stop("v", "p"); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("port still bound after stop: %v", err)
	}
	ln.Close()
}

// A start with other channels than the running ones (an updated plugin)
// replaces the listeners; a channel that stays keeps its port.
func TestStartWithChangedChannels(t *testing.T) {
	env := newEnv(t, nil)
	m := oneDaemon("proxy", "git", manifest.ChannelTCP, false)
	first := env.start(m)

	m2 := oneDaemon("proxy", "git", manifest.ChannelTCP, false)
	m2.Daemons["proxy"].Channels["extra"] = manifest.Channel{Type: manifest.ChannelTCP}
	second := env.start(m2)
	if len(second) != 2 || second["extra"].Address == "" {
		t.Fatalf("channels after the change: %+v", second)
	}
	if second["git"].Address != first["git"].Address {
		t.Fatalf("git moved from %s to %s", first["git"].Address, second["git"].Address)
	}
	for _, name := range []string{"git", "extra"} {
		c := dialRaw(t, second[name])
		roundTrip(t, c, payload)
		c.Close()
	}
}

// A connection to a plain tcp channel that sends nothing is closed after
// a while. Until it sends something it reaches nothing in the vault and
// does not count as an open connection.
func TestSilentTCPConnection(t *testing.T) {
	sup := &supervisor{}
	env := newEnv(t, sup)
	env.svc.SetFirstDataTimeout(300 * time.Millisecond)
	env.svc.SetMaxPipes("v", 2)
	got := env.start(oneDaemon("proxy", "git", manifest.ChannelTCP, false))

	silent := dialRaw(t, got["git"])
	defer silent.Close()
	// Both slots are still free for clients that talk.
	for range 2 {
		c := dialRaw(t, got["git"])
		defer c.Close()
		roundTrip(t, c, payload)
	}
	if st := env.svc.Stats("v"); st.Open != 2 {
		t.Fatalf("open = %d, want the two talking clients", st.Open)
	}
	if n := len(sup.snapshot().opens); n != 2 {
		t.Fatalf("opens = %d, want only the talking clients'", n)
	}

	_ = silent.SetDeadline(time.Now().Add(3 * time.Second))
	n, err := silent.Read(make([]byte, 1))
	if n != 0 || err == nil {
		t.Fatalf("silent client read n=%d err=%v", n, err)
	}
	if isTimeout(err) {
		t.Fatal("a silent client was left connected")
	}
	if ev := env.wait(channels.KindRefuse); ev.Fields[channels.FieldReason] != channels.ReasonIdle {
		t.Fatalf("reason %q", ev.Fields[channels.FieldReason])
	}
}

// A lock closes connections that are still waiting to send, and a stop
// does not wait for them.
func TestLockClosesSilentTCPConnection(t *testing.T) {
	env := newEnv(t, nil)
	env.svc.SetFirstDataTimeout(time.Minute)
	got := env.start(oneDaemon("proxy", "git", manifest.ChannelTCP, false))
	silent := dialRaw(t, got["git"])
	defer silent.Close()
	// Let the service accept it before the lock.
	time.Sleep(100 * time.Millisecond)
	if err := env.svc.SetLocked("v", true); err != nil {
		t.Fatal(err)
	}
	_ = silent.SetDeadline(time.Now().Add(2 * time.Second))
	if n, err := silent.Read(make([]byte, 1)); n != 0 || err == nil || isTimeout(err) {
		t.Fatalf("silent client after lock: n=%d err=%v", n, err)
	}

	if err := env.svc.SetLocked("v", false); err != nil {
		t.Fatal(err)
	}
	waiting := dialRaw(t, got["git"])
	defer waiting.Close()
	time.Sleep(100 * time.Millisecond)
	done := make(chan error, 1)
	go func() { done <- env.svc.Stop("v", "p") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stop waited for a silent connection")
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
