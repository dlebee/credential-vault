//go:build fakes

package channels_test

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/channels"
	"github.com/dlebee/credential-vault/spec/manifest"
)

func httpChannel(kind string) *manifest.Manifest {
	m := oneDaemon("cli", "api", kind, false)
	ch := m.Daemons["cli"].Channels["api"]
	ch.HTTP = true
	m.Daemons["cli"].Channels["api"] = ch
	return m
}

// A client of a locked http channel that sends megabytes with no end of
// line is answered and closed after a small, fixed amount was read: what
// it sends is not kept in memory.
func TestRefusedRequestWithoutEndIsNotBuffered(t *testing.T) {
	env := newEnv(t, nil)
	got := env.start(httpChannel(manifest.ChannelTCP))
	if err := env.svc.SetLocked("v", true); err != nil {
		t.Fatal(err)
	}
	chunk := []byte(strings.Repeat("A", 1<<20))
	c := dialRaw(t, got["api"])
	defer c.Close()

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.Copy(io.Discard, c)
	}()
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	sent := 0
	start := time.Now()
	for sent < 64<<20 {
		n, err := c.Write(chunk)
		sent += n
		if err != nil {
			break
		}
	}
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the connection was left open")
	}
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Fatalf("the client was read for %s", d)
	}
	runtime.ReadMemStats(&after)
	if grew := after.TotalAlloc - before.TotalAlloc; grew > 4<<20 {
		t.Fatalf("%d bytes were allocated for a refused client that sent %d", grew, sent)
	}
}

// Only a few refused connections on one channel are answered at once: one
// more is closed with no answer instead of waiting on its request.
func TestRefusalsAnsweredAtOnceAreCapped(t *testing.T) {
	// Put back after the service has closed (cleanups run last first).
	was := channels.SetRefusalsPerChannel(2)
	t.Cleanup(func() { channels.SetRefusalsPerChannel(was) })
	env := newEnv(t, nil)
	got := env.start(httpChannel(manifest.ChannelTCP))
	if err := env.svc.SetLocked("v", true); err != nil {
		t.Fatal(err)
	}
	// Two clients that send nothing each hold an answer for two seconds.
	for range 2 {
		c := dialRaw(t, got["api"])
		defer c.Close()
	}
	// Once the service has taken both, one more is closed with no answer.
	// Until then (a busy machine) a third client may still be answered.
	deadline := time.Now().Add(1500 * time.Millisecond)
	for {
		c := dialRaw(t, got["api"])
		_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		body, err := io.ReadAll(c)
		c.Close()
		if isTimeout(err) {
			t.Fatal("a refusal over the cap was kept waiting")
		}
		if len(body) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("a refusal over the cap was answered: %q", body)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// A paused plugin keeps its port: nobody else can bind it, a client is
// refused and reaches nothing in the vault, and Start serves on the same
// port again. Unlocking the vault does not serve it.
func TestPauseKeepsPortBound(t *testing.T) {
	sup := &supervisor{}
	env := newEnv(t, sup)
	m := oneDaemon("proxy", "git", manifest.ChannelTCP, false)
	got := env.start(m)
	addr := got["git"].Address
	open := dialRaw(t, got["git"])
	defer open.Close()
	roundTrip(t, open, payload)

	if err := env.svc.Pause("v", "p"); err != nil {
		t.Fatal(err)
	}
	expectBound(t, addr, "paused")
	_ = open.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := open.Read(make([]byte, 1)); n != 0 || err == nil || isTimeout(err) {
		t.Fatalf("an open connection outlived the pause: n=%d err=%v", n, err)
	}
	expectClosed(t, got["git"])
	if ev := env.wait(channels.KindRefuse); ev.Fields[channels.FieldReason] != channels.ReasonStopped {
		t.Fatalf("reason %q", ev.Fields[channels.FieldReason])
	}
	// A lock and an unlock of the vault leave it paused.
	if err := env.svc.SetLocked("v", true); err != nil {
		t.Fatal(err)
	}
	if err := env.svc.SetLocked("v", false); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, got["git"])
	if n := len(sup.snapshot().opens); n != 1 {
		t.Fatalf("opens = %d, want only the one before the pause", n)
	}

	again := env.start(m)
	if again["git"].Address != addr {
		t.Fatalf("address moved from %s to %s", addr, again["git"].Address)
	}
	c := dialRaw(t, again["git"])
	defer c.Close()
	roundTrip(t, c, payload)
}

// An http channel of a paused plugin says so.
func TestPausedHTTP503(t *testing.T) {
	env := newEnv(t, nil)
	got := env.start(httpChannel(manifest.ChannelUnix))
	if err := env.svc.PauseVault("v"); err != nil {
		t.Fatal(err)
	}
	c := dialRaw(t, got["api"])
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(c, "GET /user HTTP/1.1\r\nHost: x\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "plugin p is not running in vault v") {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
}

// Hold binds a plugin's ports without serving them; Start then serves on
// the same ports.
func TestHoldBindsWithoutServing(t *testing.T) {
	sup := &supervisor{}
	env := newEnv(t, sup)
	m := oneDaemon("proxy", "git", manifest.ChannelTCP, false)
	held, err := env.svc.Hold("v", m)
	if err != nil {
		t.Fatal(err)
	}
	expectBound(t, held["git"].Address, "held")
	expectClosed(t, held["git"])
	if n := len(sup.snapshot().opens); n != 0 {
		t.Fatalf("a held plugin reached the vault: opens = %d", n)
	}
	got := env.start(m)
	if got["git"].Address != held["git"].Address {
		t.Fatalf("address moved from %s to %s", held["git"].Address, got["git"].Address)
	}
	c := dialRaw(t, got["git"])
	defer c.Close()
	roundTrip(t, c, payload)
	// A second Hold does not stop a plugin that is served.
	if _, err := env.svc.Hold("v", m); err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, payload)
}

// When a plugin's channels change, a channel that stays the same keeps its
// listener and its open connections.
func TestChangedChannelsKeepTheOthersOpen(t *testing.T) {
	env := newEnv(t, nil)
	m := oneDaemon("proxy", "git", manifest.ChannelTCP, false)
	first := env.start(m)
	c := dialRaw(t, first["git"])
	defer c.Close()
	roundTrip(t, c, payload)

	m2 := oneDaemon("proxy", "git", manifest.ChannelTCP, false)
	m2.Daemons["proxy"].Channels["extra"] = manifest.Channel{Type: manifest.ChannelTCP}
	env.start(m2)
	roundTrip(t, c, payload)

	// Back to one channel: the one that went away lets its port go.
	second := env.start(m2)
	env.start(m)
	roundTrip(t, c, payload)
	ln, err := net.Listen("tcp", second["extra"].Address)
	if err != nil {
		t.Fatalf("a channel that went away kept its port: %v", err)
	}
	ln.Close()
}

// Silent connections to a plain tcp channel never keep a new one out: past
// the cap, the one that waited longest is closed, and a client that talks
// is served.
func TestSilentConnectionsDoNotKeepOthersOut(t *testing.T) {
	old := channels.WaitingPerChannel
	channels.WaitingPerChannel = 3
	t.Cleanup(func() { channels.WaitingPerChannel = old })
	env := newEnv(t, nil)
	env.svc.SetFirstDataTimeout(time.Minute)
	env.svc.SetMaxPipes("v", 3)
	got := env.start(oneDaemon("proxy", "git", manifest.ChannelTCP, false))

	var silent []net.Conn
	for range 5 {
		c := dialRaw(t, got["git"])
		defer c.Close()
		silent = append(silent, c)
		time.Sleep(30 * time.Millisecond)
	}
	// The two that waited longest were closed to make room.
	for i, c := range silent[:2] {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil || isTimeout(err) {
			t.Fatalf("silent connection %d was kept: n=%d err=%v", i, n, err)
		}
	}
	if ev := env.wait(channels.KindRefuse); ev.Fields[channels.FieldReason] != channels.ReasonCrowded {
		t.Fatalf("reason %q", ev.Fields[channels.FieldReason])
	}
	// The newest ones still wait, and a client that talks gets through.
	_ = silent[4].SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := silent[4].Read(make([]byte, 1)); !isTimeout(err) {
		t.Fatalf("the newest silent connection was closed: %v", err)
	}
	c := dialRaw(t, got["git"])
	defer c.Close()
	roundTrip(t, c, payload)
}
