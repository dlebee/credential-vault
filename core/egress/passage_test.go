package egress

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/spec/manifest"
)

// A passage is for one daemon, host and port, for a while, and what went
// through it ends with it.
func TestPassage(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "example.com:443")
	m, err := manifest.Parse([]byte(addressManifest))
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.ApplyInstall("prod", m, nil); err != nil {
		t.Fatal(err)
	}
	git := h.id
	h.id = Identity{Vault: "prod", Plugin: "kevaso", Daemon: "kvod"}
	const at = "192.168.1.20:22"
	code := func(target string) int {
		t.Helper()
		c, _ := h.roundTrip(t, target, true)
		return c
	}
	if got := code(at); got != 403 {
		t.Fatalf("closed: %d", got)
	}
	open := func(ps Passage) func() {
		t.Helper()
		ps.ID = Identity{Vault: "prod", Plugin: "kevaso", Daemon: "kvod"}
		end, err := h.proxy.Open(ps)
		if err != nil {
			t.Fatal(err)
		}
		return end
	}

	end := open(Passage{Host: "192.168.1.20", Port: 22, Plain: true, Once: true, For: time.Hour})
	for _, other := range []string{"192.168.1.20:23", "192.168.1.21:22"} {
		if got := code(other); got != 403 {
			t.Fatalf("%s: %d", other, got)
		}
	}
	mine := h.id
	h.id = git
	if got := code(at); got != 403 {
		t.Fatalf("another plugin: %d", got)
	}
	h.id = mine
	client, done := h.openPlain(t, at)
	if got := code(at); got != 403 {
		t.Fatalf("a second connection: %d", got)
	}
	if err := h.proxy.Recheck("prod"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		t.Fatal("a look at the rules ended it")
	default:
	}
	end()
	<-done
	_ = client.Close()
	if got := code(at); got != 403 {
		t.Fatalf("afterwards: %d", got)
	}

	// Its time runs out.
	defer open(Passage{Host: "192.168.1.20", Port: 22, Plain: true, For: time.Minute})()
	client, done = h.openPlain(t, at)
	h.clock.add(2 * time.Minute)
	if err := h.proxy.Recheck("prod"); err != nil {
		t.Fatal(err)
	}
	<-done
	_ = client.Close()
	if got := code(at); got != 403 {
		t.Fatalf("late: %d", got)
	}

	// A rule in its place keeps what went through it.
	if _, err := h.store.AllowAddresses("prod", "kevaso", "kvod", []string{"192.168.1.20:443"}, "test"); err != nil {
		t.Fatal(err)
	}
	if err := h.proxy.SetOptions("prod", "192.168.1.20:443", Options{Plain: true}); err != nil {
		t.Fatal(err)
	}
	end = open(Passage{Host: "192.168.1.20", Port: 443, Plain: true, For: time.Hour})
	client, _ = h.openPlain(t, "192.168.1.20:443")
	end()
	if _, err := client.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(client, make([]byte, 4)); err != nil {
		t.Fatalf("cut, though a rule allows it: %v", err)
	}
	_ = client.Close()

	// It opens no address that is never open, and nothing the person blocked.
	defer open(Passage{Host: "127.0.0.1", Port: 22, Plain: true, For: time.Hour})()
	if got := code("127.0.0.1:22"); got != 403 {
		t.Fatalf("loopback: %d", got)
	}
	if err := h.store.Block("prod", "example.com:443"); err != nil {
		t.Fatal(err)
	}
	h.resolver.set("example.com", "1.2.3.4")
	defer open(Passage{Host: "example.com", Port: 443, For: time.Hour})()
	if got := code("example.com:443"); got != 403 {
		t.Fatalf("blocked: %d", got)
	}

	// The app's own look goes by the same limits.
	h.resolver.set("home.example", "192.168.1.20")
	h.resolver.set("cp.example", "1.2.3.4")
	for host, ok := range map[string]bool{"192.168.1.20": true, "cp.example": true, "home.example": false, "127.0.0.1": false, "169.254.169.254": false, "example.com": false} {
		port := 22
		if host == "example.com" {
			port = 443
		}
		c, err := h.proxy.Dial(context.Background(), h.id, host, port)
		if (err == nil) != ok {
			t.Errorf("%s: %v", host, err)
		}
		if c != nil {
			_ = c.Close()
		}
	}
}
