//go:build fakes

package engine_test

import (
	"net"
	"strings"
	"testing"
)

// A channel's loopback port stays bound while its vault is locked, so no
// other program can listen where the person's tools still connect, and an
// unlock serves on the same port.
func TestLockKeepsChannelPortBound(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	url, _, _, _ := channelFiles(h.root)
	addr := strings.TrimPrefix(url, "https://")
	taken := func(when string) {
		t.Helper()
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			ln.Close()
			t.Fatalf("%s: %s could be bound by another program", when, addr)
		}
	}
	taken("open")

	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	taken("locked")
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("locked dial: %v", err)
	}
	c.Close()

	if err := h.unlockWith(1); err != nil {
		t.Fatal(err)
	}
	taken("open again")
	if again, _, _, _ := channelFiles(h.root); again != url {
		t.Fatalf("address moved from %s to %s", url, again)
	}
}

// After the app starts again, the port is bound before any unlock.
func TestRestartHoldsChannelPortBeforeUnlock(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	url, _, _, _ := channelFiles(h.root)
	addr := strings.TrimPrefix(url, "https://")
	if err := h.eng.Close(); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("after the app closed: %v", err)
	}
	ln.Close()

	h.eng = h.newEngine()
	if ln, err := net.Listen("tcp", addr); err == nil {
		ln.Close()
		t.Fatalf("after a restart and before any unlock, %s could be bound by another program", addr)
	}
	if err := h.unlockWith(1); err != nil {
		t.Fatal(err)
	}
	if again, _, _, _ := channelFiles(h.root); again != url {
		t.Fatalf("address moved from %s to %s", url, again)
	}
}
