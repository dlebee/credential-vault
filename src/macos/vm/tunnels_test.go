package vm

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/src/core/runner"
)

// A rule removed while a tunnel to its host is open closes that tunnel; a
// tunnel whose host is still allowed stays open.
func TestSetAllowClosesOpenTunnels(t *testing.T) {
	var ts tunnels
	allow := map[string]bool{"dl.example:443": true, "api.example:443": true}
	allowed := func(target string) bool {
		for r := range allow {
			if runner.Match(r, target) {
				return true
			}
		}
		return false
	}
	a1, a2 := net.Pipe()
	b1, b2 := net.Pipe()
	ta := ts.add("dl.example:443", a1)
	tb := ts.add("api.example:443", b1)
	if n := ts.count(); n != 2 {
		t.Fatalf("open tunnels: %d", n)
	}

	delete(allow, "dl.example:443") // the rule shrinks
	cut := ts.cutUnless(allowed)
	if len(cut) != 1 || cut[0] != "dl.example:443" {
		t.Fatalf("cut %v, want only dl.example:443", cut)
	}
	// The cut tunnel's far end sees EOF at once.
	a2.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := a2.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("cut tunnel still open: %v", err)
	}
	// The other one still carries data.
	go b1.Write([]byte("x"))
	b2.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := b2.Read(make([]byte, 1)); err != nil {
		t.Fatalf("allowed tunnel was closed: %v", err)
	}
	if !ts.remove(ta) || ts.remove(tb) {
		t.Fatal("remove should report which tunnel a rule change cut")
	}
	if ts.count() != 0 {
		t.Fatal("tunnels left over")
	}
	// Cutting again closes nothing more.
	if cut := ts.cutUnless(func(string) bool { return false }); len(cut) != 0 {
		t.Fatalf("cut after remove: %v", cut)
	}
}
