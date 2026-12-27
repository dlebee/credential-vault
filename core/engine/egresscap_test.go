package engine

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// Past its limit of connections under way, a vault's next egress
// connection is closed at once and the ones under way go on.
func TestEgressConnectionsAreCapped(t *testing.T) {
	e := &Engine{}
	slots := make(chan struct{}, 1)
	slots <- struct{}{}
	host, guest := net.Pipe()
	defer guest.Close()
	e.goEgress(context.Background(), "prod", host, true, slots)
	_ = guest.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := guest.Read(make([]byte, 1)); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("a connection past the limit was kept: %v", err)
	}
	if len(slots) != 1 {
		t.Fatalf("%d slots in use, want 1", len(slots))
	}
}
