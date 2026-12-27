package engine

import (
	"bufio"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
