package toolcheck

import (
	"bufio"
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/ports/vm"
)

// pipeMachine is a machine whose guest side is the function serve.
type pipeMachine struct {
	vm.Machine
	serve func(net.Conn)
}

func (m pipeMachine) Dial(context.Context, uint32) (net.Conn, error) {
	host, guest := net.Pipe()
	go m.serve(guest)
	return host, nil
}

func TestRunReadsTheReply(t *testing.T) {
	m := pipeMachine{serve: func(c net.Conn) {
		defer c.Close()
		_, _ = bufio.NewReader(c).ReadString('\n')
		_, _ = c.Write([]byte(`{"code":0,"output":" v1.2.3\n"}` + "\n"))
	}}
	out, err := Run(context.Background(), m, "prod", []string{"tool", "--version"})
	if err != nil || out != "v1.2.3" {
		t.Fatalf("out %q err %v", out, err)
	}
}

// A vault that answers a check with an endless reply is read up to
// maxReply and no further.
func TestRunStopsReadingAnEndlessReply(t *testing.T) {
	var sent atomic.Int64
	m := pipeMachine{serve: func(c net.Conn) {
		defer c.Close()
		_, _ = bufio.NewReader(c).ReadString('\n')
		_, _ = c.Write([]byte(`{"code":0,"output":"`))
		chunk := []byte(strings.Repeat("a", 32<<10))
		for {
			n, err := c.Write(chunk)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	}}
	if _, err := Run(context.Background(), m, "prod", []string{"tool"}); err == nil {
		t.Fatal("an endless reply was accepted")
	}
	if n := sent.Load(); n > maxReply+64<<10 {
		t.Fatalf("read %d bytes of the reply, over the %d byte limit", n, maxReply)
	}
}

// A vault that never answers a check does not hold the caller past its
// context.
func TestRunEndsWithItsContext(t *testing.T) {
	m := pipeMachine{serve: func(c net.Conn) {
		_, _ = bufio.NewReader(c).ReadString('\n')
		time.Sleep(10 * time.Second)
		c.Close()
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := Run(ctx, m, "prod", []string{"tool"}); err == nil {
		t.Fatal("a check with no answer succeeded")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the check waited %s", d)
	}
}
