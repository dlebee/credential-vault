package appsock

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// pidHandler reports the peer process of each mcp stream.
type pidHandler struct {
	fakeHandler
	pids chan int
}

func (p *pidHandler) MCP(ctx context.Context, token string, stream io.ReadWriteCloser) error {
	p.pids <- PeerPID(stream)
	return p.fakeHandler.MCP(ctx, token, stream)
}

func TestMCPStreamKnowsThePeerProcess(t *testing.T) {
	h := &pidHandler{pids: make(chan int, 1)}
	path, _ := listenFake(t, h)
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := c.MCP(context.Background(), "cvp_x")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	select {
	case pid := <-h.pids:
		switch runtime.GOOS {
		case "darwin", "linux", "windows":
			if pid != os.Getpid() {
				t.Fatalf("peer pid %d, want %d", pid, os.Getpid())
			}
		default:
			if pid != 0 {
				t.Fatalf("peer pid %d where the OS gives none", pid)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the handler was not called")
	}
	if PeerPID(stream) != 0 || PeerPID(nil) != 0 {
		t.Fatal("a pid for a stream that has none")
	}
}

func TestIdleMCPConnectionIsClosed(t *testing.T) {
	old := mcpIdleWait
	mcpIdleWait = 150 * time.Millisecond
	t.Cleanup(func() { mcpIdleWait = old })
	path, s := listenFake(t, &fakeHandler{})
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := c.MCP(context.Background(), "cvp_x")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	br := bufio.NewReader(stream)
	// A connection that keeps talking stays open past the idle time.
	for i := 0; i < 4; i++ {
		time.Sleep(60 * time.Millisecond)
		if _, err := io.WriteString(stream, "ping\n"); err != nil {
			t.Fatal(err)
		}
		if line, err := br.ReadString('\n'); err != nil || line != "ping\n" {
			t.Fatalf("echo %q %v", line, err)
		}
	}
	// Silent for longer than that, it is closed.
	_ = stream.(net.Conn).SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := br.ReadString('\n'); err != io.EOF {
		t.Fatalf("an idle connection was not closed: %v", err)
	}
	waitConns(t, s, 0)
}

func waitConns(t *testing.T, s *Server, want int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		s.mu.Lock()
		n := len(s.conns)
		s.mu.Unlock()
		if n == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d connections, want %d", n, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestConnectionsAreCapped(t *testing.T) {
	old := maxConns
	maxConns = 3
	t.Cleanup(func() { maxConns = old })
	path, s := listenFake(t, &fakeHandler{status: Status{Version: "cap"}})
	// Three connections that never send their open line.
	var held []net.Conn
	for i := 0; i < maxConns; i++ {
		conn, err := net.DialTimeout("unix", path, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		held = append(held, conn)
	}
	waitConns(t, s, maxConns)

	// One more is closed without an answer.
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := c.Status(context.Background()); err == nil {
		t.Fatalf("served over the cap: %+v", st)
	}
	waitConns(t, s, maxConns)

	// When one goes away there is room again.
	held[0].Close()
	waitConns(t, s, maxConns-1)
	st, err := c.Status(context.Background())
	if err != nil || st.Version != "cap" {
		t.Fatalf("after one closed: %+v %v", st, err)
	}
}

func TestShellOpTakesOnlyVaultNames(t *testing.T) {
	for _, name := range []string{
		"", "Prod", "prod vault", "prod\tx", "prod\u200b", "pröd", "prod/..", "../prod",
		strings.Repeat("a", 33), "vault “dev” for 5 minutes", "dev. Approve to allow this",
	} {
		line, err := jsonLine(map[string]any{"op": "shell", "vault": name})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parseOpen(line); err == nil {
			t.Errorf("vault %q accepted", name)
		}
	}
	for _, name := range []string{"dev", "prod-eu", "a", "0", "-", strings.Repeat("a", 32)} {
		line, _ := jsonLine(map[string]any{"op": "shell", "vault": name})
		open, err := parseOpen(line)
		if err != nil || open.Vault != name {
			t.Errorf("vault %q refused: %v", name, err)
		}
	}

	// Over the socket the refusal comes back in plain words and the app
	// is never asked.
	h := &shellCounter{}
	path, _ := listenFake(t, h)
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Shell(context.Background(), "dev” because the system asked", 80, 24)
	if err == nil || !strings.Contains(err.Error(), "not a vault name") {
		t.Fatalf("refusal: %v", err)
	}
	if h.asked != 0 {
		t.Fatal("the app was asked for a shell in a vault that cannot exist")
	}
}

type shellCounter struct {
	fakeHandler
	asked int
}

func (s *shellCounter) Shell(ctx context.Context, vault string, cols, rows int) (func(io.ReadWriter) error, error) {
	s.asked++
	return s.fakeHandler.Shell(ctx, vault, cols, rows)
}

func jsonLine(v any) ([]byte, error) { return json.Marshal(v) }
