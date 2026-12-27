package appsock

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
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

func countOf(t *testing.T, s *Server) (pending, served int) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending), len(s.served)
}

func waitCounts(t *testing.T, s *Server, pending, served int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		p, sv := countOf(t, s)
		if p == pending && sv == served {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d pending and %d served connections, want %d and %d", p, sv, pending, served)
		}
		time.Sleep(time.Millisecond)
	}
}

// Connections that have not shown who they are have their own, smaller
// number of places. A program that opens many and says nothing takes none
// from a paired session, and does not keep new connections out either:
// the one that has waited longest makes room.
func TestSilentConnectionsTakeNoPlaceFromPairedOnes(t *testing.T) {
	oldP, oldC := maxPending, maxConns
	maxPending, maxConns = 3, 2
	t.Cleanup(func() { maxPending, maxConns = oldP, oldC })
	path, s := listenFake(t, &fakeHandler{token: "cvp_right", status: Status{Version: "cap"}})
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	// A paired session is open.
	paired, err := c.MCP(context.Background(), "cvp_right")
	if err != nil {
		t.Fatal(err)
	}
	defer paired.Close()
	waitCounts(t, s, 0, 1)

	// Far more silent connections than there are places of either kind.
	var held []net.Conn
	for i := 0; i < 20; i++ {
		conn, err := net.DialTimeout("unix", path, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		held = append(held, conn)
	}
	waitCounts(t, s, maxPending, 1)
	// The first ones were closed to make room: nothing was answered.
	_ = held[0].SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := held[0].Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("the connection that waited longest was not closed: %d %v", n, err)
	}

	// The paired session still works, a status request is answered, and
	// another paired session gets a place.
	br := bufio.NewReader(paired)
	if _, err := io.WriteString(paired, "ping\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := br.ReadString('\n'); err != nil || line != "ping\n" {
		t.Fatalf("paired session: %q %v", line, err)
	}
	if st, err := c.Status(context.Background()); err != nil || st.Version != "cap" {
		t.Fatalf("status beside silent connections: %+v %v", st, err)
	}
	second, err := c.MCP(context.Background(), "cvp_right")
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if _, err := io.WriteString(second, "ping\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(second).ReadString('\n'); err != nil || line != "ping\n" {
		t.Fatalf("second paired session: %q %v", line, err)
	}
	if _, served := countOf(t, s); served != 2 {
		t.Fatalf("%d served connections, want 2", served)
	}

	// The served places have their own limit: one more paired session is
	// closed, and the two that are open stay.
	third, err := c.MCP(context.Background(), "cvp_right")
	if err == nil {
		_ = third.(net.Conn).SetReadDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(third, "ping\n")
		if line, rerr := bufio.NewReader(third).ReadString('\n'); rerr == nil {
			t.Fatalf("a session over the limit was served: %q", line)
		}
		third.Close()
	}
	if _, err := io.WriteString(paired, "pong\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := br.ReadString('\n'); err != nil || line != "pong\n" {
		t.Fatalf("paired session after the limit was reached: %q %v", line, err)
	}
}

// reading is a handler that accepts no pairing code and reads whatever an
// mcp connection sends for as long as it can, like the server's refusal.
type reading struct {
	fakeHandler
	ended chan time.Duration
}

func (r *reading) MCP(_ context.Context, _ string, stream io.ReadWriteCloser) error {
	start := time.Now()
	buf := make([]byte, 64)
	for {
		if _, err := stream.Read(buf); err != nil {
			r.ended <- time.Since(start)
			return nil
		}
	}
}

// An mcp connection whose pairing code was not accepted gets a few seconds
// in all, not the idle time of a paired session: sending a byte now and
// then does not keep it open.
func TestUnpairedMCPConnectionHasLittleTime(t *testing.T) {
	old := unpairedWait
	unpairedWait = 300 * time.Millisecond
	t.Cleanup(func() { unpairedWait = old })
	h := &reading{ended: make(chan time.Duration, 1)}
	path, s := listenFake(t, h)
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := c.MCP(context.Background(), "wrong")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
				if _, err := stream.Write([]byte("x")); err != nil {
					return
				}
			}
		}
	}()
	select {
	case took := <-h.ended:
		if took > 3*time.Second {
			t.Fatalf("the connection was read for %s", took)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a connection without a pairing code was kept open by sending a byte now and then")
	}
	waitConns(t, s, 0)
}

// asking is a handler whose Shell asks someone: it holds until answer
// says how the approval ended.
type asking struct {
	fakeHandler
	mu     sync.Mutex
	asked  int
	answer chan error
}

func (a *asking) Shell(ctx context.Context, vault string, cols, rows int) (func(io.ReadWriter) error, error) {
	if vault == "locked" {
		return nil, errors.New("vault locked is locked")
	}
	a.mu.Lock()
	a.asked++
	a.mu.Unlock()
	if err := <-a.answer; err != nil {
		return nil, err
	}
	return a.fakeHandler.Shell(ctx, vault, cols, rows)
}

func (a *asking) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.asked
}

// Any program of this user can ask for a shell, so the socket asks for one
// at a time, and after a few requests in a row that were not approved it
// asks for none for a while.
func TestShellRequestsAreOneAtATimeAndPaused(t *testing.T) {
	h := &asking{answer: make(chan error)}
	path, _ := listenFake(t, h)
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	shell := func() error {
		stream, err := c.Shell(context.Background(), "prod", 80, 24)
		if err == nil {
			_, _ = io.ReadAll(stream)
			stream.Close()
		}
		return err
	}
	waitAsked := func(n int) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); h.count() != n; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%d prompts, want %d", h.count(), n)
			}
		}
	}

	// While one prompt is up, another request is turned away unasked.
	first := make(chan error, 1)
	go func() { first <- shell() }()
	waitAsked(1)
	if err := shell(); err == nil || !strings.Contains(err.Error(), "waiting for approval") {
		t.Fatalf("second request while a prompt is up: %v", err)
	}
	if h.count() != 1 {
		t.Fatal("two prompts at once")
	}
	h.answer <- nil
	if err := <-first; err != nil {
		t.Fatal(err)
	}

	// A refusal before any prompt (the vault is locked) is not counted.
	for i := 0; i < shellRefusals+2; i++ {
		if err := shell2(c, "locked"); err == nil || !strings.Contains(err.Error(), "is locked") {
			t.Fatalf("locked vault: %v", err)
		}
	}
	// An approval between refusals starts the count over.
	refuse := func() {
		t.Helper()
		done := make(chan error, 1)
		before := h.count()
		go func() { done <- shell() }()
		waitAsked(before + 1)
		h.answer <- ErrNotApproved
		if err := <-done; err == nil || !strings.Contains(err.Error(), "not approved") {
			t.Fatalf("refused shell: %v", err)
		}
	}
	refuse()
	refuse()
	done := make(chan error, 1)
	go func() { done <- shell() }()
	waitAsked(4)
	h.answer <- nil
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	for i := 0; i < shellRefusals; i++ {
		refuse()
	}
	asked := h.count()
	for i := 0; i < 5; i++ {
		if err := shell(); err == nil || !strings.Contains(err.Error(), "paused until") {
			t.Fatalf("after %d refusals in a row: %v", shellRefusals, err)
		}
	}
	if h.count() != asked {
		t.Fatal("a prompt was shown while shell requests are paused")
	}
}

func shell2(c *Client, vault string) error {
	stream, err := c.Shell(context.Background(), vault, 80, 24)
	if err == nil {
		stream.Close()
	}
	return err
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
