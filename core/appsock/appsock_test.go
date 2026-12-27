package appsock

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

type fakeHandler struct {
	mu        sync.Mutex
	token     string
	agentSock string
	agentErr  error
	status    Status
	statusErr error
	mcpErr    error
	gotToken  string
	gotKey    string
}

func (f *fakeHandler) MCP(ctx context.Context, token string, stream io.ReadWriteCloser) error {
	f.mu.Lock()
	f.gotToken = token
	want := f.token
	mcpErr := f.mcpErr
	f.mu.Unlock()
	if mcpErr != nil {
		return mcpErr
	}
	if want != "" && token != want {
		_, _ = io.WriteString(stream, `{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"not paired"}}`+"\n")
		return nil
	}
	// The token is this handler's to accept: it says so, as the app does.
	if a, ok := stream.(interface{ Admitted() }); ok {
		a.Admitted()
	}
	br := bufio.NewReader(stream)
	for {
		line, err := br.ReadBytes('\n')
		if len(line) > 0 {
			if _, werr := stream.Write(line); werr != nil {
				return werr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
}

func (f *fakeHandler) Shell(ctx context.Context, vault string, cols, rows int) (func(io.ReadWriter) error, error) {
	if vault == "locked" {
		return nil, errors.New("vault locked is locked")
	}
	return func(stream io.ReadWriter) error {
		_, err := fmt.Fprintf(stream, "shell %s %dx%d", vault, cols, rows)
		return err
	}, nil
}

func (f *fakeHandler) SSHAgentFor(ctx context.Context, publicKey string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gotKey = publicKey
	if f.agentErr != nil {
		return "", f.agentErr
	}
	return f.agentSock, nil
}

func (f *fakeHandler) Status(ctx context.Context) (Status, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.statusErr != nil {
		return Status{}, f.statusErr
	}
	return f.status, nil
}

func shortDir(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return privateTempDir(t)
	}
	dir, err := os.MkdirTemp("/tmp", "cvas")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func listenFake(t *testing.T, h Handler) (string, *Server) {
	t.Helper()
	dir := shortDir(t)
	run := filepath.Join(dir, "run")
	if err := os.Mkdir(run, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(run, "app.sock")
	s, err := Listen(path, h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return path, s
}

func TestListenPermissions(t *testing.T) {
	h := &fakeHandler{status: Status{Version: "test", Vaults: []Vault{{Name: "prod", State: "open"}}}}
	path, _ := listenFake(t, h)

	dirInfo, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %o", dirInfo.Mode().Perm())
	}
	sockInfo, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if sockInfo.Mode()&os.ModeSocket == 0 {
		t.Fatal("not a socket")
	}
	if runtime.GOOS != "windows" && sockInfo.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %o", sockInfo.Mode().Perm())
	}
}

func TestListenRefusesWritableDir(t *testing.T) {
	dir := shortDir(t)
	run := filepath.Join(dir, "run")
	if err := os.Mkdir(run, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(run, 0o777); err != nil {
		t.Fatal(err)
	}
	want := "writable"
	if runtime.GOOS == "windows" { // access lists, not modes: let Users write
		want = "open to"
		if out, err := exec.Command("icacls", run, "/grant", "*S-1-5-32-545:(M)").CombinedOutput(); err != nil {
			t.Fatalf("icacls: %v: %s", err, out)
		}
	}
	_, err := Listen(filepath.Join(run, "app.sock"), &fakeHandler{})
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v", err)
	}
}

func TestListenCreatesDir(t *testing.T) {
	dir := shortDir(t)
	path := filepath.Join(dir, "run", "app.sock")
	s, err := Listen(path, &fakeHandler{status: Status{Version: "v"}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	info, err := os.Lstat(filepath.Join(dir, "run"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatalf("created dir mode %o", info.Mode().Perm())
	}
}

func TestStaleSocketRemoved(t *testing.T) {
	dir := shortDir(t)
	run := filepath.Join(dir, "run")
	if err := os.Mkdir(run, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(run, "app.sock")
	leaveStaleSocket(t, path)

	s, err := Listen(path, &fakeHandler{status: Status{Version: "after-stale"}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != "after-stale" {
		t.Fatalf("status %+v", st)
	}
}

func TestLiveSocketNotRemoved(t *testing.T) {
	h := &fakeHandler{status: Status{Version: "live"}}
	path, _ := listenFake(t, h)
	_, err := Listen(path, &fakeHandler{})
	if err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("got %v", err)
	}
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != "live" {
		t.Fatalf("original server lost: %+v", st)
	}
}

func TestStatusAndSSHAgentFor(t *testing.T) {
	h := &fakeHandler{
		agentSock: filepath.Join(os.TempDir(), "vault-agent.sock"),
		status: Status{
			Version: "1.2.3",
			Vaults:  []Vault{{Name: "prod", State: "open"}, {Name: "dev", State: "locked"}},
		},
	}
	path, _ := listenFake(t, h)
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != "1.2.3" || len(st.Vaults) != 2 || st.Vaults[0].Name != "prod" {
		t.Fatalf("status %+v", st)
	}
	sock, err := c.SSHAgentFor(context.Background(), "ssh-ed25519 AAAATEST lab")
	if err != nil {
		t.Fatal(err)
	}
	if sock != h.agentSock {
		t.Fatalf("socket %q", sock)
	}
	h.mu.Lock()
	got := h.gotKey
	h.mu.Unlock()
	if got != "ssh-ed25519 AAAATEST lab" {
		t.Fatalf("public key %q", got)
	}
}

func TestSSHAgentForError(t *testing.T) {
	h := &fakeHandler{agentErr: errors.New("open the vault that holds this key")}
	path, _ := listenFake(t, h)
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.SSHAgentFor(context.Background(), "ssh-ed25519 AAAATEST lab")
	if err == nil || !strings.Contains(err.Error(), "open the vault that holds this key") {
		t.Fatalf("got %v", err)
	}
}

func TestMCPStream(t *testing.T) {
	h := &fakeHandler{token: "cvp_testtoken"}
	path, _ := listenFake(t, h)
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := c.MCP(context.Background(), "cvp_testtoken")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	msg := `{"jsonrpc":"2.0","id":1,"method":"initialize"}` + "\n"
	if _, err := io.WriteString(stream, msg); err != nil {
		t.Fatal(err)
	}
	if d, ok := stream.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = d.SetReadDeadline(time.Now().Add(2 * time.Second))
	}
	got, err := bufio.NewReader(stream).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if got != msg {
		t.Fatalf("echo %q", got)
	}
	h.mu.Lock()
	tok := h.gotToken
	h.mu.Unlock()
	if tok != "cvp_testtoken" {
		t.Fatalf("token %q", tok)
	}
}

func TestUnknownOpRefused(t *testing.T) {
	path, _ := listenFake(t, &fakeHandler{})
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, `{"op":"nope"}`+"\n"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(line), "unknown op") {
		t.Fatalf("reply %s", line)
	}
}

func TestOpenLineTooLong(t *testing.T) {
	path, _ := listenFake(t, &fakeHandler{status: Status{Version: "ok"}})
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	big := `{"op":"status","pad":"` + strings.Repeat("a", MaxOpenLine) + `"}` + "\n"
	_, _ = conn.Write([]byte(big))
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	_, err = conn.Read(buf)
	if err == nil {
		t.Fatal("expected the server to close an overlong open line")
	}

	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != "ok" {
		t.Fatalf("server died: %+v", st)
	}
}

func TestMalformedOpenRefused(t *testing.T) {
	path, _ := listenFake(t, &fakeHandler{})
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "not-json\n"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(line), "error") {
		t.Fatalf("reply %s", line)
	}
}

func TestClientTimeout(t *testing.T) {
	dir := shortDir(t)
	run := filepath.Join(dir, "run")
	if err := os.Mkdir(run, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(run, "app.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	defer os.Remove(path)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		time.Sleep(3 * time.Second)
	}()

	cl, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_, err = cl.Status(ctx)
	if err == nil {
		t.Fatal("expected timeout")
	}
}

func TestConcurrentConns(t *testing.T) {
	h := &fakeHandler{status: Status{Version: "c"}}
	path, _ := listenFake(t, h)
	var wg sync.WaitGroup
	errc := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := Dial(path)
			if err != nil {
				errc <- err
				return
			}
			st, err := c.Status(context.Background())
			if err != nil {
				errc <- err
				return
			}
			if st.Version != "c" {
				errc <- errors.New("bad version")
			}
		}()
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		t.Fatal(err)
	}
}

func TestPeerUIDRefused(t *testing.T) {
	path, _ := listenFake(t, &fakeHandler{status: Status{Version: "peer"}})
	setPeerUIDLookup(func(*net.UnixConn) (uint32, error) {
		return uint32(os.Geteuid()) + 1, nil
	})
	t.Cleanup(func() { setPeerUIDLookup(nil) })

	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// The server refuses before reading anything. When its close comes
	// first, the write fails (broken pipe); otherwise the read does. Either
	// way it must not answer.
	if _, err := io.WriteString(conn, `{"op":"status"}`+"\n"); err != nil {
		if !closedByPeer(err) {
			t.Fatal(err)
		}
	} else {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 16)
		n, err := conn.Read(buf)
		if err == nil || n > 0 {
			t.Fatalf("the server answered a connection from another uid: %q, %v", buf[:n], err)
		}
	}

	setPeerUIDLookup(nil)
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != "peer" {
		t.Fatalf("same-uid status %+v", st)
	}
}

func TestStatusFitsTwoHundredVaults(t *testing.T) {
	vaults := make([]Vault, 200)
	for i := range vaults {
		vaults[i] = Vault{Name: strings.Repeat("a", 60) + formatVault(i), State: "locked"}
	}
	h := &fakeHandler{status: Status{Version: "many", Vaults: vaults}}
	path, _ := listenFake(t, h)
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Vaults) != 200 {
		t.Fatalf("got %d vaults", len(st.Vaults))
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) <= MaxOpenLine {
		t.Fatalf("status reply is %d bytes; the test needs a payload over MaxOpenLine", len(raw))
	}
	if len(raw) > MaxStatusLine {
		t.Fatalf("status reply is %d bytes, over MaxStatusLine", len(raw))
	}
}

func formatVault(i int) string {
	return fmt.Sprintf("%03d", i)
}

func TestPeerUIDSelf(t *testing.T) {
	path, _ := listenFake(t, &fakeHandler{status: Status{Version: "peer"}})
	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	uc := conn.(*net.UnixConn)
	uid, err := peerUID(uc)
	if err != nil {
		t.Fatal(err)
	}
	if uid != uint32(os.Geteuid()) {
		t.Fatalf("uid %d want %d", uid, os.Geteuid())
	}
}

func leaveStaleSocket(t *testing.T, path string) {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); err != nil {
		t.Fatalf("stale socket missing: %v", err)
	}
}

// The shell op hands the connection to the app after an empty reply, and
// sends a refusal back as an error.
func TestShellOp(t *testing.T) {
	path, _ := listenFake(t, &fakeHandler{})
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := c.Shell(context.Background(), "prod", 100, 30)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(stream)
	stream.Close()
	if err != nil || string(got) != "shell prod 100x30" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := c.Shell(context.Background(), "locked", 80, 24); err == nil || !strings.Contains(err.Error(), "is locked") {
		t.Fatalf("refusal: %v", err)
	}
	for _, line := range []string{
		`{"op":"shell"}`,
		`{"op":"shell","vault":"prod","cols":0}`,
		`{"op":"shell","vault":"prod","token":"x"}`,
		`{"op":"status","vault":"prod"}`,
	} {
		if _, err := parseOpen([]byte(line)); err == nil {
			t.Fatalf("accepted %s", line)
		}
	}
}

// An answered connection leaves the server's list, or the list only grows.
func TestAnsweredConnectionIsForgotten(t *testing.T) {
	path, s := listenFake(t, &fakeHandler{status: Status{Version: "ok"}})
	c, err := Dial(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		s.mu.Lock()
		n := len(s.conns)
		s.mu.Unlock()
		if n == 0 {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%d connections kept", n)
		}
	}
}

// closedByPeer reports a write that failed because the other end closed.
func closedByPeer(err error) bool {
	return errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ECONNRESET) ||
		runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10054)) // WSAECONNRESET
}

// The refusal itself, in a fixed order: the server checks the peer, closes
// without reading or answering, and only then does the client write. The
// write fails because the server closed, and nothing is ever read.
func TestPeerUIDRefusedClosesWithoutAnswer(t *testing.T) {
	path, s := listenFake(t, &fakeHandler{status: Status{Version: "peer"}})
	checked := make(chan struct{}, 1)
	setPeerUIDLookup(func(*net.UnixConn) (uint32, error) {
		checked <- struct{}{}
		return uint32(os.Geteuid()) + 1, nil
	})
	t.Cleanup(func() { setPeerUIDLookup(nil) })
	conn, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	<-checked
	deadline := time.Now().Add(5 * time.Second)
	for {
		s.mu.Lock()
		n := len(s.conns)
		s.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the server kept the refused connection")
		}
		time.Sleep(time.Millisecond)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if n, err := conn.Read(buf); err == nil || n > 0 {
		t.Fatalf("read from a refused connection: %q, %v", buf[:n], err)
	}
	var werr error
	for i := 0; i < 20 && werr == nil; i++ {
		_, werr = io.WriteString(conn, `{"op":"status"}`+"\n")
	}
	if !closedByPeer(werr) {
		t.Fatalf("write after the refusal: %v, want broken pipe or reset", werr)
	}
}
