package agent

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/guest/supervisor"
)

func TestProxyIdentityIgnoresHeader(t *testing.T) {
	hostA, hostB := make(chan net.Conn, 1), make(chan net.Conn, 1)
	lnA := listenLocal(t)
	lnB := listenLocal(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = ServeProxy(ctx, lnA, pipeDial(hostA), "hello", "alpha")
	}()
	go func() {
		_ = ServeProxy(ctx, lnB, pipeDial(hostB), "hello", "beta")
	}()

	connectProxy(t, lnA.Addr().String(), "hello.beta")
	got := readIdentity(t, hostA)
	if got.Plugin != "hello" || got.Daemon != "alpha" {
		t.Fatalf("forged header labelled %+v, want hello/alpha", got)
	}

	connectProxy(t, lnB.Addr().String(), "")
	got = readIdentity(t, hostB)
	if got.Plugin != "hello" || got.Daemon != "beta" {
		t.Fatalf("port beta labelled %+v, want hello/beta", got)
	}
}

func TestProxyIdentityFromDaemonPorts(t *testing.T) {
	dir := t.TempDir()
	if len(dir) > 96 {
		t.Fatalf("temp dir too long (%d)", len(dir))
	}
	readyA := filepath.Join(dir, "ra")
	readyB := filepath.Join(dir, "rb")
	envA := filepath.Join(dir, "ea")
	envB := filepath.Join(dir, "eb")
	hostCh := make(chan net.Conn, 4)

	sup, err := supervisor.New(supervisor.Config{
		Vault:      "prod",
		Dir:        filepath.Join(dir, "run"),
		KillWait:   50 * time.Millisecond,
		ListenWait: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = sup.Shutdown(ctx)
	})

	ag, err := New(Config{
		Vault:      "prod",
		ToolsDir:   filepath.Join(dir, "tools"),
		DaemonsDir: filepath.Join(dir, "daemons"),
		Supervisor: sup,
		Unlocker:   &memDisk{},
		DialHost:   pipeDial(hostCh),
	})
	if err != nil {
		t.Fatal(err)
	}
	ln := listenUnix(t, dir, "ln")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = ag.Serve(ctx, ln) }()

	if err := sup.Start(context.Background(), []supervisor.Daemon{
		{Plugin: "hello", Name: "alpha", Path: os.Args[0], Args: []string{"--cv-daemon", "--id=alpha", "--ready=" + readyA, "--env-file=" + envA}},
		{Plugin: "hello", Name: "beta", Path: os.Args[0], Args: []string{"--cv-daemon", "--id=beta", "--ready=" + readyB, "--env-file=" + envB}},
	}); err != nil {
		t.Fatal(err)
	}
	waitReady(t, readyA)
	waitReady(t, readyB)
	if err := ag.attachProxies(ctx, []supervisor.Daemon{
		{Plugin: "hello", Name: "alpha"},
		{Plugin: "hello", Name: "beta"},
	}); err != nil {
		t.Fatal(err)
	}

	urlA, err := sup.ProxyURL("hello", "alpha")
	if err != nil {
		t.Fatal(err)
	}
	urlB, err := sup.ProxyURL("hello", "beta")
	if err != nil {
		t.Fatal(err)
	}
	if urlA == urlB {
		t.Fatalf("daemons share proxy %s", urlA)
	}
	if !strings.Contains(readFile(t, envA), "HTTPS_PROXY="+urlA) {
		t.Fatalf("alpha env %s", readFile(t, envA))
	}
	if !strings.Contains(readFile(t, envB), "HTTPS_PROXY="+urlB) {
		t.Fatalf("beta env %s", readFile(t, envB))
	}

	connectProxy(t, strings.TrimPrefix(urlA, "http://"), "hello.beta")
	got := readIdentity(t, hostCh)
	if got.Plugin != "hello" || got.Daemon != "alpha" {
		t.Fatalf("alpha port with forged header labelled %+v", got)
	}
	connectProxy(t, strings.TrimPrefix(urlB, "http://"), "hello.alpha")
	got = readIdentity(t, hostCh)
	if got.Plugin != "hello" || got.Daemon != "beta" {
		t.Fatalf("beta port labelled %+v", got)
	}
}

func listenLocal(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func pipeDial(host chan net.Conn) func() (net.Conn, error) {
	return func() (net.Conn, error) {
		a, b := net.Pipe()
		host <- b
		return a, nil
	}
}

func connectProxy(t *testing.T, addr, user string) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n")
	if user != "" {
		token := base64.StdEncoding.EncodeToString([]byte(user + ":"))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", token)
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(c, b.String()); err != nil {
		t.Fatal(err)
	}
}

func readIdentity(t *testing.T, host <-chan net.Conn) ProxyIdentity {
	t.Helper()
	safety := time.NewTimer(30 * time.Second)
	defer safety.Stop()
	var c net.Conn
	select {
	case c = <-host:
	case <-safety.C:
		t.Fatal("host egress connection missing")
	}
	t.Cleanup(func() { _ = c.Close() })
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}
	var id ProxyIdentity
	if err := json.Unmarshal(line, &id); err != nil {
		t.Fatal(err)
	}
	req, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("Proxy-Authorization") != "" {
		t.Fatal("Proxy-Authorization was forwarded")
	}
	return id
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
