//go:build windows && vmtest && fakes

package host_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/apps/windows/fakeperson"
	"github.com/dlebee/credential-vault/apps/windows/host"
	"github.com/dlebee/credential-vault/apps/windows/install"
	"github.com/dlebee/credential-vault/apps/windows/keys/ctap"
	"github.com/dlebee/credential-vault/apps/windows/keys/simtest"
	"github.com/dlebee/credential-vault/apps/windows/link"
	"github.com/dlebee/credential-vault/apps/windows/plugins/pack"
	"github.com/dlebee/credential-vault/apps/windows/whp"
	"github.com/dlebee/credential-vault/core/appsock"
)

// The whole app with nobody at the PC: the broker, a person's process, a VM
// process for every vault, the simulator's keys, and this test as the window.

func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case host.PersonArg:
			os.Exit(host.Person())
		case whp.HostArg:
			os.Exit(whp.Host())
		case whp.BoxArg:
			os.Exit(whp.BoxHost())
		}
	}
	os.Exit(m.Run())
}

// page is the window and the page in it.
type page struct {
	t      *testing.T
	w      *host.Window
	mu     sync.Mutex
	next   int
	wait   map[string]chan reply
	events chan string
}

type reply struct {
	ID     string          `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  string          `json:"error"`
	Event  string          `json:"event"`
}

func (p *page) message(b []byte) {
	var r reply
	if err := json.Unmarshal(b, &r); err != nil {
		p.t.Errorf("message: %v", err)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if c := p.wait[r.ID]; c != nil {
		delete(p.wait, r.ID)
		c <- r
	} else if r.Event != "" {
		select {
		case p.events <- r.Event:
		default:
		}
	}
}

// patience is longer in a VM on a slow network.
var patience = map[bool]time.Duration{false: 30 * time.Second, true: 150 * time.Second}[installed]

func (p *page) try(cmd string, args any) (json.RawMessage, error) {
	p.t.Helper()
	p.mu.Lock()
	p.next++
	id := "t" + strconv.Itoa(p.next)
	c := make(chan reply, 1)
	p.wait[id] = c
	p.mu.Unlock()
	if args == nil {
		args = map[string]any{}
	}
	b, _ := json.Marshal(map[string]any{"id": id, "cmd": cmd, "args": args})
	if err := p.w.Page(b); err != nil {
		p.t.Fatal(err)
	}
	select {
	case r := <-c:
		if !r.OK {
			return nil, errors.New(r.Error)
		}
		return r.Result, nil
	case <-time.After(patience):
		p.t.Fatalf("%s: no answer", cmd)
		return nil, nil
	}
}

func (p *page) do(cmd string, args any) json.RawMessage {
	p.t.Helper()
	t0 := time.Now()
	out, err := p.try(cmd, args)
	if err != nil {
		p.t.Fatalf("%s: %v", cmd, err)
	}
	if d := time.Since(t0); d > time.Second {
		p.t.Logf("%s took %v", cmd, d.Round(10*time.Millisecond))
	}
	return out
}

type world struct {
	t      *testing.T
	sim    *simtest.Bench
	who    *fakeperson.Person
	data   string
	home   string
	pipe   string
	exe    string
	stop   context.CancelFunc
	ended  chan error
	linger time.Duration
	check  func(net.Conn) error
	azPath func(context.Context) error
	// browser is the window of the throwaway browser
	browser func(string, io.ReadWriteCloser) error
}

// installed says to test the service installed on this PC instead of one made
// by the test. This program then has to be the installed window program, and
// makes and removes nothing but vaults (installed_test.go).
var installed = os.Getenv("CV_TEST_INSTALLED") != ""

func images(t *testing.T) string {
	dir, err := filepath.Abs("../images/out")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "vmlinux")); err != nil {
		t.Skip("no VM images: go run ./apps/windows/images")
	}
	return dir
}

func newWorld(t *testing.T, plugins ...string) *world {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return newWorldFor(t, exe, plugins...)
}

// newWorldFor is a service that talks to the window program exe.
func newWorldFor(t *testing.T, exe string, plugins ...string) *world {
	t.Helper()
	if err := whp.Available(); err != nil {
		t.Skip(err)
	}
	who := &fakeperson.Person{Secret: "a-token", PINs: map[string]string{"Security key": "1234", "Security key 2": "5678"}}
	if installed {
		l := install.Default()
		if err := l.Start(); err != nil {
			t.Fatal(err)
		}
		home, err := os.UserHomeDir()
		if err != nil {
			t.Fatal(err)
		}
		return &world{t: t, sim: simtest.Start(t), who: who, data: l.Data, home: home, exe: exe, pipe: l.Pipe, check: link.FromService(l.Service)}
	}
	img := images(t)
	data, err := os.MkdirTemp("", "cvh") // socket paths have a short limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(data) })
	w := &world{t: t, sim: simtest.Start(t), data: data, home: t.TempDir(), exe: exe, linger: 2 * time.Second, who: who}
	dist := filepath.Join(t.TempDir(), "plugins")
	for _, id := range plugins {
		if err := pack.Build(filepath.Join("..", "..", "..", "plugins", id), filepath.Join(dist, id)); err != nil {
			t.Fatal(err)
		}
	}
	w.pipe = fmt.Sprintf(`\\.\pipe\cv-e2e-%d-%d`, os.Getpid(), time.Now().UnixNano())
	ctx, stop := context.WithCancel(context.Background())
	w.stop, w.ended = stop, make(chan error, 1)
	b := &host.Broker{Pipe: w.pipe, Data: data, Log: testLog{t}, Config: host.Config{
		App: exe, Images: img, Plugins: dist, Version: "dev", Linger: w.linger, Home: w.home,
		Helper: filepath.Join(data, "cv.exe"),
	}}
	ready := make(chan struct{})
	go func() { w.ended <- b.Run(ctx, func() { close(ready) }) }()
	select {
	case <-ready:
	case err := <-w.ended:
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stop()
		select {
		case <-w.ended:
		case <-time.After(20 * time.Second):
			t.Error("the service did not stop")
		}
	})
	return w
}

type testLog struct{ t *testing.T }

func (l testLog) Write(b []byte) (int, error) {
	fmt.Fprintf(os.Stderr, "service: %s", b)
	return len(b), nil
}

func (w *world) open() *page {
	w.t.Helper()
	p := &page{t: w.t, wait: map[string]chan reply{}, events: make(chan string, 1000)}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	var err error
	p.w, err = host.Open(ctx, w.pipe, w.check, host.Desktop{Keys: &ctap.Desk{Dir: w.sim.Dir}, Prompts: w.who, AzPath: w.azPath, Browser: w.browser, Message: p.message})
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(p.w.Close)
	return p
}

func (p *page) state(vault string) string {
	p.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := p.w.State(ctx)
	if err != nil {
		p.t.Fatal(err)
	}
	for _, v := range s.Vaults {
		if v.Name == vault {
			return v.State
		}
	}
	return "none"
}

func (p *page) root() string {
	s, err := p.w.State(context.Background())
	if err != nil {
		p.t.Fatal(err)
	}
	return s.Root
}

// setUp is first-run setup with key A and B as its backup.
func (w *world) setUp(p *page) {
	w.t.Helper()
	p.do("setup.recovery", nil)
	p.do("setup.finish", map[string]any{"method": "fido2", "deferred": true})
	w.sim.Plug("b", true)
	p.do("unlock.add", map[string]any{"kind": "fido2", "afterSetup": true})
	p.do("setup.commit", nil)
	w.sim.Plug("b", false)
}

func (p *page) install(vault, id string) {
	p.t.Helper()
	var plan struct {
		PlanID string `json:"planId"`
	}
	raw := p.do("plugin.plan", map[string]any{"vault": vault, "owner": "dlebee", "repo": "credential-vault", "path": "plugins/" + id})
	if json.Unmarshal(raw, &plan); plan.PlanID == "" {
		p.t.Fatalf("plan: %s", raw)
	}
	p.do("plugin.install", map[string]any{"planId": plan.PlanID})
}

// vmProcesses counts the processes the service started.
func vmProcesses(t *testing.T) int {
	me, _ := os.Executable() // copies with other names can test at the same time
	script := "@(Get-CimInstance Win32_Process | Where-Object { $_.Name -eq '" + filepath.Base(me) + "' -and $_.CommandLine -match ' (vm-host|person)$' }).Count"
	if installed { // Windows does not show their command lines; one is the service itself
		script = "@(Get-Process cv-service).Count - 1"
	}
	out, err := exec.Command("powershell", "-NoProfile", "-Command", script).Output()
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return n
}

func TestWholeApp(t *testing.T) {
	w := newWorld(t, "hello")
	p := w.open()
	if _, err := p.try("vault.create", map[string]any{"name": "prod", "unlockFor": "1h", "memoryMB": 512, "cpus": 1}); err == nil {
		t.Fatal("made a vault before setup")
	}
	w.setUp(p)
	p.do("vault.create", map[string]any{"name": "prod", "unlockFor": "1h", "memoryMB": 512, "cpus": 1})
	p.do("vault.create", map[string]any{"name": "dev", "unlockFor": "1h", "memoryMB": 512, "cpus": 1})
	p.do("vault.unlock", map[string]any{"vault": "prod"})
	p.do("vault.unlock", map[string]any{"vault": "dev"})
	if p.state("prod") != "open" || p.state("dev") != "open" {
		t.Fatal("two vaults were not open at once")
	}
	if !w.who.Asked("prod") {
		t.Fatalf("the person was not told what they approved: %q", w.who.Reasons())
	}

	// A plugin, its daemon in the VM, and a TLS channel out of it.
	p.install("prod", "hello")
	view := func() string {
		return string(p.do("plugin.view", map[string]any{"vault": "prod", "plugin": "hello"}))
	}
	curl := regexp.MustCompile(`curl --cacert (\S+) --cert (\S+) --key (\S+) (https://\S+?)/?(\\n|")`)
	var m []string
	for end := time.Now().Add(10 * time.Second); m == nil; time.Sleep(100 * time.Millisecond) {
		if m = curl.FindStringSubmatch(strings.ReplaceAll(view(), `\\`, `\`)); time.Now().After(end) {
			t.Fatalf("hello shows no address: %s", view())
		}
	}
	if err := fetch(m[1], m[2], m[3], m[4]); err != nil {
		t.Fatalf("hellod through its channel: %v", err)
	}
	p.do("plugin.event", map[string]any{"vault": "prod", "plugin": "hello", "event": map[string]any{"kind": "click", "id": "ask-secret"}})
	if !w.who.Asked("Hello needs a token") {
		t.Fatal("the secret window was not shown")
	}

	// cv's socket.
	c, err := appsock.Dial(filepath.Join(p.root(), "run", "app.sock"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := c.Status(context.Background())
	if err != nil || len(st.Vaults) != 2 {
		t.Fatalf("status %+v, %v", st, err)
	}

	// Lock, and open again with the backup key alone.
	p.do("vault.lock", map[string]any{"vault": "prod"})
	if err := fetch(m[1], m[2], m[3], m[4]); err == nil {
		t.Fatal("a locked vault still answers")
	}
	w.sim.Plug("a", false)
	if _, err := p.try("vault.unlock", map[string]any{"vault": "prod"}); err == nil {
		t.Fatal("opened with no key")
	}
	w.sim.Plug("b", true)
	p.do("vault.unlock", map[string]any{"vault": "prod"})
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if m = curl.FindStringSubmatch(strings.ReplaceAll(view(), `\\`, `\`)); m != nil && fetch(m[1], m[2], m[3], m[4]) == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("hello did not come back: %s", view())
		}
	}

	// The window dies and comes back: vaults stay open for the new one.
	p.w.Close()
	p = w.open()
	if p.state("prod") != "open" {
		t.Fatal("prod locked although the window came back at once")
	}
	if err := p.w.Quit(context.Background()); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(15 * time.Second); vmProcesses(t) != 0; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("processes left after quitting")
		}
	}
	// A new start finds everything, locked.
	p = w.open()
	if p.state("prod") != "locked" || p.state("dev") != "locked" {
		t.Fatalf("after a restart: %s, %s", p.state("prod"), p.state("dev"))
	}
	p.do("vault.unlock", map[string]any{"vault": "prod"})
}

func fetch(ca, cert, key, url string) error {
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return err
	}
	pem, err := os.ReadFile(ca)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	c := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{pair}}}}
	r, err := c.Get(url)
	if err != nil {
		return err
	}
	defer r.Body.Close()
	_, err = io.Copy(io.Discard, r.Body)
	return err
}
