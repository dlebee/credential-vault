package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"

	"github.com/dlebee/credential-vault/src/core/audit"
	"github.com/dlebee/credential-vault/src/core/keystore/fake"
	"github.com/dlebee/credential-vault/src/core/runner"
	"github.com/dlebee/credential-vault/src/core/vault"
	"strings"
	"sync"
	"time"
)

// session drives the engine like the app does, one request at a time.
type session struct {
	t      *testing.T
	in     *io.PipeWriter
	out    *bufio.Scanner
	id     int
	runner *fakeRunner
	lines  []string
}

func start(t *testing.T) (*session, *fake.Store) {
	t.Setenv("CV_HOME", shortDir(t)) // short: the engine listens on unix sockets in it
	fs := &fake.Store{}
	vault.Use(fs)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	testAllowRun = true
	refreshIdentityOnUnlock = false // keep the commands tests count to their own
	fr := &fakeRunner{}
	goEngine(t, inR, inW, outR, outW, fr.start)
	return &session{t: t, in: inW, out: bufio.NewScanner(outR), runner: fr}, fs
}

// fakeRunner stands in for the VM: it records keys and echoes commands.
type fakeRunner struct {
	mu      sync.Mutex
	started int
	stopped int
	keys    [][]byte
	// script, when set, answers commands; ok=false falls back to the echo.
	script func(argv []string) (lines []string, code int, ok bool)
	ran    [][]string
	// admin answers admin ops (default: "tools" is empty, anything else a key).
	admin func(op string) (string, error)
	// stream answers AdminStream; it gets the whole body.
	stream  func(op string, body []byte) (string, error)
	allowed [][]string // every SetAllow, in order
	// rts stands in for the vault's runtimes: runtime-install adds, runtime-remove takes away.
	rts      map[string]installedRuntime
	rtEvents []string // "install <name>" / "remove <name>", in order
}

type fakeVault struct{ r *fakeRunner }

func (r *fakeRunner) start(spec runner.Spec, key []byte) (runner.Vault, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.started++
	r.keys = append(r.keys, append([]byte{}, key...))
	return fakeVault{r}, nil
}

func (f fakeVault) Run(argv []string, _ time.Duration, onLine func(string)) (int, error) {
	f.r.mu.Lock()
	f.r.ran = append(f.r.ran, argv)
	script := f.r.script
	f.r.mu.Unlock()
	if script != nil {
		if lines, code, ok := script(argv); ok {
			for _, l := range lines {
				onLine(l)
			}
			return code, nil
		}
	}
	onLine("ran: " + strings.Join(argv, " "))
	onLine("second line")
	return 0, nil
}

// Shell echoes what it gets, standing in for bash.
func (f fakeVault) Shell() (io.ReadWriteCloser, error) {
	a, b := net.Pipe()
	go func() { io.Copy(b, b); b.Close() }()
	return a, nil
}

func (f fakeVault) Kube() (net.Conn, error) { return nil, errors.New("fake: no kube") }

func (f fakeVault) SetAllow(h []string) {
	f.r.mu.Lock()
	f.r.allowed = append(f.r.allowed, append([]string{}, h...))
	f.r.mu.Unlock()
}

func (f fakeVault) AdminStream(op string, body io.Reader, _ time.Duration) (string, error) {
	b, err := io.ReadAll(body)
	if err != nil {
		return "", err
	}
	if op == "runtime-install" {
		line, _, _ := strings.Cut(string(b), "\n")
		var h struct {
			Name    string   `json:"name"`
			Version string   `json:"version"`
			Deps    []string `json:"deps"`
		}
		json.Unmarshal([]byte(line), &h)
		f.r.mu.Lock()
		defer f.r.mu.Unlock()
		if f.r.rts == nil {
			f.r.rts = map[string]installedRuntime{}
		}
		for _, d := range h.Deps {
			if _, ok := f.r.rts[d]; !ok {
				return "error runtime " + h.Name + " needs runtime " + d + " first\n", nil
			}
		}
		f.r.rts[h.Name] = installedRuntime{Version: h.Version, Deps: h.Deps}
		f.r.rtEvents = append(f.r.rtEvents, "install "+h.Name)
		return "ok runtime " + h.Name + "\n", nil
	}
	f.r.mu.Lock()
	st := f.r.stream
	f.r.mu.Unlock()
	if st == nil {
		return "error no installer in this fake\n", nil
	}
	return st(op, b)
}

func (f fakeVault) GitHTTP() (net.Conn, error) { return nil, errors.New("fake: no git proxy") }

// Exec serves the vault's exec service with fakeExec (stream_test.go).
func (f fakeVault) Exec() (net.Conn, error) {
	a, b := net.Pipe()
	go fakeExec(b)
	return a, nil
}

func (f fakeVault) SSHAgent() (net.Conn, error) { return nil, errors.New("fake: no agent") }

func (f fakeVault) Admin(op string) (string, error) {
	f.r.mu.Lock()
	ad := f.r.admin
	if op == "runtimes" {
		b, _ := json.Marshal(f.r.rts)
		f.r.mu.Unlock()
		if f.r.rts == nil {
			return "{}\n", nil
		}
		return string(b) + "\n", nil
	}
	if n, ok := strings.CutPrefix(op, "runtime-remove\n"); ok {
		defer f.r.mu.Unlock()
		for m, r := range f.r.rts {
			for _, d := range r.Deps {
				if d == n {
					return "error runtime " + n + " is in use by runtime " + m + "\n", nil
				}
			}
		}
		delete(f.r.rts, n)
		f.r.rtEvents = append(f.r.rtEvents, "remove "+n)
		return "ok removed " + n + "\n", nil
	}
	f.r.mu.Unlock()
	if ad != nil {
		return ad(op)
	}
	switch {
	case op == "tools":
		return "{}\n", nil
	case strings.HasPrefix(op, "git-https\n"):
		return "ok\n", nil
	}
	return "ssh-ed25519 AAAAfake vault:test\n", nil
}

func (f fakeVault) Acquire() (func(), bool) { return func() {}, true }

func (f fakeVault) Stop() { f.r.mu.Lock(); f.r.stopped++; f.r.mu.Unlock() }

func (s *session) do(req request) response {
	s.t.Helper()
	s.id++
	req.ID = s.id
	b, _ := json.Marshal(req)
	s.in.Write(append(b, '\n'))
	s.lines = nil
	for {
		if !s.out.Scan() {
			s.t.Fatal("engine closed")
		}
		var res response
		json.Unmarshal(s.out.Bytes(), &res)
		if res.ID == 0 && res.Event != "" {
			continue // pushed to the app (MCP banner, refresh), not an answer
		}
		if res.ID != s.id {
			s.t.Fatalf("response id %d, want %d", res.ID, s.id)
		}
		if res.Event == "line" {
			s.lines = append(s.lines, res.Line)
			continue
		}
		return res
	}
}

func TestEngineOnboardingAndVaults(t *testing.T) {
	s, fs := start(t)

	if r := s.do(request{Op: "status"}); !r.OK || r.Initialized {
		t.Fatalf("fresh status: %+v", r)
	}

	// Wrong backup word: nothing saved, new phrase next time.
	r := s.do(request{Op: "init-begin"})
	if !r.OK || len(r.Words) != 12 || len(r.Check) != 2 {
		t.Fatalf("init-begin: %+v", r)
	}
	first := r.Words
	if r := s.do(request{Op: "init-confirm", Answers: []string{"zoo", "zoo"}}); r.OK {
		t.Fatal("wrong words accepted")
	}
	if r := s.do(request{Op: "status"}); r.Initialized {
		t.Fatal("initialized after a failed check")
	}

	r = s.do(request{Op: "init-begin"})
	if r.Words[0] == first[0] && r.Words[1] == first[1] && r.Words[2] == first[2] {
		t.Fatal("same phrase offered again after a failed check")
	}
	phrase := r.Words
	ans := []string{phrase[r.Check[0]-1], phrase[r.Check[1]-1]}
	if r := s.do(request{Op: "init-confirm", Answers: ans}); !r.OK {
		t.Fatalf("right words refused: %+v", r)
	}

	if r := s.do(request{Op: "create", Vault: "dev", Providers: []string{"azure-cli", "kube-context"}}); !r.OK {
		t.Fatalf("create: %+v", r)
	}
	if r := s.do(request{Op: "unlock", Vault: "dev", Minutes: 5}); !r.OK || r.Until.IsZero() {
		t.Fatalf("unlock: %+v", r)
	}
	if r := s.do(request{Op: "status"}); len(r.Vaults) != 1 || !r.Vaults[0].Open || r.Vaults[0].Window != 10 {
		t.Fatalf("status after unlock: %+v", r)
	}
	if s.runner.started != 1 || len(s.runner.keys[0]) != 32 {
		t.Fatalf("unlock didn't boot the vault with its key: %+v", s.runner)
	}
	if r := s.do(request{Op: "status"}); !r.Vaults[0].Running {
		t.Fatal("status doesn't show the vault running")
	}
	if r := s.do(request{Op: "unlock", Vault: "dev", Minutes: 5}); !r.OK || s.runner.started != 1 {
		t.Fatalf("second unlock should extend, not reboot: %+v %d", r, s.runner.started)
	}
	if r := s.do(request{Op: "azure-account", Vault: "dev"}); !r.OK || len(s.lines) != 2 || s.lines[0] != "ran: az account show -o json" {
		t.Fatalf("run streamed lines: %+v %v", r, s.lines)
	}
	if r := s.do(request{Op: "run", Vault: "dev", Argv: []string{"az", "account", "get-access-token", "-o", "tsv"}}); r.Kind != "refused" {
		t.Fatalf("token command not refused: %+v", r)
	}
	if r := s.do(request{Op: "lock", Vault: "dev"}); !r.OK {
		t.Fatal("lock")
	}
	if s.runner.stopped != 1 {
		t.Fatal("lock didn't power the vault off")
	}
	if r := s.do(request{Op: "azure-login", Vault: "dev"}); r.Kind != "locked" {
		t.Fatalf("command ran in a locked vault: %+v", r)
	}

	fs.Deny = true
	if r := s.do(request{Op: "unlock", Vault: "dev"}); r.OK || r.Kind != "denied" {
		t.Fatalf("cancel: %+v", r)
	}
	fs.Deny = false
	fs.Invalidate()
	if r := s.do(request{Op: "unlock", Vault: "dev"}); r.Kind != "invalidated" {
		t.Fatalf("after fingerprint change: %+v", r)
	}
	if r := s.do(request{Op: "recover", Phrase: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"}); r.Kind != "wrong-phrase" {
		t.Fatalf("other phrase: %+v", r)
	}
	full := ""
	for _, w := range phrase {
		full += w + " "
	}
	if r := s.do(request{Op: "recover", Phrase: full}); !r.OK || len(r.Recovered) != 1 {
		t.Fatalf("recover: %+v", r)
	}
	if r := s.do(request{Op: "unlock", Vault: "dev"}); !r.OK {
		t.Fatalf("unlock after recover: %+v", r)
	}
	if r := s.do(request{Op: "destroy", Vault: "dev"}); !r.OK {
		t.Fatal("destroy")
	}
	if r := s.do(request{Op: "create", Vault: "prod"}); !r.OK {
		t.Fatal("create prod")
	}
	if r := s.do(request{Op: "reset"}); !r.OK {
		t.Fatalf("reset: %+v", r)
	}
	if r := s.do(request{Op: "status"}); r.Initialized || len(r.Vaults) != 0 {
		t.Fatalf("after reset: %+v", r)
	}
	r = s.do(request{Op: "audit"})
	if !r.OK || len(r.Audit) < 10 {
		t.Fatalf("audit: ok=%v entries=%d err=%s", r.OK, len(r.Audit), r.Error)
	}
}

func TestRunOpDisabledOutsideTests(t *testing.T) {
	s, _ := start(t)
	testAllowRun = false
	defer func() { testAllowRun = true }()
	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})
	s.do(request{Op: "create", Vault: "dev"})
	s.do(request{Op: "unlock", Vault: "dev"})
	if r := s.do(request{Op: "run", Vault: "dev", Argv: []string{"cat", "/root/.config/gh/hosts.yml"}}); r.Kind != "refused" {
		t.Fatalf("generic run allowed: %+v", r)
	}
}

// goEngine runs an engine for a test and stops it before the test's temp
// home goes: no engine goroutine may outlive its test or its CV_HOME (one
// that did replaced the real app's ~/.cv/run/engine.sock on 2026-12-18).
func goEngine(t *testing.T, inR *io.PipeReader, inW *io.PipeWriter, outR *io.PipeReader, outW *io.PipeWriter, start runner.Starter) {
	done := make(chan struct{})
	go func() {
		runEngine(inR, outW, audit.Log{Path: filepath.Join(vault.Home(), "audit.log")}, start)
		close(done)
	}()
	t.Cleanup(func() {
		inW.Close()
		go io.Copy(io.Discard, outR)
		select {
		case <-done:
		case <-time.After(30 * time.Second):
			t.Error("the engine did not stop")
		}
	})
}
