package onepassword

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func script(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "op")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

// runInTerminal is one run in a session of its own, as for a pasted reference.
func runInTerminal(ctx context.Context, path string, args, env []string, max int) ([]byte, error) {
	s, err := startSession(ctx, env)
	if err != nil {
		return nil, err
	}
	defer s.close()
	return s.run(ctx, path, args, max)
}

// Each session has a terminal, one no other has at that time, and op is not
// its leader.
func TestEachSessionHasItsOwnTerminal(t *testing.T) {
	op := script(t, `t=$(ps -o tty= -p $$); s=$(ps -o sess=,pgid= -p $$); echo "$t $$ $s"; sleep 0.5`)
	type res struct {
		out string
		err error
	}
	ch := make(chan res, 2)
	for range 2 {
		go func() {
			b, err := runInTerminal(context.Background(), op, nil, opEnv(), valueMax)
			ch <- res{string(b), err}
		}()
	}
	a, b := <-ch, <-ch
	if a.err != nil || b.err != nil {
		t.Fatal(a.err, b.err)
	}
	ta, tb := strings.Fields(a.out), strings.Fields(b.out)
	if !strings.HasPrefix(ta[0], "tty") || !strings.HasPrefix(tb[0], "tty") || ta[0] == tb[0] {
		t.Fatalf("terminals %q and %q", ta[0], tb[0])
	}
	if own, err := exec.Command("ps", "-o", "tty=", "-p", strconv.Itoa(os.Getpid())).Output(); err != nil || strings.TrimSpace(string(own)) == ta[0] {
		t.Fatal("not a terminal of its own")
	}
	if g := ta[len(ta)-1]; g == ta[1] || g == tb[len(tb)-1] || g == strconv.Itoa(syscall.Getpgrp()) {
		t.Fatalf("op is not in the holder's group: %q and %q", a.out, b.out)
	}
}

func TestRunInTerminal(t *testing.T) {
	ctx := context.Background()
	// What op writes to its terminal or to stderr is not part of the value.
	b, err := runInTerminal(ctx, script(t, `echo noise > /dev/tty; echo noise >&2; printf 'line 1\nline 2'`), nil, opEnv(), valueMax)
	if err != nil || string(b) != "line 1\nline 2" {
		t.Fatalf("%q, %v", b, err)
	}
	// More than a terminal holds: op must not wait for a reader.
	b, err = runInTerminal(ctx, script(t, `head -c 300000 /dev/zero | tr '\0' x > /dev/tty; printf value`), nil, opEnv(), valueMax)
	if err != nil || string(b) != "value" {
		t.Fatalf("a lot of terminal output: %q, %v", b, err)
	}
	// A question on the terminal gets no answer, and is not waited for.
	asked := time.Now()
	b, err = runInTerminal(ctx, script(t, `if read x < /dev/tty; then printf "read $x"; else printf nothing; fi`), nil, opEnv(), valueMax)
	if err != nil || string(b) != "nothing" || time.Since(asked) > 5*time.Second {
		t.Fatalf("a question on the terminal: %q, %v after %s", b, err, time.Since(asked))
	}
	if b, err := runInTerminal(ctx, script(t, `printf half; exit 1`), nil, opEnv(), valueMax); err == nil {
		t.Fatalf("a failed op gave %q", b)
	}
	b, err = runInTerminal(ctx, script(t, `exec cat /dev/zero`), nil, opEnv(), valueMax)
	if err != nil || len(b) != valueMax+1 {
		t.Fatalf("endless output: %d bytes, %v", len(b), err)
	}
	// A cancelled read ends op and what it started.
	child := filepath.Join(t.TempDir(), "child")
	short, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	start := time.Now()
	if _, err := runInTerminal(short, script(t, `sleep 30 & echo $! > "`+child+`"; sleep 30`), nil, opEnv(), valueMax); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("cancelled read: %v after %s", err, time.Since(start))
	}
	gone(t, child)
	// So does one that ended well, also when what it started outlives the
	// terminal's hang-up.
	child = filepath.Join(t.TempDir(), "child")
	if b, err := runInTerminal(ctx, script(t, `trap "" HUP; sleep 30 >/dev/null & echo $! > "`+child+`"; printf value`), nil, opEnv(), valueMax); err != nil || string(b) != "value" {
		t.Fatalf("%q, %v", b, err)
	}
	gone(t, child)
}

// gone waits for the process whose ID is in file to end.
func gone(t *testing.T, file string) {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid < 2 {
		t.Fatalf("pid %q", b)
	}
	for end := time.Now().Add(3 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal("what op started is still running")
		}
	}
}

func TestOpErrorsStayOutOfTheValue(t *testing.T) {
	var said bytes.Buffer
	opErrors = &said
	defer func() { opErrors = nil }()
	b, err := runInTerminal(context.Background(), script(t, `echo why >&2; printf half; exit 1`), nil, opEnv(), valueMax)
	if err == nil || string(b) != "half" || said.String() != "why\n" {
		t.Fatalf("%q, %v, op said %q", b, err, said.String())
	}
}

func TestOpGetsNoOPVariables(t *testing.T) {
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "FAKE")
	t.Setenv("OP_ACCOUNT", "other")
	b, err := runInTerminal(context.Background(), "/usr/bin/env", nil, opEnv(), valueMax)
	if err != nil || bytes.Contains(b, []byte("OP_")) {
		t.Fatalf("%q, %v", b, err)
	}
}

func TestFindOpChecksTheSignature(t *testing.T) {
	old := opPaths
	defer func() { opPaths = old }()
	opPaths = []string{filepath.Join(t.TempDir(), "op")}
	if _, err := findOp(context.Background()); err != errNoOp {
		t.Fatalf("missing op: %v", err)
	}
	// The check itself accepts the right signer, and op's requirement is
	// one macOS can read: a typo would refuse every op.
	if !signedAs(context.Background(), "/bin/ls", `identifier "com.apple.ls" and anchor apple`) {
		t.Fatal("the signature check refuses a signed program")
	}
	req := filepath.Join(t.TempDir(), "req")
	if err := os.WriteFile(req, []byte(opRequirement), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/usr/bin/csreq", "-r", req, "-t").CombinedOutput(); err != nil {
		t.Fatalf("op's requirement does not parse: %s", out)
	}
	opPaths = []string{script(t, "exit 0"), "/bin/ls"}
	if p, err := findOp(context.Background()); err != errNotTheOp {
		t.Fatalf("someone else's op: %q, %v", p, err)
	}
	// The real one, when this Mac has it. It is not started.
	opPaths = old
	if p, err := findOp(context.Background()); err != nil && err != errNoOp {
		t.Fatalf("1Password's own op was refused: %q, %v", p, err)
	}
}

// A process op leaves behind in a session of its own, holding op's output
// and terminal open, does not hold up a read past its limit, and nothing
// here keeps waiting for it.
func TestALeftoverProcessDoesNotHangTheRead(t *testing.T) {
	before := runtime.NumGoroutine()
	pidFile := filepath.Join(t.TempDir(), "pid")
	t.Cleanup(func() {
		if b, err := os.ReadFile(pidFile); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 1 {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})
	op := script(t, `/usr/bin/perl -MPOSIX -e 'POSIX::setsid(); open(F, ">", $ARGV[0]); print F $$; close F; sleep 20' "`+pidFile+`" &
while [ ! -s "`+pidFile+`" ]; do sleep 0.05; done
printf value`)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	// op itself ended well, so its value counts.
	b, err := runInTerminal(ctx, op, nil, opEnv(), valueMax)
	if d := time.Since(start); d > 8*time.Second || err != nil || string(b) != "value" {
		t.Fatalf("%q, %v after %s", b, err, d)
	}
	for end := time.Now().Add(3 * time.Second); runtime.NumGoroutine() > before; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d goroutines, %d before", runtime.NumGoroutine(), before)
		}
	}
}
