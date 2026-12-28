package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"time"
)

const (
	defaultTimeout   = 30 * time.Second
	loginTimeout     = 15 * time.Minute
	defaultMaxOutput = 1 << 20
)

// Result is the captured output of one tool invocation. Stdout and Stderr
// both hold the tool's two outputs together, in the order they were
// written. Out is its standard output alone, for an answer that a line on
// the other output must not be able to change.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	Out      []byte
	ExitCode int
}

// Runner executes a CLI with args, env, and optional stdin.
// Tests replace it with a stand-in. Production uses ExecRunner.
type Runner interface {
	Run(ctx context.Context, bin string, args, env []string, stdin []byte) (Result, error)
	Start(ctx context.Context, bin string, args, env []string, stdin []byte) (Process, error)
}

// Process is a tool that is still running. Snapshot returns the output
// captured so far so the daemon can parse a device code before exit.
type Process interface {
	Snapshot() []byte
	Wait() (Result, error)
	Kill() error
}

// ExecRunner runs a real binary with a timeout and an output size cap.
type ExecRunner struct {
	Timeout   time.Duration
	MaxOutput int
}

// Run executes bin and waits for it to finish.
func (r ExecRunner) Run(ctx context.Context, bin string, args, env []string, stdin []byte) (Result, error) {
	proc, err := r.Start(ctx, bin, args, env, stdin)
	if err != nil {
		return Result{}, err
	}
	return proc.Wait()
}

// Start launches bin and returns before it exits.
func (r ExecRunner) Start(ctx context.Context, bin string, args, env []string, stdin []byte) (Process, error) {
	if bin == "" {
		return nil, errors.New("runner: empty binary")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	maxOut := r.MaxOutput
	if maxOut <= 0 {
		maxOut = defaultMaxOutput
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.Env = env
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	buf := &cappedBuffer{limit: maxOut}
	out := &cappedBuffer{limit: maxOut}
	cmd.Stdout = io.MultiWriter(buf, out)
	cmd.Stderr = buf
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("runner: start %s: %w", bin, err)
	}
	return &execProcess{cmd: cmd, buf: buf, out: out, cancel: cancel, bin: bin, cctx: cctx}, nil
}

type execProcess struct {
	cmd    *exec.Cmd
	buf    *cappedBuffer
	out    *cappedBuffer // standard output alone
	cancel context.CancelFunc
	bin    string
	cctx   context.Context
}

func (p *execProcess) Snapshot() []byte { return p.buf.Bytes() }

func (p *execProcess) Wait() (Result, error) {
	defer p.cancel()
	err := p.cmd.Wait()
	out := p.buf.Bytes()
	res := Result{Stdout: out, Stderr: out, Out: p.out.Bytes()}
	if err == nil {
		return res, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		res.ExitCode = ee.ExitCode()
		return res, fmt.Errorf("runner: %s exited %d: %s", p.bin, res.ExitCode, trimOut(out))
	}
	if p.cctx.Err() != nil {
		return res, fmt.Errorf("runner: %s timed out", p.bin)
	}
	return res, fmt.Errorf("runner: wait %s: %w", p.bin, err)
}

func (p *execProcess) Kill() error {
	if p.cmd.Process == nil {
		return nil
	}
	err := p.cmd.Process.Kill()
	if err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	return nil
}

type cappedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.limit <= 0 {
		b.limit = defaultMaxOutput
	}
	remain := b.limit - b.buf.Len()
	if remain <= 0 {
		return len(p), nil
	}
	if len(p) > remain {
		_, _ = b.buf.Write(p[:remain])
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *cappedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

func trimOut(b []byte) string {
	s := string(bytes.TrimSpace(b))
	if len(s) > 200 {
		return s[:200]
	}
	return s
}
