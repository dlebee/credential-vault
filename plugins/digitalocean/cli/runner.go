package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
)

const (
	defaultTimeout = 30 * time.Second
	maxOutput      = 1 << 20
)

// Result is the captured output of one tool invocation.
type Result struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Runner executes a CLI with args, environment, and stdin. Tests replace
// it with a fake; production uses execRunner.
type Runner interface {
	Run(ctx context.Context, name string, args []string, env []string, stdin []byte) (Result, error)
}

// execRunner runs a real binary with a timeout and output size caps.
type execRunner struct {
	Timeout time.Duration
	MaxOut  int
}

func (r execRunner) Run(ctx context.Context, name string, args []string, env []string, stdin []byte) (Result, error) {
	if name == "" {
		return Result{}, errors.New("tool name is empty")
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	limit := r.MaxOut
	if limit <= 0 {
		limit = maxOutput
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	if len(env) > 0 {
		cmd.Env = env
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr capBuffer
	stdout.limit = limit
	stderr.limit = limit
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := Result{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	if stdout.truncated || stderr.truncated {
		return res, fmt.Errorf("%s output exceeded %d bytes", name, limit)
	}
	if err != nil {
		if ctx.Err() != nil {
			return res, fmt.Errorf("%s: %w", name, ctx.Err())
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			return res, nil
		}
		return res, fmt.Errorf("run %s: %w", name, err)
	}
	return res, nil
}

type capBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *capBuffer) Write(p []byte) (int, error) {
	if c.limit <= 0 {
		c.limit = maxOutput
	}
	remain := c.limit - c.buf.Len()
	if remain <= 0 {
		c.truncated = true
		return len(p), nil
	}
	if len(p) > remain {
		c.truncated = true
		_, _ = c.buf.Write(p[:remain])
		return len(p), nil
	}
	return c.buf.Write(p)
}

func (c *capBuffer) Bytes() []byte {
	return c.buf.Bytes()
}

func lookDoctl(getenv func(string) string) string {
	if p := extraDoctl(getenv); p != "" {
		return p
	}
	if p, err := exec.LookPath("doctl"); err == nil {
		return p
	}
	const vaultTool = "/usr/local/lib/cv/tools/doctl"
	if st, err := os.Stat(vaultTool); err == nil && !st.IsDir() {
		return vaultTool
	}
	return "doctl"
}

func trimEnv(s string) string {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	for len(s) > 0 && (s[len(s)-1] == ' ' || s[len(s)-1] == '\t') {
		s = s[:len(s)-1]
	}
	return s
}
