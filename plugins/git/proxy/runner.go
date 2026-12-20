package main

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"time"
)

const (
	defaultRunTimeout = 20 * time.Second
	maxRunOutput      = 1 << 20
)

// Runner executes a CLI inside the vault. Tests replace it with a stand-in.
type Runner interface {
	// Run starts name with args, optional env overlay, and stdin.
	Run(ctx context.Context, name string, args []string, env []string, stdin []byte) (stdout, stderr []byte, err error)
}

// ExecRunner runs a real binary with a timeout and output caps.
type ExecRunner struct {
	// Timeout is the per-call deadline. Zero uses defaultRunTimeout.
	Timeout time.Duration
	// MaxOut is the stdout and stderr cap in bytes. Zero uses maxRunOutput.
	MaxOut int
}

// Run starts name with args, optional env overlay, and stdin. Output past
// the cap is discarded and the call returns an error.
func (r ExecRunner) Run(ctx context.Context, name string, args []string, env []string, stdin []byte) ([]byte, []byte, error) {
	if name == "" {
		return nil, nil, fmt.Errorf("runner: empty command")
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = defaultRunTimeout
	}
	maxOut := r.MaxOut
	if maxOut <= 0 {
		maxOut = maxRunOutput
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	if len(env) > 0 {
		cmd.Env = append(cmd.Environ(), env...)
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr capBuffer
	stdout.max = maxOut
	stderr.max = maxOut
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if stdout.over || stderr.over {
		return stdout.Bytes(), stderr.Bytes(), fmt.Errorf("runner: %s output exceeded %d bytes", name, maxOut)
	}
	if err != nil {
		return stdout.Bytes(), stderr.Bytes(), fmt.Errorf("runner: %s: %w", name, err)
	}
	return stdout.Bytes(), stderr.Bytes(), nil
}

type capBuffer struct {
	buf  bytes.Buffer
	max  int
	over bool
}

func (c *capBuffer) Write(p []byte) (int, error) {
	if c.over {
		return len(p), nil
	}
	remain := c.max - c.buf.Len()
	if remain <= 0 {
		c.over = true
		return len(p), nil
	}
	if len(p) > remain {
		_, _ = c.buf.Write(p[:remain])
		c.over = true
		return len(p), nil
	}
	return c.buf.Write(p)
}

func (c *capBuffer) Bytes() []byte { return c.buf.Bytes() }
