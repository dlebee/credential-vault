package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultTimeout = 30 * time.Second
	maxOutput      = 1 << 20
)

// RunRequest is one invocation of a CLI tool.
type RunRequest struct {
	// Args are the arguments after the tool name.
	Args []string
	// Env is the full environment. Nil means the daemon's environment.
	Env []string
	// Stdin is written to the process. Nil means no stdin.
	Stdin []byte
	// Timeout bounds the run. Zero uses defaultTimeout.
	Timeout time.Duration
}

// RunResult is the capped stdout and stderr of one run.
type RunResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Runner executes a CLI tool. Tests replace it with a fake or a stand-in.
type Runner interface {
	Run(ctx context.Context, req RunRequest) (RunResult, error)
}

// execRunner runs a named binary with timeouts and output caps.
type execRunner struct {
	bin string
}

func (r execRunner) Run(ctx context.Context, req RunRequest) (RunResult, error) {
	if r.bin == "" {
		return RunResult{}, errors.New("cli binary is empty")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, r.bin, req.Args...)
	if req.Env != nil {
		cmd.Env = req.Env
	}
	if len(req.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(req.Stdin)
	}
	var stdout, stderr capBuffer
	stdout.limit = maxOutput
	stderr.limit = maxOutput
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := RunResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	if err == nil {
		return res, nil
	}
	if ctx.Err() != nil {
		return res, fmt.Errorf("run %s: %w", r.bin, ctx.Err())
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		res.ExitCode = ee.ExitCode()
		return res, nil
	}
	return res, fmt.Errorf("run %s: %w", r.bin, err)
}

type capBuffer struct {
	buf   bytes.Buffer
	limit int
	over  bool
}

func (c *capBuffer) Write(p []byte) (int, error) {
	if c.limit <= 0 {
		c.limit = maxOutput
	}
	remain := c.limit - c.buf.Len()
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

func lookCLI(getenv func(string) string) string {
	if p := strings.TrimSpace(getenv("CV_LINODE_CLI")); p != "" && !strings.ContainsAny(p, "\x00\r\n") {
		return p
	}
	if p, err := exec.LookPath("linode-cli"); err == nil {
		return p
	}
	return "linode-cli"
}

func cliEnv(stateDir string, getenv func(string) string) []string {
	env := []string{
		"HOME=" + stateDir,
		"XDG_CONFIG_HOME=" + filepath.Join(stateDir, ".config"),
		"PATH=" + getenv("PATH"),
		"LANG=C",
	}
	for _, key := range []string{"HTTPS_PROXY", "HTTP_PROXY", "SSL_CERT_FILE", "NO_PROXY"} {
		if v := strings.TrimSpace(getenv(key)); v != "" && !strings.ContainsAny(v, "\x00\r\n") {
			env = append(env, key+"="+v)
		}
	}
	env = append(env, standinEnv(getenv)...)
	return env
}

func redact(s, secret string) string {
	if secret == "" || s == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "[redacted]")
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func readFileCap(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, limit))
}
