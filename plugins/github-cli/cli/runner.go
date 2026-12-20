package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	defaultTimeout   = 30 * time.Second
	defaultOutputCap = 1 << 20
)

// RunRequest is one invocation of the gh CLI.
type RunRequest struct {
	Args    []string
	Env     []string
	Stdin   []byte
	Timeout time.Duration
}

// RunResult is the captured output of one gh invocation.
type RunResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Runner executes gh with args, env, and stdin. Tests substitute a fake.
type Runner interface {
	Run(ctx context.Context, req RunRequest) (RunResult, error)
}

// execRunner runs a real binary with timeouts and output size caps.
type execRunner struct {
	bin       string
	outputCap int
}

func (r execRunner) Run(ctx context.Context, req RunRequest) (RunResult, error) {
	if r.bin == "" {
		return RunResult{}, errors.New("gh binary path is empty")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	cap := r.outputCap
	if cap <= 0 {
		cap = defaultOutputCap
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, r.bin, req.Args...)
	cmd.Env = req.Env
	if len(req.Stdin) > 0 {
		cmd.Stdin = bytes.NewReader(req.Stdin)
	}
	var stdout, stderr cappedBuffer
	stdout.limit = cap
	stderr.limit = cap
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	res := RunResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	if stdout.truncated || stderr.truncated {
		return res, fmt.Errorf("gh output exceeded %d bytes", cap)
	}
	if err == nil {
		return res, nil
	}
	if ctx.Err() != nil {
		return res, fmt.Errorf("gh %s: %w", strings.Join(req.Args, " "), ctx.Err())
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		res.ExitCode = exit.ExitCode()
		return res, nil
	}
	return res, fmt.Errorf("gh %s: %w", strings.Join(req.Args, " "), err)
}

type cappedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.truncated {
		return len(p), nil
	}
	remain := c.limit - c.buf.Len()
	if remain <= 0 {
		c.truncated = true
		return len(p), nil
	}
	if len(p) > remain {
		_, _ = c.buf.Write(p[:remain])
		c.truncated = true
		return len(p), nil
	}
	return c.buf.Write(p)
}

func (c *cappedBuffer) Bytes() []byte { return c.buf.Bytes() }

func lookGH(getenv func(string) string) (string, error) {
	if p := strings.TrimSpace(getenv("CV_GH_BIN")); p != "" {
		if strings.ContainsAny(p, "\x00\r\n") {
			return "", errors.New("CV_GH_BIN is invalid")
		}
		return p, nil
	}
	path, err := exec.LookPath("gh")
	if err != nil {
		return "", fmt.Errorf("gh not found on PATH: %w", err)
	}
	return path, nil
}

func ghEnv(cfg config) []string {
	env := []string{
		"GH_CONFIG_DIR=" + cfg.ConfigDir,
		"GH_TELEMETRY=false",
		"GH_NO_UPDATE_NOTIFIER=1",
		"GH_NO_EXTENSION_UPDATE_NOTIFIER=1",
		"GH_PROMPT_DISABLED=1",
		"GH_PAGER=",
		"GH_FORCE_TTY=",
	}
	if cfg.HTTPSProxy != "" {
		env = append(env, "HTTPS_PROXY="+cfg.HTTPSProxy, "HTTP_PROXY="+cfg.HTTPSProxy)
	}
	if cfg.SSLCertFile != "" {
		env = append(env, "SSL_CERT_FILE="+cfg.SSLCertFile)
	}
	if path := os.Getenv("PATH"); path != "" && !strings.ContainsAny(path, "\x00\r\n") {
		env = append(env, "PATH="+path)
	}
	return env
}
