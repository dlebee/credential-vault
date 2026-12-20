package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultRunTimeout = 30 * time.Second
	maxRunOutput      = 4 << 20
)

// Runner executes a CLI in the vault. Tests replace it with a fake.
type Runner interface {
	// Look reports the path of name, or an error when it is missing.
	Look(name string) (string, error)
	// Run executes name with args, env, and stdin. A nil env keeps the
	// process environment. Output is capped.
	Run(ctx context.Context, name string, args, env []string, stdin []byte) (stdout, stderr []byte, err error)
}

// execRunner runs real binaries with a timeout and an output cap.
type execRunner struct {
	Timeout time.Duration
	MaxOut  int
}

func (r execRunner) timeout() time.Duration {
	if r.Timeout > 0 {
		return r.Timeout
	}
	return defaultRunTimeout
}

func (r execRunner) maxOut() int {
	if r.MaxOut > 0 {
		return r.MaxOut
	}
	return maxRunOutput
}

func (r execRunner) Look(name string) (string, error) {
	if name == "" || strings.ContainsAny(name, "/\\\x00") {
		return "", fmt.Errorf("invalid tool name %q", name)
	}
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	for _, dir := range toolDirs() {
		p := filepath.Join(dir, name)
		st, err := os.Stat(p)
		if err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%s is not installed", name)
}

func toolDirs() []string {
	var dirs []string
	if d := strings.TrimSpace(os.Getenv("CV_TOOLS_DIR")); d != "" && !strings.ContainsAny(d, "\x00\r\n") {
		dirs = append(dirs, d)
	}
	dirs = append(dirs, "/usr/local/lib/cv/tools")
	return dirs
}

func (r execRunner) Run(ctx context.Context, name string, args, env []string, stdin []byte) ([]byte, []byte, error) {
	path, err := r.Look(name)
	if err != nil {
		return nil, nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout())
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	if env != nil {
		cmd.Env = env
	}
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr capBuffer
	stdout.limit = r.maxOut()
	stderr.limit = r.maxOut()
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	if stdout.over || stderr.over {
		return stdout.Bytes(), stderr.Bytes(), errors.New("tool output exceeded the size cap")
	}
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return stdout.Bytes(), stderr.Bytes(), fmt.Errorf("%s: %s", name, msg)
	}
	return stdout.Bytes(), stderr.Bytes(), nil
}

type capBuffer struct {
	buf   bytes.Buffer
	limit int
	over  bool
}

func (c *capBuffer) Write(p []byte) (int, error) {
	if c.over {
		return len(p), nil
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

func (c *capBuffer) Bytes() []byte  { return c.buf.Bytes() }
func (c *capBuffer) String() string { return c.buf.String() }
