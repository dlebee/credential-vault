//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/term"

	"github.com/dlebee/credential-vault/apps/windows/link"
	"github.com/dlebee/credential-vault/apps/windows/place"
	"github.com/dlebee/credential-vault/core/sockend"
)

// defaultRoot is this person's folder in the service's.
func defaultRoot() (string, error) { return place.Mine() }

// mcpTokenFile also takes "--desktop", what the Claude Desktop extension
// passes: that pairing's file, wherever this person's folder is.
func mcpTokenFile(args []string) (string, error) {
	if len(args) == 1 && args[0] == "--desktop" {
		root, err := rootDir()
		return filepath.Join(root, "mcp", "claude-desktop.token"), err
	}
	return parseTokenFile(args)
}

// tokenPrivate has nothing to add: the service owns the folder, and its list
// lets only this person read it.
func tokenPrivate(os.FileInfo) error { return nil }

// isSocket: Go calls a Windows socket file irregular.
func isSocket(info os.FileInfo) bool {
	return info.Mode()&(os.ModeSocket|os.ModeIrregular) != 0
}

// termSize asks the output: Windows gives no size for the input.
func termSize(in *os.File, out io.Writer) (int, int, error) {
	if f, ok := out.(*os.File); ok {
		return term.GetSize(int(f.Fd()))
	}
	return term.GetSize(int(in.Fd()))
}

// onResize looks at the size now and then: Windows tells a console's new size
// only through its input, which goes to the vault.
func onResize(out io.Writer, f func()) func() {
	stop := make(chan struct{})
	go func() {
		w, h, _ := termSize(os.Stdin, out)
		for {
			select {
			case <-stop:
				return
			case <-time.After(250 * time.Millisecond):
			}
			if nw, nh, err := termSize(os.Stdin, out); err == nil && (nw != w || nh != h) {
				w, h = nw, nh
				f()
			}
		}
	}()
	return func() { close(stop) }
}

// execSSHKeygen runs Windows' own ssh-keygen. It reaches an agent only through
// a named pipe, so one that this person alone may use stands in front of the
// vault's socket while it runs.
func execSSHKeygen(args []string, agentSock string) error {
	bin := filepath.Join(place.Known(windows.FOLDERID_System, `C:\Windows\System32`), "OpenSSH", "ssh-keygen.exe")
	if _, err := os.Stat(bin); err != nil {
		return errors.New("Windows' OpenSSH Client is missing: add it in Settings, System, Optional features")
	}
	env := os.Environ()
	if agentSock != "" {
		name, stop, err := agentPipe(agentSock)
		if err != nil {
			return err
		}
		defer stop()
		env = setEnv(env, "SSH_AUTH_SOCK", name)
	}
	c := exec.Command(bin, args...)
	c.Env, c.Stdin, c.Stdout, c.Stderr = env, os.Stdin, os.Stdout, os.Stderr
	err := c.Run()
	var ended *exec.ExitError
	if errors.As(err, &ended) {
		os.Exit(ended.ExitCode()) // it has said why
	}
	return err
}

func agentPipe(sock string) (string, func(), error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", nil, err
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	name := `\\.\pipe\cv-agent-` + hex.EncodeToString(b)
	ln, err := link.Listen(name, u.User.Sid.String())
	if err != nil {
		return "", nil, fmt.Errorf("the agent's pipe: %w", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				a, err := net.Dial("unix", sock)
				if err != nil {
					return
				}
				a = sockend.Conn(a)
				defer a.Close()
				go func() { _, _ = io.Copy(a, c); _ = a.Close() }()
				_, _ = io.Copy(c, a)
			}()
		}
	}()
	return name, func() { _ = ln.Close() }, nil
}
