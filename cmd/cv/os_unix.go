//go:build !windows

package main

import (
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"golang.org/x/term"
)

const realSSHKeygen = "/usr/bin/ssh-keygen"

func defaultRoot() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".cv"), nil
}

func mcpTokenFile(args []string) (string, error) { return parseTokenFile(args) }

func tokenPrivate(info os.FileInfo) error {
	if info.Mode().Perm() != 0o600 {
		return fmt.Errorf("token file mode is %o, want 0600", info.Mode().Perm())
	}
	return nil
}

func isSocket(info os.FileInfo) bool { return info.Mode()&os.ModeSocket != 0 }

func termSize(in *os.File, _ io.Writer) (int, int, error) { return term.GetSize(int(in.Fd())) }

// onResize calls f when the terminal's size changes, until the returned
// function is called.
func onResize(_ io.Writer, f func()) func() {
	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	go func() {
		for range winch {
			f()
		}
	}()
	return func() { signal.Stop(winch) }
}

func execSSHKeygen(args []string, agentSock string) error {
	if _, err := os.Stat(realSSHKeygen); err != nil {
		return fmt.Errorf("%s is missing", realSSHKeygen)
	}
	env := os.Environ()
	if agentSock != "" {
		env = setEnv(env, "SSH_AUTH_SOCK", agentSock)
	}
	argv := append([]string{realSSHKeygen}, args...)
	return syscall.Exec(realSSHKeygen, argv, env)
}
