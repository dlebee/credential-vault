package main

// ssh-keygen mode is git's gpg.ssh.program. git execs the helper with
// ssh-keygen's arguments and no subcommand:
//
//	cv -Y sign -n git -f <public key file> <buffer>
//	cv -Y verify / -Y find-principals / -Y check-novalidate
//
// Sign reads the public key file, asks the app for the agent socket of
// the open vault that holds that key, sets SSH_AUTH_SOCK, and execs
// /usr/bin/ssh-keygen. Verify modes need no agent.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/dlebee/credential-vault/core/appsock"
)

const (
	realSSHKeygen = "/usr/bin/ssh-keygen"
	noVaultKey    = "open the vault that holds this key"
)

func looksLikeSSHKeygen(args []string) bool {
	if len(args) == 0 {
		return false
	}
	if args[0] == "ssh-keygen" {
		return true
	}
	return args[0] == "-Y"
}

func sshKeygenArgs(args []string) []string {
	if len(args) > 0 && args[0] == "ssh-keygen" {
		args = args[1:]
	}
	// The Git plugin's copyLine is `cv ssh-keygen --vault <name> …`.
	// git itself never passes --vault. Drop it; the public key picks the vault.
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == "--vault" {
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(args[i], "--vault=") {
			continue
		}
		out = append(out, args[i])
	}
	return out
}

func yOperation(args []string) string {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "-Y" {
			return args[i+1]
		}
	}
	return ""
}

func flagValue(args []string, flag string) string {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == flag {
			return args[i+1]
		}
	}
	return ""
}

func needsAgent(op string) bool {
	return op == "sign"
}

func readPublicKeyLine(path string) (string, error) {
	if path == "" {
		return "", errors.New("missing -f public key file")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("can't read the public key file: %w", err)
	}
	text := string(b)
	if strings.Contains(text, "PRIVATE KEY") {
		return "", errors.New("refusing to read a private key")
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		return line, nil
	}
	return "", errors.New("public key file is empty")
}

func agentSocketFor(publicKey string) (string, error) {
	sock, err := sockPath()
	if err != nil {
		return "", err
	}
	c, err := appsock.Dial(sock)
	if err != nil {
		return "", errors.New(appNotRunning)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	agent, err := c.SSHAgentFor(ctx, publicKey)
	if err != nil {
		msg := err.Error()
		if strings.Contains(msg, "dial") || strings.Contains(msg, "connection refused") || strings.Contains(msg, "no such file") {
			return "", fmt.Errorf("%s (%s)", noVaultKey, appNotRunning)
		}
		if strings.Contains(msg, noVaultKey) {
			return "", errors.New(noVaultKey)
		}
		return "", fmt.Errorf("%s: %s", noVaultKey, msg)
	}
	if agent == "" {
		return "", errors.New(noVaultKey)
	}
	return agent, nil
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

func setEnv(env []string, key, value string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	found := false
	for _, e := range env {
		if strings.HasPrefix(e, prefix) {
			if !found {
				out = append(out, prefix+value)
				found = true
			}
			continue
		}
		out = append(out, e)
	}
	if !found {
		out = append(out, prefix+value)
	}
	return out
}

func runSSHKeygen(args []string) int {
	args = sshKeygenArgs(args)
	op := yOperation(args)
	var agent string
	if needsAgent(op) {
		pubFile := flagValue(args, "-f")
		pub, err := readPublicKeyLine(pubFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "cv:", err)
			return 1
		}
		agent, err = agentSocketFor(pub)
		if err != nil {
			fmt.Fprintln(os.Stderr, "cv:", err)
			return 1
		}
	}
	if err := execSSHKeygen(args, agent); err != nil {
		fmt.Fprintln(os.Stderr, "cv:", err)
		return 1
	}
	return 0
}
