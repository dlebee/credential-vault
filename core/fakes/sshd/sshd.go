//go:build fakes && !windows

// Package sshd runs the real OpenSSH server on loopback, and the real ssh and
// git against it, for tests. Nothing of the person's own ssh is read: every
// ssh gets the config of the test's home folder.
package sshd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// ErrMissing means this computer has no sshd.
var ErrMissing = errors.New("sshd: no OpenSSH server on this computer")

// Server is a running sshd that lets this user in with the authorized keys.
type Server struct {
	Port int
	dir  string
	cmd  *exec.Cmd
}

func Start() (_ *Server, err error) {
	bin := "/usr/sbin/sshd"
	if _, err := os.Stat(bin); err != nil {
		return nil, ErrMissing
	}
	dir, err := os.MkdirTemp("", "cvsshd")
	if err != nil {
		return nil, err
	}
	s := &Server{dir: dir}
	defer func() {
		if err != nil {
			_ = s.Close()
		}
	}()
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", s.path("hostkey")).CombinedOutput(); err != nil {
		return nil, fmt.Errorf("sshd: host key: %w: %s", err, out)
	}
	if err := s.Authorize(); err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s.Port = ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	conf := fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
AuthorizedKeysFile %s
StrictModes no
UsePAM no
PidFile none
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowAgentForwarding yes
Subsystem sftp internal-sftp
`, s.Port, s.path("hostkey"), s.path("authorized"))
	// Without this sshd (9.8 and later) stops answering after refused logins.
	for _, more := range []string{"PerSourcePenalties no\n", ""} {
		if err := os.WriteFile(s.path("conf"), []byte(conf+more), 0o600); err != nil {
			return nil, err
		}
		if exec.Command(bin, "-t", "-f", s.path("conf")).Run() == nil {
			break
		}
	}
	s.cmd = exec.Command(bin, "-D", "-e", "-f", s.path("conf"))
	if err := s.cmd.Start(); err != nil {
		return nil, err
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", s.Port))
		if err == nil {
			_ = c.Close()
			return s, nil
		}
		if time.Now().After(end) {
			return nil, fmt.Errorf("sshd: does not answer: %w", err)
		}
	}
}

func (s *Server) path(name string) string { return filepath.Join(s.dir, name) }

// Authorize makes these the keys that are let in.
func (s *Server) Authorize(public ...string) error {
	return os.WriteFile(s.path("authorized"), []byte(strings.Join(public, "\n")+"\n"), 0o600)
}

// HostKey is the server's public key.
func (s *Server) HostKey() (ssh.PublicKey, error) {
	raw, err := os.ReadFile(s.path("hostkey.pub"))
	if err != nil {
		return nil, err
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey(raw)
	return key, err
}

func (s *Server) Close() error {
	if s.cmd != nil && s.cmd.Process != nil {
		_ = s.cmd.Process.Kill()
		_ = s.cmd.Wait()
	}
	return os.RemoveAll(s.dir)
}

// Aliases are Host blocks for home's own ssh config: names that lead here.
func (s *Server) Aliases(home string, names ...string) string {
	me, _ := user.Current()
	return fmt.Sprintf("Host %s\n\tHostName 127.0.0.1\n\tPort %d\n\tUser %s\n\tStrictHostKeyChecking no\n\tUserKnownHostsFile %s\n\tLogLevel ERROR\n",
		strings.Join(names, " "), s.Port, me.Username, filepath.Join(home, "known_hosts"))
}

// Run runs a program with home as its home and home/.ssh/config as the config
// of every ssh it starts.
func (s *Server) Run(home string, env []string, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	config := filepath.Join(home, ".ssh", "config")
	if name == "ssh" || name == "scp" || name == "sftp" {
		args = append([]string{"-F", config, "-o", "BatchMode=yes"}, args...)
	}
	c := exec.CommandContext(ctx, name, args...)
	c.Dir, c.WaitDelay = home, time.Second
	c.Env = append([]string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "HOME=" + home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_SSH_COMMAND=ssh -F '" + config + "' -o BatchMode=yes"}, env...)
	out, err := c.CombinedOutput()
	return string(out), err
}
