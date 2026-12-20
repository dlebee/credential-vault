//go:build linux

package agent

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/dlebee/credential-vault/spec/wire"
)

// ShellIdentity is the egress identity a shell's traffic carries. It is
// not a plugin: the vault's rules apply to it as they do to every daemon.
const ShellIdentity = "cv-shell"

// serveShell runs an interactive bash on a new pseudo-terminal, inside the
// assembled tool root, and carries it over conn as wire shell frames. It
// returns when the shell exits or the host hangs up.
func (a *Agent) serveShell(ctx context.Context, conn net.Conn, body *bufio.Reader, req adminRequest) {
	root := currentRoot()
	if root == "" {
		_ = writeResult(conn, &wire.ReplyError{Reason: "the vault has no tool root yet"})
		return
	}
	if _, err := os.Stat(root + "/usr/bin/bash"); err != nil {
		_ = writeResult(conn, &wire.ReplyError{Reason: "the shell runtime is not installed"})
		return
	}
	ptmx, pts, err := openPTY()
	if err != nil {
		_ = writeResult(conn, fmt.Errorf("pty: %w", err))
		return
	}
	defer ptmx.Close()
	setWinsize(ptmx, req.Cols, req.Rows)

	env := []string{
		"PATH=/root/.cv/tools:/usr/bin:/bin:/usr/sbin:/sbin",
		"HOME=/root",
		"TERM=xterm-256color",
		"LANG=C.UTF-8",
		"SHELL=/usr/bin/bash",
		"SSL_CERT_FILE=/etc/pki/tls/certs/ca-bundle.crt",
		"CV_VAULT=" + a.vault,
		`PS1=\[\e[32m\]` + a.vault + `\[\e[0m\]:\w\$ `,
	}
	// The shell's network goes through the vault's egress proxy, under the
	// vault's rules, like every daemon's.
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if a.dialHost != nil {
		if ln, err := net.Listen("tcp", "127.0.0.1:0"); err == nil {
			go func() { _ = ServeProxy(sctx, ln, a.dialHost, ShellIdentity, "shell") }()
			defer ln.Close()
			proxy := "http://" + ln.Addr().String()
			env = append(env, "HTTPS_PROXY="+proxy, "https_proxy="+proxy, "NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost")
		}
	}

	cmd := exec.Command("/usr/bin/bash", "--norc", "-i")
	cmd.Env = env
	cmd.Dir = "/root"
	cmd.Stdin, cmd.Stdout, cmd.Stderr = pts, pts, pts
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Chroot:    root,
		Setsid:    true,
		Setctty:   true,
		Ctty:      0,
		Pdeathsig: syscall.SIGHUP,
	}
	if err := cmd.Start(); err != nil {
		pts.Close()
		_ = writeResult(conn, fmt.Errorf("shell: %w", err))
		return
	}
	pts.Close()
	if err := writeResult(conn, nil); err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return
	}

	var wmu sync.Mutex
	send := func(typ byte, p []byte) error {
		wmu.Lock()
		defer wmu.Unlock()
		return wire.WriteShellFrame(conn, typ, p)
	}
	// Terminal output to the host.
	outDone := make(chan struct{})
	go func() {
		defer close(outDone)
		buf := make([]byte, 16<<10)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				if send(wire.ShellData, buf[:n]) != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	// Keys and resizes from the host. A hangup ends the shell.
	go func() {
		for {
			typ, p, err := wire.ReadShellFrame(body)
			if err != nil {
				_ = cmd.Process.Signal(syscall.SIGHUP)
				_ = ptmx.Close()
				return
			}
			switch typ {
			case wire.ShellData:
				if _, err := ptmx.Write(p); err != nil {
					return
				}
			case wire.ShellResize:
				if c, r, err := wire.ParseShellSize(p); err == nil {
					setWinsize(ptmx, c, r)
				}
			}
		}
	}()

	err = cmd.Wait()
	<-outDone
	code := 0
	if err != nil {
		code = 1
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
	}
	var exit [4]byte
	binary.BigEndian.PutUint32(exit[:], uint32(int32(code)))
	_ = send(wire.ShellExit, exit[:])
}

// openPTY opens a new pseudo-terminal pair without cgo.
func openPTY() (ptmx, pts *os.File, err error) {
	ptmx, err = os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	fd := int(ptmx.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		ptmx.Close()
		return nil, nil, err
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		ptmx.Close()
		return nil, nil, err
	}
	pts, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		ptmx.Close()
		return nil, nil, err
	}
	return ptmx, pts, nil
}

func setWinsize(ptmx *os.File, cols, rows int) {
	if cols < 1 {
		cols = 80
	}
	if rows < 1 {
		rows = 24
	}
	_ = unix.IoctlSetWinsize(int(ptmx.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Col: uint16(cols), Row: uint16(rows)})
}
