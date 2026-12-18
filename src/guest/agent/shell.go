//go:build linux

package main

// Shell service (proven in lab e06): vsock port 1025. The host sends frames
//   [1 byte type][4 bytes big-endian length][payload]
// types: 'i' init JSON {unix, rows, cols, term}, 'd' keystrokes, 'w' window size (rows, cols as uint16 BE).
// The guest sends raw PTY output back, unframed. When bash exits the guest
// closes the connection; when the host closes it, bash's process group is hung up.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const shellPort = 1025

type shellInit struct {
	Unix int64  `json:"unix"`
	Rows uint16 `json:"rows"`
	Cols uint16 `json:"cols"`
	Term string `json:"term"`
}

// shellListen binds before the agent reports ready, so the first connection isn't reset.
func shellListen() int {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
	must(err)
	must(unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: shellPort}))
	must(unix.Listen(fd, 4))
	return fd
}

func shellService(fd int) {
	for {
		nfd, _, err := unix.Accept(fd)
		if err != nil {
			continue
		}
		go shellSession(os.NewFile(uintptr(nfd), "shell"))
	}
}

func openPTY() (master, slave *os.File, err error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	if err := unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); err != nil { // unlockpt
		m.Close()
		return nil, nil, fmt.Errorf("unlockpt: %w", err)
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN) // ptsname
	if err != nil {
		m.Close()
		return nil, nil, fmt.Errorf("ptsname: %w", err)
	}
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		return nil, nil, err
	}
	return m, s, nil
}

func setWinsize(f *os.File, rows, cols uint16) {
	ws := unix.Winsize{Row: rows, Col: cols}
	unix.Syscall(unix.SYS_IOCTL, f.Fd(), unix.TIOCSWINSZ, uintptr(unsafe.Pointer(&ws)))
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > 1<<20 {
		return 0, nil, fmt.Errorf("frame too big: %d", n)
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return h[0], b, err
}

func shellSession(c *os.File) {
	defer c.Close()
	t, b, err := readFrame(c)
	if err != nil || t != 'i' {
		return
	}
	var in shellInit
	if json.Unmarshal(b, &in) != nil {
		return
	}
	if in.Unix > 0 {
		tv := unix.NsecToTimeval(in.Unix * 1e9)
		unix.Settimeofday(&tv)
	}
	if in.Term == "" {
		in.Term = "xterm-256color"
	}
	m, s, err := openPTY()
	if err != nil {
		fmt.Fprintf(c, "[guest] pty: %v\r\n", err)
		return
	}
	defer m.Close()
	if in.Rows > 0 && in.Cols > 0 {
		setWinsize(m, in.Rows, in.Cols)
	}
	cmd := exec.Command("/bin/bash", "--rcfile", "/run/cv/bashrc", "-i")
	cmd.Dir = "/root"
	cmd.Env = []string{"PATH=" + vaultPath, "HOME=/root", "USER=root", "LOGNAME=root",
		"SHELL=/bin/bash", "TERM=" + in.Term,
		"HTTPS_PROXY=http://127.0.0.1:3128", "HTTP_PROXY=http://127.0.0.1:3128", "NO_PROXY=",
		"AZURE_CORE_COLLECT_TELEMETRY=no", "GH_TELEMETRY=false", "DO_NOT_TRACK=1", "GH_NO_UPDATE_NOTIFIER=1", "PS1=vault \\W ▸ "}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s, s, s
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if !shellInstalled() {
		s.Close()
		fmt.Fprint(c, noShellMsg+"\r\n")
		return
	}
	release, rerr := inRoot(cmd)
	if rerr != nil {
		s.Close()
		fmt.Fprintf(c, "%s (%v)\r\n", noShellMsg, rerr)
		return
	}
	defer release()
	if err := cmd.Start(); err != nil {
		s.Close()
		fmt.Fprintf(c, "[guest] bash: %v\r\n", err)
		return
	}
	s.Close()
	say("shell session started, bash pid %d", cmd.Process.Pid)

	exited := make(chan struct{})
	go func() { // PTY -> host
		io.Copy(c, m) // ends with EIO once bash and its children have closed the slave
	}()
	go func() { // host -> PTY
		for {
			t, b, err := readFrame(c)
			if err != nil {
				select {
				case <-exited:
				default: // host went away (idle limit, Ctrl-C on the host, crash): hang up the session
					syscall.Kill(-cmd.Process.Pid, syscall.SIGHUP)
					time.Sleep(2 * time.Second)
					syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				}
				return
			}
			switch t {
			case 'd':
				m.Write(b)
			case 'w':
				if len(b) == 4 {
					setWinsize(m, binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:]))
				}
			}
		}
	}()
	err = cmd.Wait()
	close(exited)
	say("shell session ended: %v", err)
	time.Sleep(100 * time.Millisecond) // let the last output drain
	unix.Shutdown(int(c.Fd()), unix.SHUT_RDWR)
}

// noShellMsg is what the shell port answers in a vault without the Shell
// plugin: nothing is preinstalled (lab e16), users choose.
const noShellMsg = "[vault] This vault has no shell. Add the Shell plugin (the + tab in the app) to get bash and its tools."

// shellInstalled: the Shell plugin is on the disk (plugins.go).
func shellInstalled() bool {
	_, err := os.Stat(toolsDir + "/shell/current/runtimes.json")
	return err == nil
}

// Command log: bash reports each command it runs (PROMPT_COMMAND writes the
// last history entry to a FIFO), and the agent forwards it to the host on
// vsock 1026. This logs what actually ran, including lines recalled from
// history or completed with Tab, and never what's typed at a hidden prompt.
const cmdLogPort = 1026

const bashrc = `[ -f /etc/bashrc ] && . /etc/bashrc
case ":$PATH:" in *:/root/.cv/bin:*) ;; *) PATH=/root/.cv/bin:/run/cv/bin:$PATH ;; esac
HISTFILE=/root/.bash_history
HISTCONTROL=
__cv_log() { local c; c=$(HISTTIMEFORMAT= builtin history 1 | sed -E 's/^ *[0-9]+ *//'); [ -n "$c" ] && [ "$c" != "$__cv_last" ] && printf '%s\n' "$c" > /run/cv/cmdlog; __cv_last=$c; }
PROMPT_COMMAND=__cv_log
PS1='\[\e[1;32m\]vault\[\e[0m\] \[\e[1;34m\]\W\[\e[0m\] ▸ '
alias ls='ls --color=auto'
alias ll='ls -la --color=auto'
alias grep='grep --color=auto'
`

func startCommandLog() {
	os.MkdirAll("/run/cv", 0o700)
	os.WriteFile("/run/cv/bashrc", []byte(bashrc), 0o600)
	unix.Mkfifo("/run/cv/cmdlog", 0o600)
	go func() {
		for {
			f, err := os.Open("/run/cv/cmdlog") // blocks until a writer opens it
			if err != nil {
				time.Sleep(time.Second)
				continue
			}
			buf := make([]byte, 64*1024)
			n, _ := io.ReadFull(f, buf)
			f.Close()
			if n == 0 {
				continue
			}
			fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
			if err != nil {
				continue
			}
			if unix.Connect(fd, &unix.SockaddrVM{CID: hostCID, Port: cmdLogPort}) == nil {
				unix.Write(fd, buf[:n])
			}
			unix.Close(fd)
		}
	}()
}
