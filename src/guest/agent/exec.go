//go:build linux

package main

// Exec service (lab e19): vsock port 1030. The Mac runs a plugin's CLI here
// (gh) as if it were local: its terminal's keystrokes in, its output back,
// and the exit code. The framing is the shell port's (shell.go):
//
//	[1 byte type][4 bytes big-endian length][payload]
//
// host → vault: 'i' init JSON {argv, tty, rows, cols, term, env}, then 'd'
// stdin, 'e' stdin closed, 'w' window (rows, cols uint16 BE), 's' signal
// (1 byte). vault → host: 'o' stdout (the PTY's output with a TTY), 'r'
// stderr (no TTY only), 'u' a URL for the Mac to open (GH_BROWSER), 'x' exit
// JSON {code, signal}.
//
// Only a tool of an installed plugin runs, by its fixed name: no shell, no
// env wrapper. The vault sets the environment; the host may add only a few
// display variables, which the engine already filtered.

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const execPort = 1030

// execTools: the CLIs the Mac may run here, and the plugin that brings each.
var execTools = map[string]string{"gh": "github-cli"}

// execEnvAllow: the only variables the host may add.
var execEnvAllow = map[string]bool{"NO_COLOR": true, "CLICOLOR": true, "CLICOLOR_FORCE": true, "LANG": true,
	"LC_ALL": true, "LC_CTYPE": true, "GH_FORCE_TTY": true, "GH_PROMPT_DISABLED": true, "GH_SPINNER_DISABLED": true}

type execInit struct {
	Argv []string          `json:"argv"`
	TTY  bool              `json:"tty"`
	Rows uint16            `json:"rows"`
	Cols uint16            `json:"cols"`
	Term string            `json:"term"`
	Env  map[string]string `json:"env"`
}

type execExit struct {
	Code   int `json:"code"`
	Signal int `json:"signal,omitempty"`
}

type frameOut struct {
	mu sync.Mutex
	w  io.Writer
}

func (f *frameOut) send(t byte, b []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var h [5]byte
	h[0] = t
	binary.BigEndian.PutUint32(h[1:], uint32(len(b)))
	f.w.Write(append(h[:], b...))
}

func execListen() int {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
	must(err)
	must(unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: execPort}))
	must(unix.Listen(fd, 8))
	return fd
}

func execService(fd int) {
	for {
		nfd, _, err := unix.Accept(fd)
		if err != nil {
			continue
		}
		go execSession(os.NewFile(uintptr(nfd), "exec"))
	}
}

// pluginOnDisk: the plugin's current version is installed (installedTools).
func pluginOnDisk(p string) bool {
	_, err := os.Stat(filepath.Join(toolsDir, p, "current"))
	return err == nil
}

func execSession(c *os.File) {
	defer c.Close()
	out := &frameOut{w: c}
	fail := func(code int, msg string) {
		out.send('r', []byte("vault: "+msg+"\n"))
		b, _ := json.Marshal(execExit{Code: code})
		out.send('x', b)
	}
	t, b, err := readFrame(c)
	if err != nil || t != 'i' {
		return
	}
	var in execInit
	if json.Unmarshal(b, &in) != nil || len(in.Argv) == 0 {
		return
	}
	tool := in.Argv[0]
	plugin, ok := execTools[tool]
	if !ok || strings.Contains(tool, "/") {
		fail(126, tool+" can't be run from the Mac")
		return
	}
	if !pluginOnDisk(plugin) {
		fail(127, tool+" isn't installed in this vault (add the "+plugin+" plugin)")
		return
	}

	// GH_BROWSER is this agent as cv-open-url: it hands the URL to a socket
	// this session watches, and the URL goes to the Mac as a 'u' frame.
	var sb [8]byte
	rand.Read(sb[:])
	urlSock := "/run/cv/url-" + hex.EncodeToString(sb[:]) + ".sock"
	if uln, err := net.Listen("unix", urlSock); err == nil {
		defer uln.Close()
		defer os.Remove(urlSock)
		go func() {
			for {
				uc, err := uln.Accept()
				if err != nil {
					return
				}
				u, _ := io.ReadAll(io.LimitReader(uc, 2048))
				uc.Close()
				out.send('u', u)
			}
		}()
	}

	cmd := exec.Command(tool, in.Argv[1:]...)
	cmd.Env = []string{"GH_BROWSER=/run/cv/bin/cv-open-url", "CV_OPEN_URL_SOCK=" + urlSock}
	for _, kv := range env {
		if in.TTY && strings.HasPrefix(kv, "GH_PROMPT_DISABLED=") {
			continue // a terminal on the Mac: gh may ask
		}
		cmd.Env = append(cmd.Env, kv)
	}
	if in.TTY {
		t := in.Term
		if t == "" {
			t = "xterm-256color"
		}
		cmd.Env = append(cmd.Env, "TERM="+t)
	}
	for k, v := range in.Env {
		if execEnvAllow[k] {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	cmd.Dir = "/root"

	var stdin io.WriteCloser
	var master *os.File
	streams := 2
	copied := make(chan struct{}, 2)
	if in.TTY {
		m, s, err := openPTY()
		if err != nil {
			fail(1, "pty: "+err.Error())
			return
		}
		master = m
		defer m.Close()
		if in.Rows > 0 && in.Cols > 0 {
			setWinsize(m, in.Rows, in.Cols)
		}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = s, s, s
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
		release, err := inRoot(cmd)
		if err != nil {
			s.Close()
			fail(127, err.Error())
			return
		}
		defer release()
		if err := cmd.Start(); err != nil {
			s.Close()
			fail(126, err.Error())
			return
		}
		s.Close()
		streams = 1
		go func() { execPump(m, out, 'o'); copied <- struct{}{} }()
	} else {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		so, _ := cmd.StdoutPipe()
		se, _ := cmd.StderrPipe()
		stdin, _ = cmd.StdinPipe()
		release, err := inRoot(cmd)
		if err != nil {
			fail(127, err.Error())
			return
		}
		defer release()
		if err := cmd.Start(); err != nil {
			fail(126, err.Error())
			return
		}
		go func() { execPump(so, out, 'o'); copied <- struct{}{} }()
		go func() { execPump(se, out, 'r'); copied <- struct{}{} }()
	}
	say("exec %s (tty %v), pid %d", tool, in.TTY, cmd.Process.Pid)

	exited := make(chan struct{})
	go func() { // host → command
		for {
			t, b, err := readFrame(c)
			if err != nil {
				select {
				case <-exited:
				default: // the Mac went away: hang up, then kill
					syscall.Kill(-cmd.Process.Pid, syscall.SIGHUP)
					time.Sleep(time.Second)
					syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
				}
				return
			}
			switch t {
			case 'd':
				if master != nil {
					master.Write(b)
				} else {
					stdin.Write(b)
				}
			case 'e':
				if master != nil {
					master.Write([]byte{4}) // ^D at the line discipline
				} else {
					stdin.Close()
				}
			case 'w':
				if master != nil && len(b) == 4 {
					setWinsize(master, binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:]))
				}
			case 's':
				if len(b) == 1 && (b[0] == byte(syscall.SIGINT) || b[0] == byte(syscall.SIGTERM) || b[0] == byte(syscall.SIGHUP) || b[0] == byte(syscall.SIGQUIT)) {
					syscall.Kill(-cmd.Process.Pid, syscall.Signal(b[0]))
				}
			}
		}
	}()

	err = cmd.Wait()
	close(exited)
	for i := 0; i < streams; i++ {
		select {
		case <-copied:
		case <-time.After(time.Second):
		}
	}
	ex := execExit{}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			ex.Signal = int(ws.Signal())
			ex.Code = 128 + ex.Signal
		} else {
			ex.Code = ee.ExitCode()
		}
	} else if err != nil {
		ex.Code = 1
	}
	say("exec %s ended: %d", tool, ex.Code)
	b, _ = json.Marshal(ex)
	out.send('x', b)
}

func execPump(r io.Reader, out *frameOut, t byte) {
	buf := make([]byte, 32*1024)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			out.send(t, append([]byte(nil), buf[:n]...))
		}
		if err != nil {
			return
		}
	}
}

// cvOpenURL is GH_BROWSER: the agent started as /run/cv/bin/cv-open-url.
func cvOpenURL() {
	if len(os.Args) < 2 {
		os.Exit(2)
	}
	c, err := net.Dial("unix", os.Getenv("CV_OPEN_URL_SOCK"))
	if err != nil {
		os.Stderr.WriteString("cv-open-url: no Mac to open " + os.Args[1] + "\n")
		os.Exit(1)
	}
	c.Write([]byte(os.Args[1]))
	c.Close()
}
