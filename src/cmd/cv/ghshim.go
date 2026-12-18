package main

// The shim: this binary linked as ~/.cv/bin/gh (clipath.go puts that folder
// first on the Terminal's PATH). It asks the engine to run the command in
// the vault that holds the GitHub CLI and makes it look local: the same
// stdout, stderr and exit code; the terminal in raw mode while a TTY
// command runs, window resizes and signals passed on; GitHub's device page
// opened on the Mac. When credential-vault isn't running or no vault has
// the GitHub CLI, it runs the Mac's own gh, as if it weren't there.

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/term"
)

// streamedTool: the name this binary runs as when it is a shim.
func streamedTool(argv0 string) string {
	t := filepath.Base(argv0)
	if _, ok := streamTools[t]; ok {
		return t
	}
	return ""
}

// macTool finds the Mac's own copy: the next one on PATH that isn't this
// binary (and isn't in the shim folder).
func macTool(tool string) string {
	self, _ := os.Executable()
	self, _ = filepath.EvalSymlinks(self)
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if d == "" || realPath(d) == realPath(shimDir()) {
			continue
		}
		p := filepath.Join(d, tool)
		r, err := filepath.EvalSymlinks(p)
		if err != nil || r == self {
			continue
		}
		if st, err := os.Stat(r); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

func passThrough(tool string, args []string, stderr io.Writer) int {
	p := macTool(tool)
	if p == "" {
		fmt.Fprintf(stderr, "%s: no vault has it unlocked, and it isn't installed on this Mac\n", tool)
		return 127
	}
	err := syscall.Exec(p, append([]string{tool}, args...), os.Environ())
	fmt.Fprintln(stderr, tool+":", err)
	return 126
}

// openURLOnMac opens GitHub's device page in the Mac's browser. Tests set
// CV_SHIM_URL_LOG to record the URL instead (no browser).
func openURLOnMac(u string) {
	if logf := os.Getenv("CV_SHIM_URL_LOG"); logf != "" {
		if f, err := os.OpenFile(logf, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			fmt.Fprintln(f, u)
			f.Close()
		}
		return
	}
	exec.Command("/usr/bin/open", u).Run()
}

func runShim(tool string, args []string, stdin *os.File, stdout, stderr *os.File) int {
	c, err := net.Dial("unix", execSockPath())
	if err != nil {
		return passThrough(tool, args, stderr)
	}
	defer c.Close()
	w := &framer{w: c}
	tty := term.IsTerminal(int(stdin.Fd())) && term.IsTerminal(int(stdout.Fd()))
	h := execHello{Tool: tool, Args: args, TTY: tty, Term: os.Getenv("TERM"), Vault: os.Getenv("CV_VAULT"), Env: map[string]string{}}
	h.Cwd, _ = os.Getwd()
	if tty {
		if cols, rows, err := term.GetSize(int(stdout.Fd())); err == nil {
			h.Rows, h.Cols = uint16(rows), uint16(cols)
		}
	}
	for k := range streamEnvAllow { // nothing else leaves the shim
		if v, ok := os.LookupEnv(k); ok {
			h.Env[k] = v
		}
	}
	w.sendJSON('h', h)
	t, b, err := readFrameFrom(c)
	if err != nil || t != 'a' {
		fmt.Fprintln(stderr, "credential-vault: no answer from the app")
		return 1
	}
	var ans execAnswer
	json.Unmarshal(b, &ans)
	if ans.Pass {
		c.Close()
		return passThrough(tool, args, stderr)
	}
	if !ans.OK {
		fmt.Fprintln(stderr, "credential-vault:", ans.Error)
		return 1
	}

	if tty {
		fd := int(stdin.Fd())
		if old, err := term.MakeRaw(fd); err == nil {
			defer term.Restore(fd, old)
		}
		winch := make(chan os.Signal, 1)
		signal.Notify(winch, syscall.SIGWINCH)
		defer signal.Stop(winch)
		go func() {
			for range winch {
				if cols, rows, err := term.GetSize(int(stdout.Fd())); err == nil {
					p := make([]byte, 4)
					p[0], p[1], p[2], p[3] = byte(rows>>8), byte(rows), byte(cols>>8), byte(cols)
					w.send('w', p)
				}
			}
		}()
	} else {
		// No terminal of its own: Ctrl-C reaches the shim as a signal.
		sigs := make(chan os.Signal, 1)
		signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
		defer signal.Stop(sigs)
		go func() {
			for s := range sigs {
				w.send('s', []byte{byte(s.(syscall.Signal))})
			}
		}()
	}
	go func() { // stdin → vault
		buf := make([]byte, 32*1024)
		for {
			n, err := stdin.Read(buf)
			if n > 0 {
				if w.send('d', append([]byte(nil), buf[:n]...)) != nil {
					return
				}
			}
			if err != nil {
				w.send('e', nil)
				return
			}
		}
	}()
	for {
		t, b, err := readFrameFrom(c)
		if err != nil {
			fmt.Fprintln(stderr, "\r\ncredential-vault: the vault closed the command (did it lock?)")
			return 1
		}
		switch t {
		case 'o':
			stdout.Write(b)
		case 'r':
			stderr.Write(b)
		case 'u':
			u := strings.TrimSpace(string(b))
			if okURL(u, streamTools[tool].URLHosts) { // checked by the engine too
				openURLOnMac(u)
			}
		case 'x':
			var ex struct {
				Code int `json:"code"`
			}
			json.Unmarshal(b, &ex)
			return ex.Code
		}
	}
}
