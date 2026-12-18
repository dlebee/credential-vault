package main

// The shell path: `cv shell <vault>` (run in Terminal by the app) connects to
// the engine's private socket, ~/.cv/run/engine.sock (folder 0700). The
// engine asks for a fresh Touch ID, then splices the connection to the
// vault's shell service. Every command run is audited by the engine.

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/dlebee/credential-vault/src/core/vault"
	"golang.org/x/term"
)

const shellIdle = 15 * time.Minute

func socketPath() string { return filepath.Join(vault.Home(), "run", "engine.sock") }

// socketCheckEvery is how often the serving engine checks that its socket
// is still there and still its own.
var socketCheckEvery = 3 * time.Second

// errSocketInUse: another engine answers on the socket; it is left alone.
var errSocketInUse = errors.New("another credential-vault engine is serving this socket")

// listenShellSocket takes the socket at path, unless a live engine answers
// there: a second engine (a test, a stray run) must never steal the socket
// of the one the app is using. A socket file nobody answers on is stale
// and replaced. It returns the listener and the socket file's inode.
func listenShellSocket(path string, create bool) (net.Listener, uint64, error) {
	dir := filepath.Dir(path)
	if create {
		os.MkdirAll(dir, 0o700)
		os.Chmod(dir, 0o700)
	} else if _, err := os.Stat(dir); err != nil {
		return nil, 0, err // the whole home went away: don't make it again
	}
	if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
		c.Close()
		return nil, 0, errSocketInUse
	}
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, 0, err
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false) // removed below, only if it's still ours
	os.Chmod(path, 0o600)
	return ln, inodeOf(path), nil
}

func inodeOf(path string) uint64 {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}

// serveShells runs in the engine: one goroutine per `cv shell` client. The
// socket path is fixed when the engine starts. Every few seconds it checks
// that the path is still its socket (same inode) and listens again if it
// was removed or replaced; on stop it removes the socket only if it is
// still its own.
func (e *engine) serveShells(stop chan struct{}) {
	e.serveSocket(stop, socketPath(), "engine.shell-socket", e.shellClient)
}

// serveSocket is serveShells for any of the engine's sockets: path, its
// audit event name, and the handler for each connection.
func (e *engine) serveSocket(stop chan struct{}, path, event string, handle func(net.Conn)) {
	var mu sync.Mutex
	var ln net.Listener
	var ino uint64
	lastErr := ""
	first := true
	start := func() bool {
		l, i, err := listenShellSocket(path, first)
		first = false
		if err != nil {
			if err.Error() != lastErr { // once per change, not every tick
				record(e.log, event, "", err, map[string]string{"path": path})
			}
			lastErr = err.Error()
			return false
		}
		lastErr = ""
		mu.Lock()
		ln, ino = l, i
		mu.Unlock()
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go handle(c)
			}
		}()
		return true
	}
	start()
	t := time.NewTicker(socketCheckEvery)
	defer t.Stop()
	for {
		select {
		case <-stop:
			mu.Lock()
			if ln != nil {
				ln.Close()
				if inodeOf(path) == ino {
					os.Remove(path)
				}
			}
			mu.Unlock()
			return
		case <-t.C:
			mu.Lock()
			cur, mine := inodeOf(path), ino
			old := ln
			mu.Unlock()
			if old != nil && cur == mine {
				continue
			}
			if old != nil {
				old.Close()
				mu.Lock()
				ln = nil
				mu.Unlock()
			}
			if start() {
				record(e.log, event, "", nil, map[string]string{"event": "socket was missing or replaced; listening again", "path": path})
			}
		}
	}
}

// shellGate refuses a shell in a vault without the Shell plugin: nothing is
// preinstalled (lab e16), so there is no bash until it's added.
func shellGate(name string) string {
	if p, _ := providersOf(name); has(p, "shell") {
		return ""
	}
	return "no shell: vault " + name + " has no Shell plugin. Add it in credential-vault (the + tab) to get bash and its tools."
}

type shellRequest struct {
	Vault string `json:"vault"`
}

func (e *engine) shellClient(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	line, err := br.ReadBytes('\n')
	if err != nil {
		return
	}
	var req shellRequest
	if json.Unmarshal(line, &req) != nil {
		return
	}
	reply := func(msg string) { fmt.Fprintln(c, msg) }
	e.mu.Lock()
	v, ok := e.vms[req.Vault]
	e.mu.Unlock()
	if !ok {
		reply("locked: unlock vault " + req.Vault + " in credential-vault first")
		return
	}
	if msg := shellGate(req.Vault); msg != "" {
		reply(msg)
		return
	}
	if err := vault.Verify(req.Vault, fmt.Sprintf("open a shell in %s", vault.Label(req.Vault))); err != nil {
		record(e.log, "vault.shell", req.Vault, err, nil)
		reply("denied: " + err.Error())
		return
	}
	release, ok := v.Acquire()
	if !ok {
		reply("error: too many connections to this vault at once")
		return
	}
	defer release()
	sh, err := v.Shell()
	if err != nil {
		reply("error: " + err.Error())
		return
	}
	defer sh.Close()
	record(e.log, "vault.shell", req.Vault, nil, map[string]string{"event": "opened"})
	reply("ok")
	t0 := time.Now()
	idle := time.NewTimer(shellIdle)
	done := make(chan struct{}, 2)
	go func() { io.Copy(c, sh); done <- struct{}{} }()
	go func() {
		// Frames from the client: reset the idle timer on each one.
		for {
			var h [5]byte
			if _, err := io.ReadFull(br, h[:]); err != nil {
				break
			}
			n := binary.BigEndian.Uint32(h[1:])
			if n > 1<<20 {
				break
			}
			b := make([]byte, n)
			if _, err := io.ReadFull(br, b); err != nil {
				break
			}
			idle.Reset(shellIdle)
			if _, err := sh.Write(append(h[:], b...)); err != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	reason := "closed"
	select {
	case <-done:
	case <-idle.C:
		reason = fmt.Sprintf("idle for %v", shellIdle)
		fmt.Fprintf(c, "\r\n[credential-vault] shell closed after %v without input\r\n", shellIdle)
	}
	record(e.log, "vault.shell", req.Vault, nil, map[string]string{"event": reason, "duration": time.Since(t0).Round(time.Second).String()})
}

// runShell is `cv shell <vault>`: the terminal side.
func runShell(name string) error {
	c, err := net.Dial("unix", socketPath())
	if err != nil {
		return errors.New("credential-vault isn't running: open the app and unlock the vault first")
	}
	defer c.Close()
	b, _ := json.Marshal(shellRequest{Vault: name})
	c.Write(append(b, '\n'))
	fmt.Fprintf(os.Stderr, "Touch ID: confirm the shell for vault %s…\n", name)
	br := bufio.NewReader(c)
	status, err := br.ReadString('\n')
	if err != nil {
		return errors.New("the engine closed the connection")
	}
	if status != "ok\n" {
		return errors.New(status[:len(status)-1])
	}
	fd := int(os.Stdin.Fd())
	cols, rows, _ := term.GetSize(fd)
	frame := func(t byte, p []byte) {
		h := make([]byte, 5, 5+len(p))
		h[0] = t
		binary.BigEndian.PutUint32(h[1:], uint32(len(p)))
		c.Write(append(h, p...))
	}
	initMsg, _ := json.Marshal(map[string]any{"unix": time.Now().Unix(), "rows": rows, "cols": cols, "term": os.Getenv("TERM")})
	frame('i', initMsg)
	old, err := term.MakeRaw(fd)
	if err != nil {
		return err
	}
	defer term.Restore(fd, old)
	fmt.Printf("\r\nShell in vault %s. Every command is logged. Type exit to leave.\r\n", name)
	winch := make(chan os.Signal, 1)
	signal.Notify(winch, syscall.SIGWINCH)
	go func() {
		for range winch {
			if w, h, err := term.GetSize(fd); err == nil {
				p := make([]byte, 4)
				binary.BigEndian.PutUint16(p, uint16(h))
				binary.BigEndian.PutUint16(p[2:], uint16(w))
				frame('w', p)
			}
		}
	}()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 {
				frame('d', buf[:n])
			}
			if err != nil {
				return
			}
		}
	}()
	io.Copy(os.Stdout, br)
	return nil
}
