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
	"syscall"
	"time"

	"github.com/dlebee/credential-vault/src/core/vault"
	"golang.org/x/term"
)

const shellIdle = 15 * time.Minute

func socketPath() string { return filepath.Join(vault.Home(), "run", "engine.sock") }

// serveShells runs in the engine: one goroutine per `cv shell` client.
func (e *engine) serveShells(stop chan struct{}) {
	dir := filepath.Dir(socketPath())
	os.MkdirAll(dir, 0o700)
	os.Chmod(dir, 0o700)
	os.Remove(socketPath())
	ln, err := net.Listen("unix", socketPath())
	if err != nil {
		return
	}
	os.Chmod(socketPath(), 0o600)
	go func() { <-stop; ln.Close(); os.Remove(socketPath()) }()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go e.shellClient(c)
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
	if err := vault.Verify(req.Vault, fmt.Sprintf("open a shell in vault %s", req.Vault)); err != nil {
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
