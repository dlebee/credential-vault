package main

// Git on the Mac uses SSH keys that live only in a vault (lab e12): for each
// vault with the git provider, a unix socket ~/.cv/agent/<vault>.sock (folder
// 0700, socket 0600) speaks the ssh-agent protocol by forwarding to the
// vault's agent over vsock. Point SSH_AUTH_SOCK at it. While the vault is
// locked the socket refuses at once, so ssh fails fast.

import (
	"io"
	"net"
	"os"
	"path/filepath"

	"github.com/dlebee/credential-vault/src/core/vault"
)

func agentSocket(name string) string { return filepath.Join(vault.Home(), "agent", name+".sock") }

// syncAgents opens or closes agent sockets to match the vaults. Holds e.mu.
func (e *engine) syncAgents(list []vault.Status) {
	want := map[string]bool{}
	for _, s := range list {
		for _, p := range s.Providers {
			if p == "git" {
				want[s.Name] = true
			}
		}
	}
	for name, ln := range e.agents {
		if !want[name] {
			ln.Close()
			os.Remove(agentSocket(name))
			delete(e.agents, name)
		}
	}
	for name := range want {
		if _, ok := e.agents[name]; ok {
			continue
		}
		dir := filepath.Dir(agentSocket(name))
		os.MkdirAll(dir, 0o700)
		os.Chmod(dir, 0o700)
		os.Remove(agentSocket(name))
		ln, err := net.Listen("unix", agentSocket(name))
		if err != nil {
			continue
		}
		os.Chmod(agentSocket(name), 0o600)
		e.agents[name] = ln
		go e.serveAgent(name, ln)
	}
}

func (e *engine) serveAgent(name string, ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			e.mu.Lock()
			v, ok := e.vms[name]
			e.mu.Unlock()
			if !ok {
				return // locked: ssh sees no keys and fails fast
			}
			release, ok := v.Acquire()
			if !ok {
				return
			}
			defer release()
			a, err := v.SSHAgent()
			if err != nil {
				return
			}
			defer a.Close()
			done := make(chan struct{})
			go func() { io.Copy(a, c); close(done) }()
			io.Copy(c, a)
			c.Close()
			<-done
		}()
	}
}

func (e *engine) stopAgents() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for name, ln := range e.agents {
		ln.Close()
		os.Remove(agentSocket(name))
	}
	e.agents = map[string]net.Listener{}
}
