package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
)

func TestAgentHoldsKeyRealAgent(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "cva")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	if err := os.MkdirAll(filepath.Join(dir, "sockets", "prod", "git"), 0o700); err != nil {
		t.Fatal(err)
	}
	sock := GitSSHSocket(dir, "prod")
	key := filepath.Join(dir, "id_ed25519")
	if out, err := exec.Command("ssh-keygen", "-t", "ed25519", "-f", key, "-N", "", "-C", "cv-test").CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}

	agent := exec.Command("ssh-agent", "-D", "-a", sock)
	agent.Env = append(os.Environ(), "SSH_AUTH_SOCK=", "SSH_AGENT_PID=")
	if err := agent.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = agent.Process.Kill()
		_, _ = agent.Process.Wait()
	})

	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ssh-agent socket did not appear")
		}
		time.Sleep(20 * time.Millisecond)
	}

	add := exec.Command("ssh-add", key)
	add.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock, "SSH_AGENT_PID=")
	if out, err := add.CombinedOutput(); err != nil {
		t.Fatalf("ssh-add: %v\n%s", err, out)
	}

	held, err := AgentHoldsKey(context.Background(), sock, strings.TrimSpace(string(pub)))
	if err != nil {
		t.Fatal(err)
	}
	if !held {
		t.Fatal("agent should hold the added key")
	}

	other := filepath.Join(dir, "other")
	if out, err := exec.Command("ssh-keygen", "-t", "ed25519", "-f", other, "-N", "", "-C", "other").CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen other: %v\n%s", err, out)
	}
	otherPub, err := os.ReadFile(other + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	held, err = AgentHoldsKey(context.Background(), sock, strings.TrimSpace(string(otherPub)))
	if err != nil {
		t.Fatal(err)
	}
	if held {
		t.Fatal("agent should not hold a key that was not added")
	}

	h := &Handler{
		Root: dir,
		Engine: &stubEngine{vaults: []engine.Vault{
			{Name: "prod", State: "open"},
		}},
	}
	got, err := h.SSHAgentFor(context.Background(), strings.TrimSpace(string(pub)))
	if err != nil {
		t.Fatal(err)
	}
	if got != sock {
		t.Fatalf("socket %q want %q", got, sock)
	}
}
