//go:build windows

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/dlebee/credential-vault/core/winsec"
)

func privateDir(p string) error { return winsec.MakePrivateDir(p) }

// TestSignThroughVaultAgent signs as git does, with Windows' own ssh-keygen
// and a key that only the vault's agent holds.
func TestSignThroughVaultAgent(t *testing.T) {
	cv := buildHelper(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ring := agent.NewKeyring()
	if err := ring.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	dir := shortDir(t)
	sock := filepath.Join(dir, "ssh")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _ = agent.ServeAgent(ring, c); _ = c.Close() }()
		}
	}()
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
	pubFile, text := filepath.Join(dir, "key.pub"), filepath.Join(dir, "commit")
	for p, s := range map[string]string{pubFile: line, text: "a commit", filepath.Join(dir, "allowed"): "me@example.com " + line} {
		if err := os.WriteFile(p, []byte(s+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	startFakeApp(t, &fakeApp{agentSock: sock})
	if out, err := exec.Command(cv, "-Y", "sign", "-n", "git", "-f", pubFile, text).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	c := exec.Command(cv, "-Y", "verify", "-n", "git", "-f", filepath.Join(dir, "allowed"), "-I", "me@example.com", "-s", text+".sig")
	c.Stdin = strings.NewReader("a commit\n")
	if out, err := c.CombinedOutput(); err != nil || !strings.Contains(string(out), "Good") {
		t.Fatalf("%v\n%s", err, out)
	}
	c = exec.Command(cv, "-Y", "verify", "-n", "git", "-f", filepath.Join(dir, "allowed"), "-I", "me@example.com", "-s", text+".sig")
	c.Stdin = strings.NewReader("another commit\n")
	if c.Run() == nil {
		t.Fatal("a wrong signature passed, or its exit code was lost")
	}
}
