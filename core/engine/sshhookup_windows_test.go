//go:build windows

package engine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sys/windows"

	"github.com/dlebee/credential-vault/apps/windows/link"
)

// Windows' own ssh logs in through the config and the pipe of the switch, and
// not when the vault's agent is gone or the server was not chosen.
func TestSSHHookupWithWindowsOpenSSH(t *testing.T) {
	bin := filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH", "ssh.exe")
	if _, err := os.Stat(bin); err != nil {
		t.Skip("Windows' OpenSSH Client is not installed")
	}
	r := newSSHRig(t)
	keyring := agent.NewKeyring()
	var keys []ssh.PublicKey
	for range 7 { // more than a server lets a client try
		pub, private, _ := ed25519.GenerateKey(rand.Reader)
		if err := keyring.Add(agent.AddedKey{PrivateKey: private}); err != nil {
			t.Fatal(err)
		}
		k, _ := ssh.NewPublicKey(pub)
		keys = append(keys, k)
	}
	mine := keys[len(keys)-1]

	sock := r.e.sshSocket("work")
	if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _ = agent.ServeAgent(keyring, c) }()
		}
	}()

	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	var pipe io.Closer
	r.e.agentPipe = func(name, socket string, open bool) (err error) {
		if !open {
			if pipe != nil {
				err, pipe = pipe.Close(), nil
			}
			return err
		}
		if pipe == nil {
			pipe, err = link.Relay(`\\.\pipe\`+name, me.User.Sid.String(), socket)
		}
		return err
	}

	addr := echoServer(t, mine)
	host, port, _ := net.SplitHostPort(addr)
	r.write("Host one ONE other\r\n\tHostName " + host + "\r\n\tPort " + port + "\r\n\tUser me\r\n\tStrictHostKeyChecking no\r\n\tUserKnownHostsFile " +
		filepath.ToSlash(filepath.Join(r.home, "known_hosts")) + "\r\n")
	before := r.read(r.config())
	login := func(name string) (string, time.Duration, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		start := time.Now()
		out, err := exec.CommandContext(ctx, bin, "-F", r.config(), "-o", "BatchMode=yes", name, "hello").CombinedOutput()
		return string(out), time.Since(start), err
	}
	r.want(r.call("work", "on", sshHost{"one", "key", sshPublic(mine)}), `"state":"on"`)
	if out, took, err := login("one"); err != nil || !strings.Contains(out, "you said hello") {
		cfg, _ := exec.Command(bin, "-F", r.config(), "-G", "one").CombinedOutput()
		t.Fatalf("ssh one: %v after %s\n%s\n%s", err, took, out, cfg)
	}
	if out, _, err := login("ONE"); err != nil {
		t.Fatalf("in capitals: %v: %s", err, out)
	}
	if out, _, err := login("other"); err == nil {
		t.Fatalf("a server that was not chosen: %s", out)
	}
	_ = ln.Close() // the vault is locked
	if out, took, err := login("one"); err == nil || took > 10*time.Second {
		t.Fatalf("locked: %v after %s: %s", err, took, out)
	}
	r.want(r.call("work", "off"), `"state":"off"`)
	if pipe != nil || r.read(r.config()) != before {
		t.Fatalf("left behind: pipe %v, config\n%s", pipe != nil, r.read(r.config()))
	}
}

// echoServer lets key in, and says what it was asked to run.
func echoServer(t *testing.T, key ssh.PublicKey) string {
	t.Helper()
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	hs, _ := ssh.NewSignerFromKey(hk)
	cfg := &ssh.ServerConfig{MaxAuthTries: 3, PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if bytes.Equal(k.Marshal(), key.Marshal()) {
			return nil, nil
		}
		return nil, errors.New("no")
	}}
	cfg.AddHostKey(hs)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	serve := func(c net.Conn) {
		defer c.Close()
		conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			return
		}
		defer conn.Close()
		go ssh.DiscardRequests(reqs)
		for nc := range chans {
			ch, in, err := nc.Accept()
			if err != nil {
				return
			}
			go func() {
				for req := range in {
					_ = req.Reply(req.Type == "exec", nil)
					if req.Type == "exec" {
						_, _ = io.WriteString(ch, "you said "+string(req.Payload[4:])+"\n")
						_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ C uint32 }{0}))
						_ = ch.Close()
					}
				}
			}()
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return ln.Addr().String()
}
