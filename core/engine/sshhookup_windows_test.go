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
	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/core/winsec"
)

// Windows' own ssh logs in through the config and the pipe of the switch, and
// not when the vault's agent is gone or the server was not chosen.
func TestSSHHookupWithWindowsOpenSSH(t *testing.T) {
	bin := filepath.Join(os.Getenv("SystemRoot"), "System32", "OpenSSH", "ssh.exe")
	if _, err := os.Stat(bin); err != nil {
		t.Skip("Windows' OpenSSH Client is not installed")
	}
	r := newSSHRig(t)
	short, err := os.MkdirTemp("", "cv") // a socket's path has at most 108 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	r.e.root = short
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
	icacls := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
			t.Fatalf("icacls %v: %v %s", args, err, out)
		}
	}
	// The folder lets others in, the person's config does not.
	icacls(filepath.Dir(r.config()), "/grant", "*S-1-5-32-545:(OI)(CI)(M)")
	icacls(r.config(), "/inheritance:r", "/grant:r", "*"+me.User.Sid.String()+":(F)")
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

	// An update of the app: the files are as an earlier build left them, open
	// to whoever the folder lets in, and the switch is on.
	ours, asked := r.e.sshDir(r.home), len(r.asks)
	icacls(ours, "/reset", "/T")
	_ = pipe.Close()
	pipe = nil
	keys2 := statemac.New()
	if err := keys2.SetMaster([]byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	r.e = &Engine{root: short, keys: keys2, home: r.e.home, agentPipe: r.e.agentPipe}
	if out, _, err := login("one"); err == nil || !strings.Contains(out, "ermissions") {
		t.Fatalf("ssh takes a config that others can change: this tests nothing: %v: %s", err, out)
	}
	r.want(r.call("work", "sync", sshHost{"one", "key", sshPublic(mine)}), `"state":"on"`) // the first unlock
	if len(r.asks) != asked {
		t.Fatalf("the update asked again: %v", r.asks[asked:])
	}
	for _, f := range files(ours) {
		if err := winsec.CheckPrivate(filepath.Join(ours, f)); err != nil {
			t.Fatal(err)
		}
	}
	if out, _, err := login("one"); err != nil || !strings.Contains(out, "you said hello") {
		t.Fatalf("after the update: %v: %s", err, out)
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

// A person's config keeps its own access rights when the switch goes on and
// off, also in a folder that lets others in. ssh takes no config that others
// can change, so what the app makes there is for the person only.
func TestSSHHookupKeepsAccessRights(t *testing.T) {
	const users = "*S-1-5-32-545"
	me, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	icacls := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
			t.Fatalf("icacls %v: %v %s", args, err, out)
		}
	}
	rights := func(path string) string {
		t.Helper()
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		return sd.String()
	}
	for name, set := range map[string][]string{
		"private":         {"/inheritance:r", "/grant:r", "*" + me.User.Sid.String() + ":(F)"},
		"folder's":        nil,
		"folder's + more": {"/grant", "*S-1-5-19:(R)"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newSSHRig(t)
			dir := filepath.Dir(r.config())
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			icacls(dir, "/grant", users+":(OI)(CI)(M)")
			r.write("Host other\r\n")
			if set != nil {
				icacls(append([]string{r.config()}, set...)...)
			}
			before, ours := rights(r.config()), r.e.sshDir(r.home)
			for range 2 {
				one := testHost(t, "one", "key")
				r.want(r.call("work", "on", one), `"state":"on"`)
				if got := rights(r.config()); got != before {
					t.Fatalf("on: %s, was %s", got, before)
				}
				private := func(when string) {
					t.Helper()
					made := files(ours)
					if len(made) != 2 {
						t.Fatalf("%s: %v", when, made)
					}
					for _, f := range made {
						if err := winsec.CheckPrivate(filepath.Join(ours, f)); err != nil {
							t.Fatalf("%s: %v", when, err)
						}
					}
				}
				private("on")
				// As an earlier build left it: open to whoever the folder lets in.
				icacls(ours, "/reset", "/T")
				if winsec.CheckPrivate(filepath.Join(ours, "config")) == nil {
					t.Fatal("the folder lets nobody in: this tests nothing")
				}
				r.want(r.call("work", "sync", one), `"state":"on"`)
				private("after an earlier build")
				r.want(r.call("work", "off"), `"state":"off"`)
				if got := rights(r.config()); got != before || r.read(r.config()) != "Host other\r\n" {
					t.Fatalf("off: %s, was %s", got, before)
				}
			}
		})
	}
	t.Run("moved here", func(t *testing.T) {
		// It has entries of a folder it is no longer in.
		r := newSSHRig(t)
		dir, from := filepath.Dir(r.config()), t.TempDir()
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		icacls(dir, "/grant", users+":(OI)(CI)(M)")
		icacls(from, "/inheritance:r", "/grant:r", "*"+me.User.Sid.String()+":(OI)(CI)(F)")
		if err := errors.Join(os.WriteFile(filepath.Join(from, "config"), []byte("Host other\r\n"), 0o600), os.Rename(filepath.Join(from, "config"), r.config())); err != nil {
			t.Fatal(err)
		}
		for _, op := range []string{"on", "off"} {
			r.want(r.call("work", op, testHost(t, "one", "key")), `"state":"`+op+`"`)
			if err := winsec.CheckPrivate(r.config()); err != nil {
				t.Fatalf("%s: %v", op, err)
			}
		}
	})
	t.Run("held open", func(t *testing.T) {
		// Whoever has a file of the open folder still open writes to that one,
		// not to the one ssh reads.
		r := newSSHRig(t)
		if err := os.MkdirAll(filepath.Dir(r.config()), 0o700); err != nil {
			t.Fatal(err)
		}
		icacls(filepath.Dir(r.config()), "/grant", users+":(OI)(CI)(M)")
		one, ours := testHost(t, "one", "key"), r.e.sshDir(r.home)
		r.want(r.call("work", "on", one), `"state":"on"`)
		icacls(ours, "/reset", "/T")
		p, err := windows.UTF16PtrFromString(filepath.Join(ours, "config"))
		if err != nil {
			t.Fatal(err)
		}
		held, err := windows.CreateFile(p, windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		r.want(r.call("work", "sync", one), `"state":"on"`)
		_, _ = windows.Write(held, []byte("Host *\n"))
		_ = windows.CloseHandle(held)
		if got := r.read(filepath.Join(ours, "config")); !strings.HasPrefix(got, "# Written by") {
			t.Fatalf("the app's config:\n%s", got)
		}
	})
	t.Run("a link for the app's folder", func(t *testing.T) {
		r := newSSHRig(t)
		if err := os.MkdirAll(filepath.Dir(r.config()), 0o700); err != nil {
			t.Fatal(err)
		}
		target := t.TempDir()
		if err := os.WriteFile(filepath.Join(target, "config"), []byte("mine"), 0o600); err != nil {
			t.Fatal(err)
		}
		link := r.e.sshDir(r.home)
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
			t.Fatalf("mklink: %v %s", err, out)
		}
		t.Cleanup(func() { _ = os.Remove(link) })
		r.want(r.call("work", "on", testHost(t, "one", "key")), "is a link or not a folder")
		if got := files(target); len(got) != 1 || r.read(filepath.Join(target, "config")) != "mine" {
			t.Fatalf("where the link leads: %v", got)
		}
	})
	t.Run("something else in the app's folder", func(t *testing.T) {
		r := newSSHRig(t)
		notes := filepath.Join(r.e.sshDir(r.home), "notes.txt")
		if err := errors.Join(os.MkdirAll(filepath.Dir(notes), 0o700), os.WriteFile(notes, nil, 0o600)); err != nil {
			t.Fatal(err)
		}
		icacls(filepath.Dir(notes), "/grant", users+":(OI)(CI)(M)")
		r.want(r.call("work", "on", testHost(t, "one", "key")), "notes.txt in it is not the app's")
		if _, err := os.Stat(notes); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("no config yet", func(t *testing.T) {
		r := newSSHRig(t)
		if err := os.MkdirAll(filepath.Dir(r.config()), 0o700); err != nil {
			t.Fatal(err)
		}
		icacls(filepath.Dir(r.config()), "/grant", users+":(OI)(CI)(M)")
		r.want(r.call("work", "on", testHost(t, "one", "key")), `"state":"on"`)
		if err := winsec.CheckPrivate(r.config()); err != nil {
			t.Fatal(err)
		}
	})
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
