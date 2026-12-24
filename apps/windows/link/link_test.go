//go:build windows

package link

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func pair(t *testing.T, h Handler, onMsg func([]byte)) (server, client *Peer, who *Caller) {
	t.Helper()
	name := fmt.Sprintf(`\\.\pipe\cv-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	ln, err := Listen(name, "IU")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err := Listen(name, "IU"); err == nil {
		t.Fatal("the pipe's name was taken twice")
	}
	got := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			close(got)
			return
		}
		var b [1]byte
		_, _ = c.Read(b[:])
		got <- c
	}()
	c, err := Dial(context.Background(), name, func(c net.Conn) error {
		pid, err := serverPID(c)
		if err != nil || pid != uint32(os.Getpid()) {
			return fmt.Errorf("server %d, %v", pid, err)
		}
		if FromService("LanmanWorkstation")(c) == nil {
			return errors.New("this test passed for a Windows service")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	s := <-got
	if who, err = Who(s); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(who.Close)
	if server, err = NewPeer(s, true, h, onMsg); err != nil {
		t.Fatal(err)
	}
	if client, err = NewPeer(c, false, nil, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(server.Close)
	t.Cleanup(client.Close)
	return server, client, who
}

func TestCaller(t *testing.T) {
	_, _, who := pair(t, nil, nil)
	me, err := user(windows.GetCurrentProcessToken())
	if err != nil {
		t.Fatal(err)
	}
	exe, _ := os.Executable()
	home, _ := os.UserHomeDir()
	if !who.SID.Equals(me) || !SameFile(who.Exe, exe) || !SameFile(who.Home, home) {
		t.Fatalf("%+v", who)
	}
	if SameFile(who.Exe, `C:\Windows\System32\cmd.exe`) {
		t.Fatal("two programs are one")
	}
	file := filepath.Join(t.TempDir(), "x")
	if err := who.Do(func() error { return os.WriteFile(file, []byte("hi"), 0o600) }); err != nil {
		t.Fatal(err)
	}
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok); !errors.Is(err, windows.ERROR_NO_TOKEN) {
		t.Fatalf("still acting as the person: %v", err)
	}
}

func TestCallAndCancel(t *testing.T) {
	stopped := make(chan struct{})
	server, client, _ := pair(t, func(ctx context.Context, op string, in json.RawMessage) (any, error) {
		switch op {
		case "echo":
			return in, nil
		case "wait":
			<-ctx.Done()
			close(stopped)
			return nil, ctx.Err()
		}
		return nil, errors.New("no such thing")
	}, nil)
	big := make([]byte, 3<<20)
	var back []byte
	if err := client.Call(context.Background(), "echo", big, &back); err != nil || len(back) != len(big) {
		t.Fatal(err, len(back))
	}
	var r Remote
	if err := client.Call(context.Background(), "x", nil, nil); !errors.As(err, &r) || r.Text != "no such thing" {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := client.Call(ctx, "wait", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	case <-time.After(3 * time.Second):
		t.Fatal("the other side was not told")
	}
	res := make(chan error, 1)
	go func() { res <- server.Call(context.Background(), "x", nil, nil) }()
	if err := <-res; err == nil {
		t.Fatal("answered by nobody")
	}
	client.Close()
	<-server.Done()
	if err := server.Call(context.Background(), "x", nil, nil); !errors.Is(err, ErrGone) {
		t.Fatal(err)
	}
}

func TestMessagesInOrder(t *testing.T) {
	const n = 5000
	got := make(chan string, n)
	_, client, _ := pair(t, nil, func(b []byte) { got <- string(b) })
	for i := 0; i < n; i++ {
		if err := client.Send([]byte(fmt.Sprint(i))); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < n; i++ {
		if s := <-got; s != fmt.Sprint(i) {
			t.Fatalf("message %d is %s", i, s)
		}
	}
}
