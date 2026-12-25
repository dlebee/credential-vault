package sockend

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// pair is a connection with conn on one side, on every system.
func pair(t *testing.T) (*conn, *net.UnixConn) {
	t.Helper()
	dir, err := os.MkdirTemp("", "se") // short: socket paths have a limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a, err := net.Dial("unix", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return &conn{UnixConn: a.(*net.UnixConn)}, b.(*net.UnixConn)
}

func TestReadOutlastsAskingAnew(t *testing.T) {
	t.Parallel()
	c, far := pair(t)
	go func() {
		time.Sleep(again + again/2)
		_, _ = far.Write([]byte("late"))
		far.Close()
	}()
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "late" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestCallersDeadline(t *testing.T) {
	t.Parallel()
	for _, wait := range []time.Duration{-time.Second, again / 4, again + again/4} {
		c, _ := pair(t)
		start := time.Now()
		if err := c.SetDeadline(start.Add(wait)); err != nil {
			t.Fatal(err)
		}
		_, err := c.Read(make([]byte, 1))
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("%v: %v", wait, err)
		}
		if took := time.Since(start); took < wait {
			t.Fatalf("%v: ended after %v", wait, took)
		}
	}
}

// A deadline set while a read waits ends that read, as on a plain socket.
func TestDeadlineDuringRead(t *testing.T) {
	t.Parallel()
	c, _ := pair(t)
	ended := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 1)); ended <- err }()
	time.Sleep(50 * time.Millisecond)
	if err := c.SetReadDeadline(time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ended:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the read goes on")
	}
}

func TestCloseDuringRead(t *testing.T) {
	t.Parallel()
	c, _ := pair(t)
	ended := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 1)); ended <- err }()
	time.Sleep(50 * time.Millisecond)
	c.Close()
	select {
	case err := <-ended:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the read goes on")
	}
}

// Bytes that arrive just as a read asks anew are not lost or doubled.
func TestNothingLostAroundAskingAnew(t *testing.T) {
	t.Parallel()
	c, far := pair(t)
	var want []byte
	go func() {
		for i := range 60 {
			_, _ = far.Write([]byte{byte(i)})
			time.Sleep(again/20 + time.Duration(i%7)*time.Millisecond)
		}
		far.Close()
	}()
	for i := range 60 {
		want = append(want, byte(i))
	}
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("%v %v", got, err)
	}
}
