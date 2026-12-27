//go:build darwin && cgo

package vz

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A listener made before Start moves to the next VM when a start is done
// again: whoever waits in Accept gets the next VM's connections, not an
// error.
func TestHostListenerMovesToTheNextVM(t *testing.T) {
	dir, err := os.MkdirTemp("", "cvl")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	listenAt := func(name string) func() (net.Listener, error) {
		return func() (net.Listener, error) { return net.Listen("unix", filepath.Join(dir, name)) }
	}
	l := newHostListener(7, nil)
	type got struct {
		c   net.Conn
		err error
	}
	accepted := make(chan got, 1)
	go func() {
		c, err := l.Accept()
		accepted <- got{c, err}
	}()

	if err := l.bindWith(listenAt("first")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // let Accept reach the first VM
	l.unbind()
	select {
	case g := <-accepted:
		t.Fatalf("Accept ended when the first VM went away: %v, %v", g.c, g.err)
	case <-time.After(100 * time.Millisecond):
	}
	if err := l.bindWith(listenAt("second")); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("unix", filepath.Join(dir, "second"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case g := <-accepted:
		if g.err != nil {
			t.Fatal(g.err)
		}
		g.c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("the next VM's connection was not accepted")
	}

	// Close ends a waiting Accept, bound or not.
	go func() {
		c, err := l.Accept()
		accepted <- got{c, err}
	}()
	l.unbind()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case g := <-accepted:
		if g.err == nil {
			t.Fatal("Accept on a closed listener returned a connection")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Accept outlived Close")
	}
	if err := l.bindWith(listenAt("third")); err == nil {
		t.Fatal("a closed listener was bound")
	}
}
