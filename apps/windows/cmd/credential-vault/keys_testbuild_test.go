//go:build windows && testbuild

package main

import (
	"errors"
	"net"
	"path/filepath"
	"testing"

	"github.com/dlebee/credential-vault/apps/windows/keys"
	"github.com/dlebee/credential-vault/apps/windows/webauthn"
)

func TestSimulatedKeys(t *testing.T) {
	real := &webauthn.Desk{}
	s := &simulated{real, t.TempDir()}
	if s.desk(keys.Key) != keys.Desk(real) {
		t.Fatal("no simulator runs, yet it is used")
	}
	l, err := net.Listen("unix", filepath.Join(s.dir, "control.ctl"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if s.desk(keys.Hello) != keys.Desk(real) || s.desk(keys.Key) == keys.Desk(real) {
		t.Fatal("the simulator is for security keys only")
	}
	if err := s.Ready(t.Context(), keys.Key, "x", nil); !errors.Is(err, keys.ErrNone) {
		t.Fatal(err) // nothing is plugged in
	}
}
