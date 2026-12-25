//go:build windows && testbuild

package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/dlebee/credential-vault/apps/windows/keys"
	"github.com/dlebee/credential-vault/apps/windows/keys/ctap"
)

// simulated uses the keys of github.com/dlebee/fido2-simulator as security
// keys while it runs in its usual folder. Without it, and for Windows Hello,
// everything is real. TEST BUILDS ONLY (apps/windows/build -test).
type simulated struct {
	real keys.Desk
	dir  string
}

func testKeys(real keys.Desk) keys.Desk {
	home, err := os.UserHomeDir()
	if err != nil {
		return real
	}
	return &simulated{real, filepath.Join(home, ".fido2-simulator", "keys")}
}

func (s *simulated) desk(kind string) keys.Desk {
	if kind != keys.Key {
		return s.real
	}
	c, err := net.DialTimeout("unix", filepath.Join(s.dir, "control.ctl"), time.Second)
	if err != nil {
		return s.real
	}
	_ = c.Close()
	return &ctap.Desk{Dir: s.dir}
}

func (s *simulated) Make(ctx context.Context, r keys.MakeRequest) (keys.MakeResult, error) {
	return s.desk(r.Kind).Make(ctx, r)
}

func (s *simulated) Get(ctx context.Context, r keys.GetRequest) (keys.GetResult, error) {
	return s.desk(r.Kind).Get(ctx, r)
}

func (s *simulated) Ready(ctx context.Context, kind, rp string, without [][]byte) error {
	return s.desk(kind).Ready(ctx, kind, rp, without)
}
