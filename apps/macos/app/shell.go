package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync"

	"github.com/dlebee/credential-vault/core/appsock"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/spec/wire"
)

// Shell serves `cv shell <vault>`: a terminal from the person's own
// terminal window. Any program running as this user can reach the app
// socket, so each shell opened this way asks for Touch ID first. The vault
// must exist, be open and allow shells: that is checked before anything is
// asked, so a prompt only ever names a vault a shell can open in.
// The socket asks for one shell at a time and pauses these requests after
// a few in a row that were not approved (see appsock.ErrNotApproved).
func (h *Handler) Shell(ctx context.Context, vault string, cols, rows int) (func(io.ReadWriter) error, error) {
	if h == nil || h.Engine == nil {
		return nil, errors.New("engine is not ready")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	eng, ok := h.Engine.(ShellEngine)
	if !ok {
		return nil, errors.New("shells are not available")
	}
	list, err := h.Engine.ListVaults()
	if err != nil {
		return nil, err
	}
	if err := shellRefusal(list, vault); err != nil {
		return nil, err
	}
	if err := eng.Approve(ctx, vault, "Open a shell in vault "+vault+" from a terminal"); err != nil {
		// The socket counts these: it asks for one shell at a time and
		// pauses the requests after a few that were not approved.
		return nil, appsock.ErrNotApproved
	}
	var (
		mu      sync.Mutex
		out     io.Writer
		pending [][]byte
		exit    = make(chan int, 1)
	)
	sink := engine.ShellSink{
		Output: func(p []byte) {
			mu.Lock()
			defer mu.Unlock()
			if out == nil {
				pending = append(pending, append([]byte(nil), p...))
				return
			}
			_ = wire.WriteShellFrame(out, wire.ShellData, p)
		},
		Exit: func(code int) { exit <- code },
	}
	sh, err := eng.OpenShell(ctx, vault, cols, rows, sink)
	if err != nil {
		if errors.Is(err, engine.ErrShellsOff) {
			return nil, errors.New("shells are turned off for vault " + vault + " (turn them on in its Settings tab)")
		}
		return nil, err
	}
	return func(stream io.ReadWriter) error {
		defer sh.Close()
		mu.Lock()
		out = stream
		for _, p := range pending {
			_ = wire.WriteShellFrame(out, wire.ShellData, p)
		}
		pending = nil
		mu.Unlock()
		go func() {
			br := bufio.NewReader(stream)
			for {
				typ, p, err := wire.ReadShellFrame(br)
				if err != nil {
					_ = sh.Close()
					return
				}
				switch typ {
				case wire.ShellData:
					if sh.Write(p) != nil {
						return
					}
				case wire.ShellResize:
					if c, r, err := wire.ParseShellSize(p); err == nil {
						_ = sh.Resize(c, r)
					}
				}
			}
		}()
		code := <-exit
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(int32(code)))
		mu.Lock()
		defer mu.Unlock()
		return wire.WriteShellFrame(stream, wire.ShellExit, b[:])
	}, nil
}

// shellRefusal says why no shell can open in vault, or nil when one can.
func shellRefusal(list []engine.Vault, vault string) error {
	for _, v := range list {
		if v.Name != vault {
			continue
		}
		if v.State != "open" {
			return errors.New("vault " + vault + " is locked")
		}
		if !v.Shells {
			return errors.New("shells are turned off for vault " + vault + " (turn them on in its Settings tab)")
		}
		return nil
	}
	return errors.New("no vault named " + vault)
}
