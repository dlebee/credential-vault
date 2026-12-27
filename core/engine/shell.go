package engine

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/wire"
)

// ErrShellsOff means shells are not allowed in the vault.
var ErrShellsOff = errors.New("shells are turned off for this vault")

// MaxShells is how many shells one vault may have open at once.
const MaxShells = 8

// Shell is one interactive terminal inside an open vault.
type Shell struct {
	// ID names the shell within its vault.
	ID    string
	Vault string

	e    *Engine
	conn net.Conn
	wmu  sync.Mutex
	once sync.Once
	done chan struct{}
}

// ShellSink receives a shell's output and its end. Output is called in
// order from one goroutine; Exit is called once, after the last Output.
// A code of -1 means the shell was closed from this side or the vault
// locked.
type ShellSink struct {
	Output func(data []byte)
	Exit   func(code int)
}

// SetShells turns interactive shells on or off for a vault. Turning them
// on asks for Touch ID. Turning them off closes the vault's open shells.
func (e *Engine) SetShells(ctx context.Context, vault string, allow bool) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := e.vaults.SetShells(ctx, vault, allow); err != nil {
		return err
	}
	if !allow {
		e.closeShells(vault)
	}
	e.emit(Event{Kind: EventVault, Vault: vault, State: "configured"})
	return nil
}

// OpenShell starts a shell in an open vault that allows shells. The first
// shell in a vault installs the shell runtime (bash and the usual tools)
// there. The sink gets the output and the exit.
func (e *Engine) OpenShell(ctx context.Context, vault string, cols, rows int, sink ShellSink) (*Shell, error) {
	if e == nil {
		return nil, errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	allowed, err := e.vaults.ShellsAllowed(vault)
	if err != nil {
		return nil, err
	}
	if !allowed {
		return nil, fmt.Errorf("engine: shell %s: %w", vault, ErrShellsOff)
	}
	sess := e.session(vault)
	if sess == nil {
		return nil, fmt.Errorf("engine: vault %s is locked", vault)
	}
	e.mu.Lock()
	if len(e.shells[vault]) >= MaxShells {
		e.mu.Unlock()
		return nil, fmt.Errorf("engine: vault %s already has %d shells open", vault, MaxShells)
	}
	e.mu.Unlock()
	if cols < 1 || cols > 1000 {
		cols = 80
	}
	if rows < 1 || rows > 1000 {
		rows = 24
	}
	// bash, coreutils and the CA bundle; a no-op when already there.
	if err := e.installRuntimes(ctx, vault, sess.machine, shellRuntimes); err != nil {
		return nil, fmt.Errorf("engine: shell runtime: %w", err)
	}
	conn, err := e.dialAgent(ctx, sess.machine)
	if err != nil {
		return nil, err
	}
	// The agent's answer has a time limit; the shell that follows has none.
	_ = conn.SetDeadline(time.Now().Add(agentQuick))
	if err := writeJSONLine(conn, map[string]any{"op": "shell", "cols": cols, "rows": rows}); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	if err := wire.ReadReply(br); err != nil {
		conn.Close()
		return nil, fmt.Errorf("engine: shell %s: %w", vault, err)
	}
	_ = conn.SetDeadline(time.Time{})

	e.mu.Lock()
	e.shellSeq++
	sh := &Shell{ID: fmt.Sprintf("s%d", e.shellSeq), Vault: vault, e: e, conn: conn, done: make(chan struct{})}
	if e.shells == nil {
		e.shells = map[string]map[string]*Shell{}
	}
	if e.shells[vault] == nil {
		e.shells[vault] = map[string]*Shell{}
	}
	e.shells[vault][sh.ID] = sh
	e.mu.Unlock()
	e.shellAudit(vault, "shell.opened", sh.ID)

	go func() {
		code := -1
		for {
			typ, p, err := wire.ReadShellFrame(br)
			if err != nil {
				break
			}
			if typ == wire.ShellData && sink.Output != nil {
				sink.Output(p)
			}
			if typ == wire.ShellExit {
				if len(p) == 4 {
					code = int(int32(binary.BigEndian.Uint32(p)))
				}
				break
			}
		}
		sh.finish()
		if sink.Exit != nil {
			sink.Exit(code)
		}
	}()
	return sh, nil
}

// Write sends typed bytes to the shell.
func (s *Shell) Write(p []byte) error {
	if s == nil {
		return errors.New("engine: nil shell")
	}
	for len(p) > 0 {
		n := len(p)
		if n > wire.MaxShellFrame {
			n = wire.MaxShellFrame
		}
		if err := s.send(wire.ShellData, p[:n]); err != nil {
			return err
		}
		p = p[n:]
	}
	return nil
}

// Resize tells the shell its terminal size.
func (s *Shell) Resize(cols, rows int) error {
	if s == nil {
		return errors.New("engine: nil shell")
	}
	return s.send(wire.ShellResize, wire.ShellSize(cols, rows))
}

// Close ends the shell. It is safe to call more than once.
func (s *Shell) Close() error {
	if s == nil {
		return nil
	}
	s.finish()
	return nil
}

// Done is closed when the shell has ended.
func (s *Shell) Done() <-chan struct{} { return s.done }

func (s *Shell) send(typ byte, p []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()
	_ = s.conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return wire.WriteShellFrame(s.conn, typ, p)
}

func (s *Shell) finish() {
	s.once.Do(func() {
		_ = s.conn.Close()
		e := s.e
		e.mu.Lock()
		if m := e.shells[s.Vault]; m != nil {
			delete(m, s.ID)
		}
		e.mu.Unlock()
		e.shellAudit(s.Vault, "shell.closed", s.ID)
		close(s.done)
	})
}

// Shells lists the ids of a vault's open shells.
func (e *Engine) Shells(vault string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]string, 0, len(e.shells[vault]))
	for id := range e.shells[vault] {
		out = append(out, id)
	}
	return out
}

// closeShells ends every shell of a vault: on lock, destroy, or when
// shells are turned off.
func (e *Engine) closeShells(vault string) {
	e.mu.Lock()
	var list []*Shell
	for _, sh := range e.shells[vault] {
		list = append(list, sh)
	}
	e.mu.Unlock()
	for _, sh := range list {
		sh.finish()
	}
}

// shellAudit records that a shell opened or closed. What is typed in a
// shell is never recorded.
func (e *Engine) shellAudit(vault, kind, id string) {
	if log, err := e.logFor(vault); err == nil {
		_, _ = log.Append(audit.Entry{Vault: vault, Kind: kind, Fields: map[string]string{"shell": id}})
	}
}

// shellRuntimes is what an interactive shell needs in the vault: bash,
// coreutils and the CA bundle.
var shellRuntimes = &manifest.Manifest{Runtimes: []string{"shell", "certs"}}
