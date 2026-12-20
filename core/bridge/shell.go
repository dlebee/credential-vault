package bridge

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/dlebee/credential-vault/core/engine"
)

// Shell commands. A shell's output is pushed as shell.output events
// (base64 data) and its end as one shell.exit event. What is typed and
// printed is never logged or audited.

type shellArgs struct {
	Vault string `json:"vault"`
	ID    string `json:"id"`
	Cols  int    `json:"cols"`
	Rows  int    `json:"rows"`
	Data  string `json:"data"`
	Allow *bool  `json:"allow"`
}

// maxShellInput bounds one shell.input payload (decoded bytes): a paste.
const maxShellInput = 256 << 10

func shellKey(vault, id string) string { return vault + "/" + id }

func (b *Bridge) vaultSetShells(ctx context.Context, args json.RawMessage) (any, error) {
	var a shellArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	if a.Allow == nil {
		return nil, errf("allow is required")
	}
	if err := b.core.SetShells(ctx, a.Vault, *a.Allow); err != nil {
		return nil, mapUserErr(err)
	}
	return map[string]any{"vault": a.Vault, "shells": *a.Allow}, nil
}

func (b *Bridge) shellOpen(ctx context.Context, args json.RawMessage) (any, error) {
	var a shellArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	// The id is only known once OpenShell returns, and output may arrive
	// before that: the sink waits for it.
	ready := make(chan string, 1)
	var id string
	sink := engine.ShellSink{
		Output: func(p []byte) {
			if id == "" {
				id = <-ready
			}
			b.send(Event{Event: "shell.output", Data: map[string]any{
				"vault": a.Vault, "id": id, "data": base64.StdEncoding.EncodeToString(p),
			}})
		},
		Exit: func(code int) {
			if id == "" {
				id = <-ready
			}
			b.mu.Lock()
			delete(b.shells, shellKey(a.Vault, id))
			b.mu.Unlock()
			b.send(Event{Event: "shell.exit", Data: map[string]any{"vault": a.Vault, "id": id, "code": code}})
		},
	}
	sh, err := b.core.OpenShell(ctx, a.Vault, a.Cols, a.Rows, sink)
	if err != nil {
		if errors.Is(err, engine.ErrShellsOff) {
			return nil, errf("Shells are turned off for this vault. Turn them on in its Settings tab.")
		}
		return nil, mapUserErr(err)
	}
	b.mu.Lock()
	if b.shells == nil {
		b.shells = map[string]*engine.Shell{}
	}
	b.shells[shellKey(a.Vault, sh.ID)] = sh
	b.mu.Unlock()
	ready <- sh.ID
	return map[string]any{"vault": a.Vault, "id": sh.ID}, nil
}

func (b *Bridge) shell(a shellArgs) (*engine.Shell, error) {
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	if len(a.ID) == 0 || len(a.ID) > 16 {
		return nil, errf("invalid shell")
	}
	b.mu.Lock()
	sh := b.shells[shellKey(a.Vault, a.ID)]
	b.mu.Unlock()
	if sh == nil {
		return nil, errf("That shell has ended.")
	}
	return sh, nil
}

func (b *Bridge) shellInput(args json.RawMessage) (any, error) {
	var a shellArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	sh, err := b.shell(a)
	if err != nil {
		return nil, err
	}
	if base64.StdEncoding.DecodedLen(len(a.Data)) > maxShellInput {
		return nil, errf("input too large")
	}
	data, err := base64.StdEncoding.DecodeString(a.Data)
	if err != nil {
		return nil, errf("invalid input")
	}
	if err := sh.Write(data); err != nil {
		return nil, errf("That shell has ended.")
	}
	return map[string]any{}, nil
}

func (b *Bridge) shellResize(args json.RawMessage) (any, error) {
	var a shellArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	sh, err := b.shell(a)
	if err != nil {
		return nil, err
	}
	if a.Cols < 1 || a.Cols > 1000 || a.Rows < 1 || a.Rows > 1000 {
		return nil, errf("invalid size")
	}
	if err := sh.Resize(a.Cols, a.Rows); err != nil {
		return nil, errf("That shell has ended.")
	}
	return map[string]any{}, nil
}

func (b *Bridge) shellClose(args json.RawMessage) (any, error) {
	var a shellArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	sh, err := b.shell(a)
	if err != nil {
		return map[string]any{}, nil
	}
	_ = sh.Close()
	return map[string]any{}, nil
}

func (b *Bridge) shellList(args json.RawMessage) (any, error) {
	var a shellArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	ids := []string{}
	b.mu.Lock()
	for _, sh := range b.shells {
		if sh.Vault == a.Vault {
			ids = append(ids, sh.ID)
		}
	}
	b.mu.Unlock()
	return map[string]any{"shells": ids}, nil
}
