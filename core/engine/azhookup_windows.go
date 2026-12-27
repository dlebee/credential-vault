//go:build windows

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/dlebee/credential-vault/spec/protocol"
)

// Azure CLI's "Use on this Mac" hookup, on Windows. Windows looks in the
// system's PATH before the person's, and that is where Azure CLI is, so
// nothing in the person's own settings can come before it. The app's az
// (cmd/cv/az_windows.go) is therefore first on the system PATH, for everybody
// at the PC, from the first time somebody turns this on until the app is
// removed. Whether it uses a vault is each person's own switch: a file in
// their data folder. Off, it only starts the person's az.

// azHookupFile is what the switch edits, as the approval names it.
const azHookupFile = "the system PATH"

type azHookup struct {
	marker string // <root>/az-on
	config string // az's own folders per vault, in the person's AppData
}

func (e *Engine) azHookupFor(home string) azHookup {
	return azHookup{
		marker: filepath.Join(e.root, "az-on"),
		config: filepath.Join(home, "AppData", "Local", "Credential Vault", "az"),
	}
}

func (a azHookup) state() string {
	if _, err := os.Stat(a.marker); err != nil {
		return "off"
	}
	return "on"
}

func (a azHookup) off() error {
	if err := os.Remove(a.marker); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// azOn reports whether the switch is on. The caller holds azMu.
func (e *Engine) azOn(string) bool { return e.azHookupFor("").state() == "on" }

// azMacHookup answers the switch. approve asks the person; it is called
// before the switch goes from off to on, and at no other time.
func (e *Engine) azMacHookup(ctx context.Context, vault, plugin, home, op string, req protocol.Request, approve func() error) (json.RawMessage, error) {
	a := e.azHookupFor(home)
	fail := func(err error) (json.RawMessage, error) {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	switch op {
	case "get":
	case "on":
		if a.state() == "on" {
			break
		}
		if err := approve(); err != nil {
			return fail(err)
		}
		if e.helper == "" || e.azPath == nil {
			return fail(errors.New("this build of the app has no command-line helper"))
		}
		if err := e.azPath(ctx); err != nil {
			return fail(err)
		}
		azMu.Lock()
		err := os.WriteFile(a.marker, nil, 0o600)
		if err == nil {
			e.azServeAgain()
			e.azTellAll(vault, false)
		}
		azMu.Unlock()
		if err != nil {
			return fail(err)
		}
		e.auditHookup(vault, plugin, op, azHookupFile)
	case "off":
		azMu.Lock()
		was := e.azOn(vault)
		err := a.off()
		if err == nil {
			e.azStopServing()
		}
		if err == nil && was {
			e.azTellAll(vault, false)
		}
		azMu.Unlock()
		if err != nil {
			return fail(err)
		}
		if err := e.inHome(func() error { return os.RemoveAll(a.config) }); err != nil {
			return fail(err)
		}
		e.auditHookup(vault, plugin, op, azHookupFile)
	default:
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "op must be get, on or off")
	}
	return marshalResp(req.ID, map[string]any{"state": a.state(), "file": azHookupFile}, 0, "")
}

// azHookupOffIfLast removes az's own folder of a vault that Azure CLI left,
// and turns the hookup off when that was its last vault.
func (e *Engine) azHookupOffIfLast(vault string) {
	home, homeErr := e.hookupHome()
	a := e.azHookupFor(home)
	if homeErr == nil && vault != "" {
		_ = e.inHome(func() error { return os.RemoveAll(filepath.Join(a.config, vault)) })
	}
	if len(e.vaultsWith("azure-cli", vault)) > 0 {
		return
	}
	azMu.Lock()
	defer azMu.Unlock()
	if a.state() == "off" || a.off() != nil {
		return
	}
	if homeErr == nil {
		_ = e.inHome(func() error { return os.RemoveAll(a.config) })
	}
	e.auditHookup(vault, "azure-cli", "off", azHookupFile)
}
