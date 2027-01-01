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
// removed. Whether it uses a vault is that vault's own switch (switches.go).
// With none on, it only starts the person's az.

// azHookupFile is what the switch edits, as the approval names it.
const azHookupFile = "the system PATH"

// azConfigDir has az's own folders per vault, in the person's AppData.
func azConfigDir(home string) string {
	return filepath.Join(home, "AppData", "Local", "Credential Vault", "az")
}

// azLegacy reads the one switch for every vault that earlier versions had, an
// empty file in the data folder. Only the service writes there, so its being
// there is enough. settle takes it away once it was carried over.
func (e *Engine) azLegacy(string) (state int, settle func()) {
	marker := filepath.Join(e.root, "az-on")
	if _, err := os.Stat(marker); err == nil {
		state = switchOn
	}
	return state, func() { _ = os.Remove(marker) }
}

// azMacHookup answers the switch. approve asks the person; it is called
// before the switch goes from off to on, and at no other time.
func (e *Engine) azMacHookup(ctx context.Context, vault, plugin, home, op string, req protocol.Request, approve func() error) (json.RawMessage, error) {
	fail := func(err error) (json.RawMessage, error) {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	switch op {
	case "get":
	case "on":
		if e.switchOn(azPlugin, vault) {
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
		err := e.switchSet(azPlugin, vault, true)
		if err == nil {
			e.azServeAgain(vault)
		}
		azMu.Unlock()
		if err != nil {
			return fail(err)
		}
		e.auditHookup(vault, plugin, op, azHookupFile)
	case "off":
		azMu.Lock()
		err := e.switchSet(azPlugin, vault, false)
		if err == nil {
			e.azStopServing(vault)
		}
		azMu.Unlock()
		if err != nil {
			return fail(err)
		}
		if err := e.inHome(func() error { return os.RemoveAll(filepath.Join(azConfigDir(home), vault)) }); err != nil {
			return fail(err)
		}
		e.auditHookup(vault, plugin, op, azHookupFile)
	default:
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "op must be get, on or off")
	}
	state := "off"
	if e.switchOn(azPlugin, vault) {
		state = "on"
	}
	return marshalResp(req.ID, map[string]any{"state": state, "perVault": true, "file": azHookupFile}, 0, "")
}

// azHookupDrop takes back the switch of a vault that Azure CLI left, and az's
// own folder for it.
func (e *Engine) azHookupDrop(vault string) error {
	azMu.Lock()
	err := e.switchSet(azPlugin, vault, false)
	last := len(e.vaultsWith(azPlugin, vault)) == 0
	if last {
		err = errors.Join(err, e.switchOffOthers(azPlugin, ""))
	}
	azMu.Unlock()
	home, homeErr := e.hookupHome()
	if homeErr != nil {
		return err // no window came, so az never ran for this person
	}
	_ = e.inHome(func() error {
		if last {
			return os.RemoveAll(azConfigDir(home))
		}
		return os.RemoveAll(filepath.Join(azConfigDir(home), vault))
	})
	return err
}
