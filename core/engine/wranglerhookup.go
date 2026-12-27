package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/dlebee/credential-vault/spec/protocol"
)

// Wrangler's "Use on this Mac" hookup: two environment settings make every
// wrangler (npx, npm run, a global one) send its API calls to one vault's
// Wrangler channel, with a placeholder where the token would be. The vault
// puts its own sign-in in (plugins/wrangler/cli/apiproxy.go).
//
// An address names one vault, so the switch belongs to one vault at a time:
// turning it on in another moves it there. While that vault is locked,
// wrangler is told so; the person's own wrangler login is used again once the
// switch is off.
//
// <root>/wrangler/vault holds the vault's name. Where the settings themselves
// go is wranglerhookup_unix.go and wranglerhookup_windows.go.

const (
	wranglerBaseEnv  = "CLOUDFLARE_API_BASE_URL"
	wranglerTokenEnv = "CLOUDFLARE_API_TOKEN"
)

// wranglerPlaceholder is what the daemon's placeholder looks like. Nothing
// else a plugin says gets into the person's environment.
var wranglerPlaceholder = regexp.MustCompile(`^cv-vault-[0-9a-f]{64}$`)

func (e *Engine) wranglerDir() string { return filepath.Join(e.root, "wrangler") }

// wranglerVault is the vault the switch is on for, or "".
func (e *Engine) wranglerVault() string {
	raw, err := os.ReadFile(filepath.Join(e.wranglerDir(), "vault"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func (e *Engine) setWranglerVault(name string) error {
	return os.WriteFile(filepath.Join(e.wranglerDir(), "vault"), []byte(name+"\n"), 0o600)
}

// wranglerBase is the vault's Wrangler channel as wrangler's API address.
// A channel keeps its port for as long as the vault has the plugin.
func (e *Engine) wranglerBase(vault string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(e.root, "channels", vault, "wrangler", "api", "port"))
	if err != nil {
		return "", errors.New("the vault has no address for wrangler yet: unlock it and try again")
	}
	port, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 16)
	if err != nil || port == 0 {
		return "", errors.New("the vault's address for wrangler could not be read")
	}
	return "http://127.0.0.1:" + strconv.FormatUint(port, 10) + "/client/v4", nil
}

func (e *Engine) wranglerMacHookup(ctx context.Context, vault, plugin, home string, p macHookupParams, req protocol.Request, approve func() error) (json.RawMessage, error) {
	fail := func(err error) (json.RawMessage, error) {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	switch p.Op {
	case "get":
	case "on":
		if e.wranglerVault() == vault {
			break
		}
		if !wranglerPlaceholder.MatchString(p.Token) {
			return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "invalid macHookup params")
		}
		base, err := e.wranglerBase(vault)
		if err != nil {
			return fail(err)
		}
		if err := approve(); err != nil {
			return fail(err)
		}
		if err := os.MkdirAll(e.wranglerDir(), 0o700); err != nil {
			return fail(err)
		}
		// The name first: whatever is set afterwards can then be undone.
		before := e.wranglerVault()
		if err := e.setWranglerVault(vault); err != nil {
			return fail(err)
		}
		if err := e.wranglerOn(ctx, home, base, p.Token); err != nil {
			_ = e.setWranglerVault(before)
			return fail(err)
		}
		e.auditHookup(vault, plugin, p.Op, wranglerHookupFile)
		e.wranglerTell(before)
	case "off":
		if err := e.wranglerHookupDrop(ctx, vault); err != nil {
			return fail(err)
		}
	default:
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "op must be get, on or off")
	}
	state, now := "off", e.wranglerVault()
	switch now {
	case "":
	case vault:
		state = "on"
	default:
		state = "other"
	}
	return marshalResp(req.ID, map[string]any{"state": state, "vault": now, "file": wranglerHookupFile}, 0, "")
}

// wranglerTell has the Wrangler plugin of an open vault read the switch again,
// after it moved to another vault, so that vault stops taking its placeholder.
// It does not wait: this runs inside a call of the other vault's plugin. A
// locked vault reads the switch at its next unlock.
func (e *Engine) wranglerTell(vault string) {
	run := e.plugin(vault, "wrangler")
	if !e.officialRun(run) {
		return
	}
	go func() {
		if run.lock(run.asks) != nil {
			return // the plugin is stopping
		}
		defer run.mu.Unlock()
		e.deliverNotify(vault, "wrangler", run, protocol.Notification{Method: "wrangler.switch", Params: json.RawMessage(`{}`)})
		e.flushPlugin(vault, "wrangler", run)
	}()
}

// wranglerHookupDrop turns the switch off when it is on for vault: the person
// said so, or Wrangler or the vault itself is being removed.
func (e *Engine) wranglerHookupDrop(ctx context.Context, vault string) error {
	if e.wranglerVault() != vault {
		return nil
	}
	home, err := e.hookupHome()
	if err != nil {
		return err
	}
	if err := e.wranglerOff(ctx, home); err != nil {
		return err
	}
	if err := os.RemoveAll(e.wranglerDir()); err != nil {
		return err
	}
	e.auditHookup(vault, "wrangler", "off", wranglerHookupFile)
	return nil
}
