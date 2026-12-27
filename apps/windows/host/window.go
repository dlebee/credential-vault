//go:build windows

package host

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"

	"github.com/dlebee/credential-vault/apps/windows/keys"
	"github.com/dlebee/credential-vault/apps/windows/link"
	"github.com/dlebee/credential-vault/core/bridge"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/ports/prompt"
)

// What the window asks the service for. Everything else goes over the UI
// bridge's messages.
const (
	opState   = "state"
	opUnlock  = "unlock"
	opLock    = "lock"
	opLockAll = "lockAll"
	opQuit    = "quit"
)

// State is what the window draws outside its page: tray, buddy, settings.
type State struct {
	Version   string          `json:"version"`
	Root      string          `json:"root"`
	SetupDone bool            `json:"setupDone"`
	Vaults    []engine.Vault  `json:"vaults"`
	Settings  bridge.Settings `json:"settings"`
}

// Prompts is every window of the app's own that asks the person something.
type Prompts interface {
	prompt.Prompter
	prompt.Confirmer
	prompt.HostReviewer
	prompt.PINAsker
	// ShowReason shows what a Windows prompt is about, beside it, until done.
	// Closing it ends the returned context.
	ShowReason(ctx context.Context, r prompt.ConfirmRequest) (during context.Context, done func())
}

// Claude sets up the person's Claude programs.
type Claude interface {
	AddCode(ctx context.Context, helper, tokenFile string) error
	CodeInstalled(helper, tokenFile string) bool
	InstallDesktop(ctx context.Context) error
	DesktopInstalled() bool
}

// Desktop is the window's side: what it can do for the service.
type Desktop struct {
	Keys    keys.Desk
	Prompts Prompts
	Claude  Claude
	// AzPath puts the app's az first on the system PATH, if it is not yet.
	AzPath func(context.Context) error
	// WranglerEnv sets the person's environment variables for wrangler, or
	// takes the app's out again when token is empty.
	WranglerEnv func(base, token string) error
	// Browser shows the throwaway browser at the other end of conn, until
	// either side closes it (loginbox.Show).
	Browser func(title string, conn io.ReadWriteCloser) error
	// Message gets the bridge's messages for the page, in order.
	Message func([]byte)
}

// Window is a connection from the person's desktop to their vaults.
type Window struct{ peer *link.Peer }

// Open connects to the service listening at name. check says whether the
// server is the installed service (link.FromService).
func Open(ctx context.Context, name string, check func(net.Conn) error, d Desktop) (*Window, error) {
	own, err := meet(ctx, name, check)
	if err != nil {
		return nil, err
	}
	// The checked service made that pipe and only then named it.
	c, err := link.Dial(ctx, own, nil)
	if err != nil {
		return nil, err
	}
	if _, err := c.Write([]byte{hello}); err != nil {
		_ = c.Close()
		return nil, err
	}
	p, err := link.NewPeer(c, false, d.handle, d.Message)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return &Window{p}, nil
}

func in[T any](raw json.RawMessage) (v T, err error) {
	if raw != nil {
		err = json.Unmarshal(raw, &v)
	}
	return v, err
}

// ruleLead comes before the unlock rule in the engine's trust questions.
const ruleLead = "Unlock rule: "

// pcReason is reason with the unlock rule it names in Windows' words. The
// engine calls the computer's own method Touch ID everywhere. Nothing before
// the rule is changed: names other people chose can be there.
func pcReason(reason string) string {
	i := strings.LastIndex(reason, ruleLead)
	if i < 0 {
		return reason
	}
	i += len(ruleLead)
	return reason[:i] + strings.ReplaceAll(reason[i:], "Touch ID", "Windows Hello")
}

// get asks a key, with the reason beside Windows' prompt.
func (d Desktop) get(ctx context.Context, r keys.GetRequest) (keys.GetResult, error) {
	r.Reason = pcReason(r.Reason)
	if r.Reason == "" {
		return d.Keys.Get(ctx, r)
	}
	method := "security key"
	if r.Kind == keys.Hello {
		method = "Windows Hello"
	}
	during, done := d.Prompts.ShowReason(ctx, prompt.ConfirmRequest{Reason: r.Reason, Method: method})
	defer done()
	out, err := d.Keys.Get(during, r)
	if err != nil && during.Err() != nil && ctx.Err() == nil {
		err = keys.ErrCancelled
	}
	return out, err
}

func (d Desktop) handle(ctx context.Context, op string, raw json.RawMessage) (any, error) {
	switch op {
	case opMake:
		r, err := in[keys.MakeRequest](raw)
		if err != nil {
			return nil, err
		}
		out, err := d.Keys.Make(ctx, r)
		return answer[keys.MakeResult]{out, keys.ToFailure(err)}, nil
	case opGet:
		r, err := in[keys.GetRequest](raw)
		if err != nil {
			return nil, err
		}
		out, err := d.get(ctx, r)
		return answer[keys.GetResult]{out, keys.ToFailure(err)}, nil
	case opReady:
		r, err := in[readyRequest](raw)
		if err != nil {
			return nil, err
		}
		return answer[struct{}]{Fail: keys.ToFailure(d.Keys.Ready(ctx, r.Kind, r.RP, r.Without))}, nil
	case opSecret:
		r, err := in[prompt.Request](raw)
		if err != nil {
			return nil, err
		}
		return toPromptAnswer(d.Prompts.AskSecret(ctx, r)), nil
	case opRecovery:
		return toPromptAnswer(d.Prompts.AskRecoveryCode(ctx)), nil
	case opShowRecovery, opCheckRecovery, opPairing:
		r, err := in[codeRequest](raw)
		if err != nil {
			return nil, err
		}
		defer clear(r.Code)
		switch op {
		case opShowRecovery:
			err = d.Prompts.ShowRecoveryCode(ctx, r.Code)
		case opCheckRecovery:
			err = d.Prompts.CheckRecoveryCode(ctx, r.Code)
		default:
			err = d.Prompts.ShowPairingCode(ctx, r.Name, r.Code)
		}
		return toPromptAnswer(nil, err), nil
	case opConfirm:
		r, err := in[prompt.ConfirmRequest](raw)
		if err != nil {
			return nil, err
		}
		r.Reason = pcReason(r.Reason)
		return toPromptAnswer(nil, d.Prompts.ConfirmApproval(ctx, r)), nil
	case opHosts:
		r, err := in[prompt.HostReview](raw)
		if err != nil {
			return nil, err
		}
		return toPromptAnswer(nil, d.Prompts.ReviewHosts(ctx, r)), nil
	case opPIN:
		r, err := in[prompt.PINRequest](raw)
		if err != nil {
			return nil, err
		}
		return toPromptAnswer(d.Prompts.AskPIN(ctx, r)), nil
	}
	if op == opAzPath && d.AzPath != nil {
		return nil, d.AzPath(ctx)
	}
	if op == opWranglerEnv && d.WranglerEnv != nil {
		r, err := in[wranglerRequest](raw)
		if err != nil {
			return nil, err
		}
		return nil, d.WranglerEnv(r.Base, r.Token)
	}
	if op == opBrowser && d.Browser != nil {
		title, err := in[string](raw)
		if err != nil {
			return nil, err
		}
		return link.Stream(func(c net.Conn) { _ = d.Browser(title, c) }), nil
	}
	if d.Claude != nil {
		switch op {
		case opCodeAdd, opCodeInstalled:
			r, err := in[codeAdd](raw)
			if err != nil {
				return nil, err
			}
			if op == opCodeInstalled {
				return d.Claude.CodeInstalled(r.Helper, r.Token), nil
			}
			return nil, d.Claude.AddCode(ctx, r.Helper, r.Token)
		case opDesktopInstall:
			return nil, d.Claude.InstallDesktop(ctx)
		case opDesktopInstalled:
			return d.Claude.DesktopInstalled(), nil
		}
	}
	return nil, errors.New("the window does not know this request")
}

// Page hands one message from the page to the bridge.
func (w *Window) Page(m []byte) error { return w.peer.Send(m) }

// State reads what the tray and the buddy show.
func (w *Window) State(ctx context.Context) (s State, err error) {
	err = w.peer.Call(ctx, opState, nil, &s)
	return s, err
}

// Unlock opens a vault; the prompts come back to this window.
func (w *Window) Unlock(ctx context.Context, vault string) error {
	return w.peer.Call(ctx, opUnlock, vault, nil)
}

// Lock locks a vault.
func (w *Window) Lock(ctx context.Context, vault string) error {
	return w.peer.Call(ctx, opLock, vault, nil)
}

// LockAll locks every vault.
func (w *Window) LockAll(ctx context.Context) error { return w.peer.Call(ctx, opLockAll, nil, nil) }

// Quit locks every vault and ends the person's side of the service.
func (w *Window) Quit(ctx context.Context) error { return w.peer.Call(ctx, opQuit, nil, nil) }

// Done is closed when the connection ends.
func (w *Window) Done() <-chan struct{} { return w.peer.Done() }

// Close ends the connection. Vaults lock a little later unless a window comes
// back.
func (w *Window) Close() { w.peer.Close() }
