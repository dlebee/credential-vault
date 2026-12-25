//go:build windows

package host

import (
	"context"
	"errors"
	"io"
	"sync"

	"github.com/dlebee/credential-vault/apps/windows/keys"
	"github.com/dlebee/credential-vault/apps/windows/link"
	"github.com/dlebee/credential-vault/core/ports/prompt"
)

// What the service asks the window for.
const (
	opMake  = "key.make"
	opGet   = "key.get"
	opReady = "key.ready"

	opSecret        = "ask.secret"
	opShowRecovery  = "ask.showRecovery"
	opRecovery      = "ask.recovery"
	opCheckRecovery = "ask.checkRecovery"
	opPairing       = "ask.pairing"
	opConfirm       = "ask.confirm"
	opHosts         = "ask.hosts"
	opPIN           = "ask.pin"

	opCodeAdd          = "claudecode.add"
	opCodeInstalled    = "claudecode.installed"
	opDesktopInstall   = "claudedesktop.install"
	opDesktopInstalled = "claudedesktop.installed"

	opAzPath      = "az.path"
	opWranglerEnv = "wrangler.env"

	opBrowser = "browser.show" // a stream: the throwaway browser's screen
)

type readyRequest struct {
	Kind    string   `json:"kind"`
	RP      string   `json:"rp"`
	Without [][]byte `json:"without,omitempty"`
}

type answer[T any] struct {
	Out  T             `json:"out"`
	Fail *keys.Failure `json:"fail,omitempty"`
}

type codeRequest struct {
	Name string `json:"name,omitempty"`
	Code []byte `json:"code"`
}

// prompt errors that mean something to the caller, by name.
var promptErrs = map[string]error{
	"cancelled": prompt.ErrCancelled, "mismatch": prompt.ErrMismatch, "unavailable": prompt.ErrUnavailable,
}

type promptAnswer struct {
	Out  []byte `json:"out,omitempty"`
	Code string `json:"code,omitempty"`
	Text string `json:"text,omitempty"`
}

func toPromptAnswer(out []byte, err error) promptAnswer {
	if err == nil {
		return promptAnswer{Out: out}
	}
	for c, e := range promptErrs {
		if errors.Is(err, e) {
			return promptAnswer{Code: c}
		}
	}
	return promptAnswer{Text: err.Error()}
}

func (a promptAnswer) result() ([]byte, error) {
	switch {
	case promptErrs[a.Code] != nil:
		return nil, promptErrs[a.Code]
	case a.Text != "":
		return nil, errors.New(a.Text)
	}
	return a.Out, nil
}

// desk is the window, as the engine sees it: everything that has to happen in
// front of the person. With no window connected there is nobody to ask.
type desk struct {
	mu   sync.Mutex
	peer *link.Peer
}

var (
	_ keys.Desk           = (*desk)(nil)
	_ prompt.Prompter     = (*desk)(nil)
	_ prompt.Confirmer    = (*desk)(nil)
	_ prompt.HostReviewer = (*desk)(nil)
	_ prompt.PINAsker     = (*desk)(nil)
)

var errNoWindow = errors.New("open Credential Vault first: its window is not running")

// set makes p the window. The one before it, if any, is closed.
func (d *desk) set(p *link.Peer) {
	d.mu.Lock()
	old := d.peer
	d.peer = p
	d.mu.Unlock()
	if old != nil {
		old.Close()
	}
}

// drop forgets p, and reports whether it was the window.
func (d *desk) drop(p *link.Peer) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.peer != p {
		return false
	}
	d.peer = nil
	return true
}

func (d *desk) current() *link.Peer {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.peer
}

func (d *desk) call(ctx context.Context, op string, in, out any) error {
	if ctx == nil {
		return errors.New("host: nil context")
	}
	p := d.current()
	if p == nil {
		return errNoWindow
	}
	err := p.Call(ctx, op, in, out)
	if errors.Is(err, link.ErrGone) {
		return errNoWindow
	}
	return err
}

func (d *desk) Make(ctx context.Context, r keys.MakeRequest) (keys.MakeResult, error) {
	var a answer[keys.MakeResult]
	if err := d.call(ctx, opMake, r, &a); err != nil {
		return keys.MakeResult{}, err
	}
	return a.Out, a.Fail.Err()
}

func (d *desk) Get(ctx context.Context, r keys.GetRequest) (keys.GetResult, error) {
	var a answer[keys.GetResult]
	if err := d.call(ctx, opGet, r, &a); err != nil {
		return keys.GetResult{}, err
	}
	return a.Out, a.Fail.Err()
}

func (d *desk) Ready(ctx context.Context, kind, rp string, without [][]byte) error {
	var a answer[struct{}]
	if err := d.call(ctx, opReady, readyRequest{kind, rp, without}, &a); err != nil {
		return err
	}
	return a.Fail.Err()
}

func (d *desk) ask(ctx context.Context, op string, in any) ([]byte, error) {
	var a promptAnswer
	if err := d.call(ctx, op, in, &a); err != nil {
		return nil, err
	}
	return a.result()
}

func (d *desk) AskSecret(ctx context.Context, r prompt.Request) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return d.ask(ctx, opSecret, r)
}

func (d *desk) ShowRecoveryCode(ctx context.Context, code []byte) error {
	_, err := d.ask(ctx, opShowRecovery, codeRequest{Code: code})
	return err
}

func (d *desk) AskRecoveryCode(ctx context.Context) ([]byte, error) {
	return d.ask(ctx, opRecovery, nil)
}

func (d *desk) CheckRecoveryCode(ctx context.Context, code []byte) error {
	_, err := d.ask(ctx, opCheckRecovery, codeRequest{Code: code})
	return err
}

func (d *desk) ShowPairingCode(ctx context.Context, name string, code []byte) error {
	_, err := d.ask(ctx, opPairing, codeRequest{Name: name, Code: code})
	return err
}

func (d *desk) ConfirmApproval(ctx context.Context, r prompt.ConfirmRequest) error {
	if err := r.Validate(); err != nil {
		return err
	}
	_, err := d.ask(ctx, opConfirm, r)
	return err
}

func (d *desk) ReviewHosts(ctx context.Context, r prompt.HostReview) error {
	if err := r.Validate(); err != nil {
		return err
	}
	_, err := d.ask(ctx, opHosts, r)
	return err
}

func (d *desk) AskPIN(ctx context.Context, r prompt.PINRequest) ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return d.ask(ctx, opPIN, r)
}

// azPath has the window put the app's az on the system PATH: only a program in
// front of the person can ask for an administrator.
func (d *desk) azPath(ctx context.Context) error { return d.call(ctx, opAzPath, nil, nil) }

type wranglerRequest struct {
	Base  string `json:"base"`
	Token string `json:"token"` // a placeholder
}

// wranglerEnv has the window set the person's environment variables for
// wrangler: the service has an environment of its own.
func (d *desk) wranglerEnv(ctx context.Context, base, token string) error {
	return d.call(ctx, opWranglerEnv, wranglerRequest{base, token}, nil)
}

// browser opens the window of the throwaway browser.
func (d *desk) browser(ctx context.Context, title string) (io.ReadWriteCloser, error) {
	p := d.current()
	if p == nil {
		return nil, errNoWindow
	}
	c, err := p.Dial(ctx, opBrowser, title)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// claudeCode and claudeDesktop run in front of the person too: they start the
// person's own programs.
type claudeCode struct {
	d      *desk
	helper string
}

type codeAdd struct {
	Helper string `json:"helper"`
	Token  string `json:"token"`
}

func (c claudeCode) Add(ctx context.Context, token string) error {
	return c.d.call(ctx, opCodeAdd, codeAdd{c.helper, token}, nil)
}

func (c claudeCode) Installed(token string) bool {
	return c.d.yes(opCodeInstalled, codeAdd{c.helper, token})
}

type claudeDesktop struct{ d *desk }

func (c claudeDesktop) Install(ctx context.Context) error {
	return c.d.call(ctx, opDesktopInstall, nil, nil)
}

func (c claudeDesktop) Installed() bool { return c.d.yes(opDesktopInstalled, nil) }

func (d *desk) yes(op string, in any) bool {
	ctx, cancel := context.WithTimeout(context.Background(), quick)
	defer cancel()
	var ok bool
	return d.call(ctx, op, in, &ok) == nil && ok
}
