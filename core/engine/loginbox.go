package engine

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/dlebee/credential-vault/core/ports/loginbox"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/spec/wire"
)

// BoxTokenLimit is how long a token-mode login box may stay open: time to
// sign in to the provider and create a token. Tests shorten it.
var BoxTokenLimit = 15 * time.Minute

// offerBox reports whether the secure prompt may offer the login box for
// a token made at url.
func (e *Engine) offerBox(url, name string) bool {
	if e.box == nil || url == "" || loginbox.BoxLabel(name) == "" {
		return false
	}
	if (loginbox.Request{URL: url}).Validate() != nil {
		return false
	}
	return e.boxOffered()
}

// SetLoginBoxGetter gives the engine the way to install the login box's
// image. get returns once it is installed, or why it is not; the app shows
// the progress and the error. Without it, only an installed box is offered.
func (e *Engine) SetLoginBoxGetter(get func(context.Context) error) { e.boxGetter.Store(&get) }

func (e *Engine) boxOffered() bool {
	return e.box != nil && (e.box.Available() || e.boxGetter.Load() != nil)
}

// startBoxSecret opens the box and returns at once; the rest runs in the
// background, since making a token can outlast a plugin event. It does the
// slow-to-fail part (the vault's key) before returning. A box that is not
// installed is got first, and opens when it is there.
func (e *Engine) startBoxSecret(vault, plugin, name, url, daemon, channel, label string) error {
	if get := e.boxGetter.Load(); !e.box.Available() && get != nil {
		if !e.boxGetting.CompareAndSwap(false, true) {
			return nil // already on its way
		}
		go func() {
			err := (*get)(context.Background())
			e.boxGetting.Store(false)
			if err == nil && e.box.Available() {
				_ = e.startBoxSecret(vault, plugin, name, url, daemon, channel, label)
			}
		}()
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), BoxTokenLimit+time.Minute)
	opened := make(chan error, 1)
	go func() {
		defer cancel()
		_, _ = e.secretViaBox(ctx, vault, plugin, name, url, daemon, channel, label, opened)
	}()
	return <-opened
}

// secretViaBox is askSecret's other route: the person creates the token in
// the throwaway login box. The vault's agent makes a one-use key for the
// daemon channel; the box seals the pasted token to it; the engine relays
// the sealed message to the agent, which opens it and writes the token to
// the channel. The token never exists on the Mac in the clear.
// opened receives nil once the box is open, or why it did not open.
func (e *Engine) secretViaBox(ctx context.Context, vault, plugin, name, url, daemon, channel, label string, opened chan<- error) (string, error) {
	sess := e.session(vault)
	if sess == nil {
		err := errors.New("vault is locked")
		opened <- err
		return "", err
	}
	m := sess.machine
	boxLabel := loginbox.BoxLabel(name)
	key, err := e.agentSealKey(ctx, m, plugin, daemon, channel, boxLabel)
	if err != nil {
		err = fmt.Errorf("sealing key: %w", err)
		opened <- err
		return "", err
	}
	delivered := make(chan struct{})
	closed := make(chan struct{})
	var once, closeOnce onceFlag
	err = e.box.OpenToken(loginbox.TokenRequest{URL: url, Title: name, Label: boxLabel, Key: key},
		func(msg []byte) error {
			uctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			if err := e.agentUnseal(uctx, m, key, msg); err != nil {
				return err
			}
			once.do(func() { close(delivered) })
			return nil
		},
		func() { closeOnce.do(func() { close(closed) }) })
	if err != nil {
		e.agentSealDrop(m, key)
		opened <- err
		return "", err
	}
	opened <- nil
	e.auditSecret(vault, plugin, daemon, channel, label, "opened.loginbox")
	limit := time.NewTimer(BoxTokenLimit)
	defer limit.Stop()
	select {
	case <-delivered:
		// Let the box show "Sent" before it closes.
		go func() {
			time.Sleep(1500 * time.Millisecond)
			e.box.Close()
		}()
		e.auditSecret(vault, plugin, daemon, channel, label, "delivered.loginbox")
		return "delivered", nil
	case <-closed:
	case <-limit.C:
		e.box.Close()
	case <-ctx.Done():
		e.box.Close()
	}
	// The box may have delivered just as it closed.
	select {
	case <-delivered:
		e.auditSecret(vault, plugin, daemon, channel, label, "delivered.loginbox")
		return "delivered", nil
	default:
	}
	e.agentSealDrop(m, key)
	e.auditSecret(vault, plugin, daemon, channel, label, "cancelled.loginbox")
	return "cancelled", nil
}

type onceFlag struct{ done chan struct{} }

func (o *onceFlag) do(f func()) {
	if o.done == nil {
		o.done = make(chan struct{})
		f()
	}
}

func (e *Engine) agentSealKey(ctx context.Context, m vm.Machine, plugin, daemon, channel, label string) (string, error) {
	c, err := e.dialAgent(ctx, m)
	if err != nil {
		return "", err
	}
	defer c.Close()
	if err := writeJSONLine(c, map[string]any{"op": "seal-key", "plugin": plugin, "daemon": daemon, "channel": channel, "label": label}); err != nil {
		return "", err
	}
	br := bufio.NewReader(c)
	if err := wire.ReadReply(br); err != nil {
		return "", err
	}
	var out struct {
		Key string `json:"key"`
	}
	if err := json.NewDecoder(br).Decode(&out); err != nil || out.Key == "" {
		return "", errors.New("no key from the vault")
	}
	return out.Key, nil
}

func (e *Engine) agentUnseal(ctx context.Context, m vm.Machine, key string, msg []byte) error {
	if !json.Valid(msg) {
		return errors.New("not a sealed token")
	}
	c, err := e.dialAgent(ctx, m)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := writeJSONLine(c, map[string]any{"op": "unseal", "key": key, "sealed": string(msg)}); err != nil {
		return err
	}
	return wire.ReadReply(c)
}

func (e *Engine) agentSealDrop(m vm.Machine, key string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := e.dialAgent(ctx, m)
	if err != nil {
		return
	}
	defer c.Close()
	if writeJSONLine(c, map[string]any{"op": "seal-drop", "key": key}) == nil {
		_ = wire.ReadReply(c)
	}
}
