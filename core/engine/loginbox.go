package engine

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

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
	return e.box.Available()
}

// boxTitle names the plugin in the box's window as the secure prompt does:
// its display name, which its author chose, with its id beside it when the
// two differ. When both do not fit it is the id alone, or its start.
func boxTitle(name, id string) string {
	if label := pluginLabel(name, id); utf8.RuneCountInString(label) <= loginbox.MaxTitleLen {
		return label
	}
	return promptName(id)
}

// boxTokenLabel names the token in the box's bar. It carries the plugin's
// id too when the name differs from it. A label has few characters and no
// quotes, so a dash sets the id apart, and the name is cut, not the id.
func boxTokenLabel(name, id string) string {
	if strings.EqualFold(name, id) {
		return loginbox.BoxLabel(name)
	}
	label := loginbox.BoxLabel(id)
	if room := loginbox.MaxLabelLen - len(label) - len(" - "); room > 0 {
		short := loginbox.BoxLabel(name)
		if len(short) > room {
			short = strings.TrimSpace(short[:room])
		}
		label = short + " - " + label
	}
	return label
}

// startBoxSecret opens the box and returns at once; the rest runs in the
// background, since making a token can outlast a plugin event. It does the
// slow-to-fail part (the vault's key) before returning. The box closes
// when asks ends: the vault locked, or the plugin was stopped.
func (e *Engine) startBoxSecret(asks context.Context, vault, plugin, name, url, daemon, channel, label string) error {
	ctx, cancel := context.WithTimeout(asks, BoxTokenLimit+time.Minute)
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
	boxLabel := boxTokenLabel(name, plugin)
	key, err := e.agentSealKey(ctx, m, plugin, daemon, channel, boxLabel)
	if err != nil {
		err = fmt.Errorf("sealing key: %w", err)
		opened <- err
		return "", err
	}
	delivered := make(chan struct{})
	closed := make(chan struct{})
	var once, closeOnce onceFlag
	err = e.box.OpenToken(loginbox.TokenRequest{URL: url, Title: boxTitle(name, plugin), Label: boxLabel, Key: key},
		func(msg []byte) error {
			uctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			// The box may have been open for minutes: a token is handed
			// over only when that can still be recorded.
			if err := e.logHealthy(vault); err != nil {
				return errors.New("the token was not sent: " + logDamagedText)
			}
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
	_ = e.auditSecret(vault, plugin, daemon, channel, label, "opened.loginbox")
	limit := time.NewTimer(BoxTokenLimit)
	defer limit.Stop()
	select {
	case <-delivered:
		// Let the box show "Sent" before it closes.
		go func() {
			time.Sleep(1500 * time.Millisecond)
			e.box.Close()
		}()
		e.auditDelivered(vault, plugin, daemon, channel, label, "", "delivered.loginbox")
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
		e.auditDelivered(vault, plugin, daemon, channel, label, "", "delivered.loginbox")
		return "delivered", nil
	default:
	}
	e.agentSealDrop(m, key)
	_ = e.auditSecret(vault, plugin, daemon, channel, label, "cancelled.loginbox")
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
	defer bound(ctx, c, agentQuick)()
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
	if err := json.NewDecoder(io.LimitReader(br, guestReplyMax)).Decode(&out); err != nil || out.Key == "" {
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
	defer bound(ctx, c, agentQuick)()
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
	defer bound(ctx, c, agentQuick)()
	if writeJSONLine(c, map[string]any{"op": "seal-drop", "key": key}) == nil {
		_ = wire.ReadReply(c)
	}
}
