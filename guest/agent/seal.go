package agent

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/spec/sealbox"
	"github.com/dlebee/credential-vault/spec/wire"
)

// Sealing keys for the throwaway login box (spec/sealbox). The Mac asks
// for a one-use key bound to one daemon channel; the box seals a token
// to it; the Mac relays the sealed message; the agent opens it and hands
// the token to that channel exactly as the native secure prompt's bytes
// arrive. The private key never leaves the agent and is used once.

const (
	maxSealKeys = 4
	sealKeyLife = 20 * time.Minute
	maxLabel    = 80
)

type sealKey struct {
	priv    *ecdh.PrivateKey
	plugin  string
	daemon  string
	channel string
	label   string
	expires time.Time
}

// newSealKey makes a key for plugin/daemon/channel and returns its public
// half (base64).
func (a *Agent) newSealKey(req adminRequest) (string, error) {
	if a.sup == nil {
		return "", &wire.ReplyError{Reason: "unknown plugin"}
	}
	if _, err := a.sup.ChannelSocket(req.Plugin, req.Daemon, req.Channel); err != nil {
		return "", &wire.ReplyError{Reason: channelReason(err)}
	}
	priv, pub, err := sealbox.NewKey()
	if err != nil {
		return "", err
	}
	now := time.Now()
	a.sealMu.Lock()
	defer a.sealMu.Unlock()
	if a.sealKeys == nil {
		a.sealKeys = map[string]*sealKey{}
	}
	for k, v := range a.sealKeys {
		if now.After(v.expires) {
			delete(a.sealKeys, k)
		}
	}
	if len(a.sealKeys) >= maxSealKeys {
		return "", &wire.ReplyError{Reason: "too many sealing keys"}
	}
	a.sealKeys[pub] = &sealKey{priv: priv, plugin: req.Plugin, daemon: req.Daemon, channel: req.Channel, label: req.Label, expires: now.Add(sealKeyLife)}
	return pub, nil
}

// dropSealKey forgets a key without using it (the box closed).
func (a *Agent) dropSealKey(pub string) {
	a.sealMu.Lock()
	delete(a.sealKeys, pub)
	a.sealMu.Unlock()
}

// unseal opens the sealed message with the key it names (used once, even
// when opening fails) and writes the token to the key's channel.
func (a *Agent) unseal(ctx context.Context, req adminRequest) error {
	a.sealMu.Lock()
	k := a.sealKeys[req.Key]
	delete(a.sealKeys, req.Key)
	a.sealMu.Unlock()
	if k == nil || time.Now().After(k.expires) {
		return &wire.ReplyError{Reason: "unknown sealing key"}
	}
	var m sealbox.Sealed
	if err := json.Unmarshal([]byte(req.Sealed), &m); err != nil {
		return &wire.ReplyError{Reason: "the token did not open"}
	}
	token, err := sealbox.Open(k.priv, k.label, m)
	if err != nil {
		return &wire.ReplyError{Reason: "the token did not open"}
	}
	defer func() {
		for i := range token {
			token[i] = 0
		}
	}()
	path, err := a.sup.ChannelSocket(k.plugin, k.daemon, k.channel)
	if err != nil {
		return &wire.ReplyError{Reason: channelReason(err)}
	}
	return deliverSecret(ctx, path, token)
}

// deliverSecret writes a 4-byte big-endian length and the bytes to the
// daemon's channel and waits for "ok\n", as the Mac's secure prompt does.
func deliverSecret(ctx context.Context, path string, value []byte) error {
	var d net.Dialer
	dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := d.DialContext(dctx, "unix", path)
	if err != nil {
		return &wire.ReplyError{Reason: "channel not available"}
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(value)))
	if _, err := c.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := c.Write(value); err != nil {
		return err
	}
	ack, err := bufio.NewReader(io.LimitReader(c, 64)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if strings.TrimRight(ack, "\r\n") != "ok" {
		return &wire.ReplyError{Reason: "the daemon did not take the token"}
	}
	return nil
}

func validLabel(s string) bool {
	if len([]rune(s)) > maxLabel {
		return false
	}
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}
