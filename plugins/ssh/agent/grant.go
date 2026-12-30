package main

import (
	"bytes"
	"errors"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// A login of Kevaso Admin, another plugin of this vault, to a control plane.
// The person approves it in the app (core/engine/kevasossh.go), which grants it
// here. It is one signature: for one server key, one user and one key, within
// two minutes, and only over a session that this very server signed. It does
// not depend on the person's switch, and the private key stays here.

const (
	callLogin  = "cv/kevaso-admin/v1/login"
	loginFor   = 2 * time.Minute
	maxGrants  = 4
	noGrant    = "nobody approved this login"
	wrongLogin = "not the login that was approved"
)

type loginGrant struct {
	host  []byte // the server's public key
	user  string
	key   string // the fingerprint of the key to sign with
	until time.Time
}

type grants struct {
	mu   sync.Mutex
	byID map[string]loginGrant
}

func (g *grants) add(id string, host []byte, user, key string) error {
	if _, err := ssh.ParsePublicKey(host); err != nil || id == "" || user == "" || key == "" {
		return errors.New("this login cannot be granted")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, v := range g.byID {
		if time.Now().After(v.until) {
			delete(g.byID, k)
		}
	}
	if _, there := g.byID[id]; there || len(g.byID) >= maxGrants {
		return errors.New("one moment: the SSH plugin is still busy with the last login")
	}
	if g.byID == nil {
		g.byID = map[string]loginGrant{}
	}
	g.byID[id] = loginGrant{host, user, key, time.Now().Add(loginFor)}
	return nil
}

func (g *grants) drop(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.byID, id)
}

// take uses a grant up, whatever comes of it.
func (g *grants) take(id string) (loginGrant, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	v, ok := g.byID[id]
	delete(g.byID, id)
	return v, ok && time.Now().Before(v.until)
}

// only is a source with the one key of a grant.
type only struct {
	source
	key string
}

func (o only) public() []pubKey {
	for _, k := range o.source.public() {
		if ssh.FingerprintSHA256(k.key) == o.key {
			return []pubKey{k}
		}
	}
	return nil
}

// login signs a granted login. The checks are the agent's own: first the
// server's signature over the session, then what is to be signed.
func (d *daemon) login(id string, host, session, signature, data []byte) (*ssh.Signature, error) {
	g, ok := d.grants.take(id)
	refuse := func(ev event, why string) (*ssh.Signature, error) {
		ev.Event, ev.Why = "refused", why
		d.notify("used", ev)
		return nil, errors.New(why)
	}
	if !ok {
		return refuse(event{}, noGrant)
	}
	var l login
	if !bytes.Equal(host, g.host) || ssh.Unmarshal(data, &l) != nil || l.User != g.user {
		return refuse(event{}, wrongLogin)
	}
	c := &client{keys: only{d.store, g.key}}
	if err := c.bind(ssh.Marshal(struct {
		Host, Session, Sig []byte
		Forwarding         bool
	}{host, session, signature, false})); err != nil {
		return refuse(event{}, err.Error())
	}
	sig, ev, err := c.sign(ssh.Marshal(struct {
		Key, Data []byte
		Flags     uint32
	}{l.Key, data, flagSHA512}))
	if err != nil {
		return refuse(ev, err.Error())
	}
	ev.Event = "login"
	d.notify("used", ev)
	return sig, nil
}
