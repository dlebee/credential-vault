package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	codeParseError     = -32700
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternalError  = -32603
	maxControlLine     = 1 << 20
	maxSecret          = 64 << 10
	maxClients         = 64
	// pendingFor is how long a key that is being brought in is waited for.
	// It is longer than the app's prompt and what follows it, a choice in a
	// password manager and an approval, may take together (10 minutes). A passphrase gets as
	// long again.
	pendingFor = 15 * time.Minute
	// silentFor is how long a connection may ask nothing before it can be
	// closed for a new one. A login asks twice, with the server in between.
	silentFor = 30 * time.Second
)

type daemon struct {
	control, agent, secret string // sockets
	store                  *store
	mac                    *macSwitch
	grants                 grants // logins for Kevaso Admin

	mu      sync.Mutex
	conns   map[*controlConn]struct{}
	clients map[net.Conn]time.Time // when each last asked for something, zero for never
	pending *bringIn
	stop    *time.Timer // forgets pending
}

// bringIn is a key on its way in: the prompt gives the key, and a second one
// its passphrase when it has one.
type bringIn struct {
	name string
	text []byte // the key, while it waits for its passphrase
	err  error  // how the last prompt's value was taken
	got  bool   // a value came
	both bool   // and another one, which the app did not send
	key  any    // the key itself, until the app asks how it went
}

func newDaemon(getenv func(string) string) (*daemon, error) {
	env := func(k string) string { return strings.TrimSpace(getenv(k)) }
	d := &daemon{control: env("CV_CONTROL_SOCKET"), agent: env("CV_CHANNEL_AGENT_SOCKET"), secret: env("CV_CHANNEL_SECRET_SOCKET"),
		conns: map[*controlConn]struct{}{}, clients: map[net.Conn]time.Time{}}
	data := env("CV_DATA_DIR")
	for k, v := range map[string]string{"CV_CONTROL_SOCKET": d.control, "CV_DATA_DIR": data} {
		if v == "" {
			return nil, errors.New(k + " is empty")
		}
	}
	var err error
	if d.store, err = openStore(data); err != nil {
		return nil, err
	}
	d.mac = newMacSwitch(d.control, data)
	return d, nil
}

// serve listens on the daemon's sockets until ctx is cancelled.
func (d *daemon) serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type service struct {
		path string
		run  func(context.Context, net.Conn)
	}
	var wg sync.WaitGroup
	errc := make(chan error, 3)
	for _, s := range []service{{d.control, d.serveControl}, {d.agent, d.serveAgent}, {d.secret, d.serveSecret}} {
		if s.path == "" {
			continue
		}
		_ = os.Remove(s.path)
		ln, err := net.Listen("unix", s.path)
		if err != nil {
			cancel()
			wg.Wait()
			return fmt.Errorf("listen: %w", err)
		}
		wg.Go(func() {
			stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
			defer stop()
			errc <- accept(ctx, ln, s.run)
		})
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
	}
	cancel()
	wg.Wait()
	return err
}

func accept(ctx context.Context, ln net.Listener, serve func(context.Context, net.Conn)) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { _ = c.Close() })
			defer stop()
			serve(ctx, c)
		}()
	}
}

// serveAgent answers ssh, while the person's switch is on.
func (d *daemon) serveAgent(ctx context.Context, conn net.Conn) {
	d.mu.Lock()
	if len(d.clients) >= maxClients {
		// The one that has been silent the longest goes, so that idle
		// connections do not stop a login. One that asked just now stays: it
		// may be a login.
		var oldest net.Conn
		for c, at := range d.clients {
			if oldest == nil || at.Before(d.clients[oldest]) {
				oldest = c
			}
		}
		if time.Since(d.clients[oldest]) < silentFor {
			d.mu.Unlock()
			return
		}
		delete(d.clients, oldest)
		_ = oldest.Close()
	}
	d.clients[conn] = time.Time{}
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		delete(d.clients, conn)
		d.mu.Unlock()
	}()
	if !d.mac.isOn(ctx) {
		return
	}
	c := &client{keys: switched{d.store, d.mac}, tell: func(ev event) { d.notify("used", ev) }}
	c.asked = func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if _, ok := d.clients[conn]; ok {
			d.clients[conn] = time.Now()
		}
	}
	c.serve(conn)
}

// switched has the keys of a source while the switch is on. Turning it off
// also cuts the connections; this is for a request that is just under way.
type switched struct {
	source
	mac *macSwitch
}

func (s switched) public() []pubKey {
	if !s.mac.now() {
		return nil
	}
	return s.source.public()
}

func (s switched) sign(blob, data []byte, algorithm string) (*ssh.Signature, error) {
	if !s.mac.now() {
		return nil, errors.New("the switch is off")
	}
	return s.source.sign(blob, data, algorithm)
}

// cut ends every program's connection to the agent.
func (d *daemon) cut() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for c := range d.clients {
		_ = c.Close()
	}
}

// prepare holds a name for the private key that the app's prompt brings next.
func (d *daemon) prepare(name string) error {
	if err := d.store.nameFree(name); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.drop()
	p := &bringIn{name: name}
	d.pending = p
	d.stop = time.AfterFunc(pendingFor, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.pending == p {
			d.drop()
		}
	})
	return nil
}

// drop forgets the key that is on its way in. The caller holds mu.
func (d *daemon) drop() {
	if d.pending != nil {
		clear(d.pending.text)
		d.pending.key = nil
		d.pending = nil
		d.stop.Stop()
	}
}

func (d *daemon) forget() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.drop()
}

// serveSecret takes a key, or its passphrase, from the app's own prompt.
func (d *daemon) serveSecret(_ context.Context, c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return
	}
	n := binary.BigEndian.Uint32(head[:])
	if n == 0 || n > maxSecret {
		return
	}
	body := make([]byte, n)
	defer clear(body)
	if _, err := io.ReadFull(c, body); err != nil {
		return
	}
	if d.take(body) {
		_, _ = io.WriteString(c, "ok\n")
	}
}

// take reads one value for each time the app asks. Any program of the person's
// can write to this socket, so a second value means one of them is not the
// app's: then nothing is kept (brought).
func (d *daemon) take(value []byte) bool {
	d.mu.Lock()
	p := d.pending
	if p == nil {
		d.mu.Unlock()
		return false // not asked for
	}
	if p.got {
		p.both = true
		d.mu.Unlock()
		return true
	}
	p.got = true
	text := slices.Clone(p.text)
	d.mu.Unlock()
	defer clear(text)

	// A key says itself how much work its passphrase is, up to many seconds:
	// logins go on meanwhile.
	var key any
	var err error
	if len(text) == 0 {
		key, err = parseKey(value, nil)
	} else {
		key, err = parseKey(text, value)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pending != p {
		return false // cancelled
	}
	if p.key, p.err = key, err; err == errNeedPass && len(p.text) == 0 {
		p.text = slices.Clone(value)
	}
	return true
}

// brought says how the last prompt's value was taken, and keeps the key when
// it is whole. The key is in, needs its passphrase (again), or was refused.
func (d *daemon) brought() (need string, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.pending
	switch {
	case p == nil || !p.got:
		return "", errors.New("no key came")
	case p.both:
		d.drop()
		return "", errors.New("another program sent something at the same time, so nothing was kept. Try again")
	case p.err == errNeedPass:
		p.got = false
		d.stop.Reset(pendingFor)
		return "passphrase", nil
	case p.err == errPassphrase:
		p.got = false
		d.stop.Reset(pendingFor)
		return "again", nil
	}
	if err = p.err; err == nil {
		err = d.store.add(p.name, p.key, false)
	}
	d.drop()
	return "", err
}

// status is what plugin.wasm draws. It never has a private key.
type status struct {
	Keys  []keyStatus `json:"keys"`
	Hosts []host      `json:"hosts"`
}

type keyStatus struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Made        bool   `json:"made,omitempty"`
	Public      string `json:"public"`
	Fingerprint string `json:"fingerprint"`
}

func (d *daemon) status() status {
	s := d.store
	s.mu.Lock()
	defer s.mu.Unlock()
	st := status{Keys: []keyStatus{}, Hosts: append([]host{}, s.hosts...)}
	for _, k := range s.keys {
		pub := k.sig.PublicKey()
		st.Keys = append(st.Keys, keyStatus{k.name, kind(pub.Type()), k.made,
			strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + k.name, ssh.FingerprintSHA256(pub)})
	}
	slices.SortFunc(st.Keys, func(a, b keyStatus) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(st.Hosts, func(a, b host) int { return strings.Compare(a.Host, b.Host) })
	return st
}

func kind(t string) string {
	switch {
	case t == ssh.KeyAlgoED25519:
		return "Ed25519"
	case t == ssh.KeyAlgoRSA:
		return "RSA"
	}
	return "ECDSA"
}

type controlConn struct {
	conn net.Conn
	mu   sync.Mutex
}

func (c *controlConn) write(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err = c.conn.Write(append(b, '\n'))
	return err
}

func (d *daemon) notify(method string, params any) {
	d.mu.Lock()
	conns := make([]*controlConn, 0, len(d.conns))
	for c := range d.conns {
		conns = append(conns, c)
	}
	d.mu.Unlock()
	for _, c := range conns {
		_ = c.write(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
	}
}

func (d *daemon) serveControl(_ context.Context, conn net.Conn) {
	out := &controlConn{conn: conn}
	d.mu.Lock()
	d.conns[out] = struct{}{}
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		delete(d.conns, out)
		d.mu.Unlock()
	}()
	in := bufio.NewScanner(conn)
	in.Buffer(make([]byte, 0, 64<<10), maxControlLine)
	for in.Scan() {
		if reply := d.handle(in.Bytes()); reply != nil && out.write(reply) != nil {
			return
		}
	}
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func (d *daemon) handle(line []byte) *rpcResponse {
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params struct {
			On   *bool  `json:"on"`
			ID   string `json:"id"`
			New  bool   `json:"new"`
			Name string `json:"name"`
			Host string `json:"host"`
			Key  string `json:"key"`
			// A login for Kevaso Admin (grant.go).
			User      string `json:"user"`
			Server    []byte `json:"server"`
			Session   []byte `json:"session"`
			Signature []byte `json:"signature"`
			Data      []byte `json:"data"`
		} `json:"params"`
	}
	if err := json.Unmarshal(line, &req); err != nil {
		return &rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{codeParseError, "parse error"}}
	}
	if len(req.ID) == 0 {
		return nil
	}
	out := &rpcResponse{JSONRPC: "2.0", ID: req.ID}
	var err error
	p := req.Params
	switch req.Method {
	case "status":
	case "makeKey":
		err = d.store.make(p.Name)
	case "removeKey":
		err = d.store.remove(p.Name)
	case "addHost":
		err = d.store.addHost(p.Host, p.Key)
	case "removeHost":
		err = d.store.removeHost(p.Host)
	case "prepare":
		err = d.prepare(p.Name)
	case "forget":
		d.forget()
	case "brought":
		var need string
		if need, err = d.brought(); err == nil {
			out.Result = map[string]string{"need": need}
		}
	case "grantLogin":
		// From the app only, after the person's approval, as dropLogin is.
		err = d.grants.add(p.ID, p.Server, p.User, p.Key)
		out.Result = map[string]bool{"granted": true}
	case "dropLogin":
		d.grants.drop(p.ID)
		out.Result = map[string]bool{"granted": false}
	case callLogin:
		// From Kevaso Admin's daemon, through the vault's supervisor.
		var sig *ssh.Signature
		if sig, err = d.login(p.ID, p.Server, p.Session, p.Signature, p.Data); err == nil {
			out.Result = map[string]any{"format": sig.Format, "blob": sig.Blob}
		}
	case "macSwitch":
		if p.On == nil {
			out.Error = &rpcError{codeInvalidParams, "on is required"}
			return out
		}
		var on bool
		if on, err = d.mac.set(*p.On, p.ID, p.New); !on {
			d.cut()
		}
		out.Result = map[string]bool{"on": on}
	default:
		out.Error = &rpcError{codeMethodNotFound, "method not found"}
		return out
	}
	switch {
	case err != nil:
		out.Result, out.Error = nil, &rpcError{codeInternalError, err.Error()}
	case out.Result == nil:
		out.Result = d.status()
	}
	return out
}
