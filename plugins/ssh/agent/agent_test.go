package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type lab struct {
	t    *testing.T
	d    *daemon
	dir  string
	stop func()
}

func newLab(t *testing.T) *lab {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "cvsa") // a short path, for the sockets
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	l := &lab{t: t, dir: dir}
	l.start()
	return l
}

func (l *lab) start() {
	l.t.Helper()
	env := map[string]string{"CV_VAULT": "dev", "CV_DATA_DIR": filepath.Join(l.dir, "data")}
	for k, f := range map[string]string{"CV_CONTROL_SOCKET": "control", "CV_CHANNEL_AGENT_SOCKET": "agent", "CV_CHANNEL_SECRET_SOCKET": "secret"} {
		env[k] = filepath.Join(l.dir, f)
	}
	d, err := newDaemon(func(k string) string { return env[k] })
	if err != nil {
		l.t.Fatal(err)
	}
	d.mac.wait = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.serve(ctx) }()
	l.d = d
	l.stop = func() {
		cancel()
		if err := <-done; err != nil {
			l.t.Errorf("serve: %v", err)
		}
	}
	l.t.Cleanup(cancel)
	for _, f := range []string{"control", "agent", "secret"} {
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			if c, err := net.Dial("unix", filepath.Join(l.dir, f)); err == nil {
				_ = c.Close()
				break
			} else if time.Now().After(end) {
				l.t.Fatal(err)
			}
		}
	}
}

func (l *lab) rpc(method string, params any, out any) error {
	l.t.Helper()
	c, err := net.Dial("unix", filepath.Join(l.dir, "control"))
	if err != nil {
		l.t.Fatal(err)
	}
	defer c.Close()
	_ = json.NewEncoder(c).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	var resp struct {
		Result json.RawMessage
		Error  *rpcError
	}
	for r := bufio.NewReader(c); resp.Result == nil && resp.Error == nil; {
		line, err := r.ReadBytes('\n')
		if err != nil {
			l.t.Fatal(err)
		}
		if strings.Contains(string(line), "PRIVATE") {
			l.t.Fatalf("%s: a private key in an answer", method)
		}
		if err := json.Unmarshal(line, &resp); err != nil {
			l.t.Fatal(err)
		}
	}
	if resp.Error != nil {
		return errors.New(resp.Error.Message)
	}
	if out != nil {
		if err := json.Unmarshal(resp.Result, out); err != nil {
			l.t.Fatal(err)
		}
	}
	return nil
}

func (l *lab) must(method string, params any) {
	l.t.Helper()
	if err := l.rpc(method, params, nil); err != nil {
		l.t.Fatalf("%s: %v", method, err)
	}
}

type args map[string]any

// secret is the app's prompt giving a value.
func (l *lab) secret(value []byte) bool {
	l.t.Helper()
	c, err := net.Dial("unix", filepath.Join(l.dir, "secret"))
	if err != nil {
		l.t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(value))), value...))
	got, _ := io.ReadAll(c)
	return string(got) == "ok\n"
}

func (l *lab) brought() (string, error) {
	var got struct{ Need string }
	err := l.rpc("brought", nil, &got)
	return got.Need, err
}

func (l *lab) dial() net.Conn {
	l.t.Helper()
	c, err := net.Dial("unix", filepath.Join(l.dir, "agent"))
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	return c
}

func (l *lab) keyFor(name string) ssh.PublicKey {
	l.t.Helper()
	for _, k := range l.d.store.public() {
		if k.name == name {
			return k.key
		}
	}
	l.t.Fatalf("no key %s", name)
	return nil
}

func pemOf(t *testing.T, key any, pass string) []byte {
	t.Helper()
	var b *pem.Block
	var err error
	if pass == "" {
		b, err = ssh.MarshalPrivateKey(key, "me@laptop")
	} else {
		b, err = ssh.MarshalPrivateKeyWithPassphrase(key, "me@laptop", []byte(pass))
	}
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(b)
}

func keys(t *testing.T) (ed ed25519.PrivateKey, rs *rsa.PrivateKey, ec *ecdsa.PrivateKey) {
	t.Helper()
	_, ed, _ = ed25519.GenerateKey(rand.Reader)
	rs, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return
}

func TestBringIn(t *testing.T) {
	l := newLab(t)
	ed, rs, ec := keys(t)
	for name, key := range map[string]any{"ed": ed, "rsa": rs, "ec": ec} {
		l.must("prepare", args{"name": name})
		if !l.secret(pemOf(t, key, "")) {
			t.Fatal("the key was not taken")
		}
		if need, err := l.brought(); need != "" || err != nil {
			t.Fatalf("%s: %q %v", name, need, err)
		}
	}
	// With a passphrase, wrong once.
	_, locked, _ := ed25519.GenerateKey(rand.Reader)
	l.must("prepare", args{"name": "locked"})
	for _, c := range []struct{ in, need string }{{string(pemOf(t, locked, "open me")), "passphrase"}, {"no", "again"}, {"open me", ""}} {
		if !l.secret([]byte(c.in)) {
			t.Fatal("not taken")
		}
		if need, err := l.brought(); need != c.need || err != nil {
			t.Fatalf("need %q %v, want %q", need, err, c.need)
		}
	}
	var st status
	if err := l.rpc("status", nil, &st); err != nil || len(st.Keys) != 4 || st.Keys[2].Name != "locked" || st.Keys[2].Kind != "Ed25519" || !strings.HasSuffix(st.Keys[2].Public, " locked") {
		t.Fatalf("status %+v %v", st, err)
	}
	// Refused: the same key again, a taken name, bad names.
	l.must("prepare", args{"name": "twice"})
	l.secret(pemOf(t, ed, ""))
	if _, err := l.brought(); err == nil || !strings.Contains(err.Error(), "as ed") {
		t.Fatalf("the same key again: %v", err)
	}
	for _, name := range []string{"ed", "", "../x", "A", "a b", "a/b", ".a", strings.Repeat("a", 33)} {
		if l.rpc("prepare", args{"name": name}, nil) == nil {
			t.Errorf("name %q was taken", name)
		}
	}
	// Nothing is taken that was not asked for, or after a cancel.
	if l.secret(pemOf(t, ed, "")) {
		t.Fatal("a key was taken unasked")
	}
	l.must("prepare", args{"name": "late"})
	l.must("forget", nil)
	if l.secret(pemOf(t, ed, "")) {
		t.Fatal("a key was taken after a cancel")
	}
	// The files are the owner's alone, and are read again.
	files, _ := filepath.Glob(filepath.Join(l.dir, "data", "keys", "*"))
	if len(files) != 4 {
		t.Fatalf("files %v", files)
	}
	for _, f := range files {
		if fi, err := os.Stat(f); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, fi.Mode(), err)
		}
	}
	l.stop()
	l.start()
	if got := len(l.d.store.public()); got != 4 {
		t.Fatalf("%d keys after a restart", got)
	}
}

func TestParseKeyAsPasted(t *testing.T) {
	ed, rs, _ := keys(t)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(ed)
	good := map[string][]byte{
		"openssh": pemOf(t, ed, ""),
		"pkcs1":   pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rs)}),
		"pkcs8":   pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}),
	}
	for name, text := range good {
		for how, end := range map[string]string{"kept": "\n", "crlf": "\r\n", "spaces": " ", "lost": ""} {
			if _, err := parseKey([]byte("  "+strings.ReplaceAll(string(text), "\n", end)), nil); err != nil {
				t.Errorf("%s, line ends %s: %v", name, how, err)
			}
		}
	}
	old, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rs), []byte("pw"), x509.PEMCipherAES128) //nolint:staticcheck // old keys look like this
	if err != nil {
		t.Fatal(err)
	}
	oldText := pem.EncodeToMemory(old)
	if _, err := parseKey(oldText, nil); err != errNeedPass {
		t.Errorf("old encrypted key: %v", err)
	}
	if _, err := parseKey(oldText, []byte("pw")); err != nil {
		t.Errorf("old encrypted key with its passphrase: %v", err)
	}
	if _, err := parseKey(oldText, []byte("no")); err != errPassphrase {
		t.Errorf("old encrypted key, wrong passphrase: %v", err)
	}

	small, _ := rsa.GenerateKey(rand.Reader, 1024)
	var ds dsa.PrivateKey
	_ = dsa.GenerateParameters(&ds.Parameters, rand.Reader, dsa.L1024N160)
	_ = dsa.GenerateKey(&ds, rand.Reader)
	signer, _ := ssh.NewSignerFromKey(ed)
	for want, text := range map[string][]byte{
		"too short":     pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(small)}),
		"public half":   ssh.MarshalAuthorizedKey(signer.PublicKey()),
		"PuTTY":         []byte("PuTTY-User-Key-File-3: ssh-ed25519"),
		"line ends":     []byte(strings.ReplaceAll(string(oldText), "\n", " ")),
		"ssh-keygen -p": []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----"),
		"not a private": []byte("hello"),
	} {
		if _, err := parseKey(text, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	if _, err := parseKey(good["openssh"][:200], nil); err == nil {
		t.Error("half a key was taken")
	}
}

func TestHosts(t *testing.T) {
	l := newLab(t)
	l.must("makeKey", args{"name": "a"})
	l.must("makeKey", args{"name": "b"})
	l.must("addHost", args{"host": "git@github.com", "key": "a"})
	l.must("addHost", args{"host": "*.lab.example", "key": "b"})
	for _, bad := range []args{{"host": "github.com", "key": "b"}, {"host": "x.example", "key": "c"}, {"host": "-oProxyCommand=x", "key": "a"}, {"host": "a\nProxyCommand x", "key": "a"}} {
		if l.rpc("addHost", bad, nil) == nil {
			t.Errorf("taken: %v", bad)
		}
	}
	l.stop()
	l.start()
	var st status
	_ = l.rpc("status", nil, &st)
	if len(st.Hosts) != 2 || st.Hosts[1] != (host{"github.com", "a"}) || !st.Keys[0].Made {
		t.Fatalf("after a restart %+v", st)
	}
	l.must("removeKey", args{"name": "a"}) // and its servers
	l.must("removeHost", args{"host": "*.lab.example"})
	_ = l.rpc("status", nil, &st)
	if len(st.Hosts) != 0 || len(st.Keys) != 1 {
		t.Fatalf("after removing %+v", st)
	}
	if _, err := os.Stat(filepath.Join(l.dir, "data", "keys", "a.json")); !os.IsNotExist(err) {
		t.Fatalf("the key's file: %v", err)
	}
}

// server is an SSH server that lets key in.
func server(t *testing.T, key ssh.PublicKey, algos ...string) (addr string) {
	t.Helper()
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	hs, _ := ssh.NewSignerFromKey(hk)
	cfg := &ssh.ServerConfig{PublicKeyAuthAlgorithms: algos, PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if bytes.Equal(k.Marshal(), key.Marshal()) {
			return nil, nil
		}
		return nil, errors.New("no")
	}}
	cfg.AddHostKey(hs)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if conn, _, _, err := ssh.NewServerConn(c, cfg); err == nil {
					_ = conn.Close()
				}
			}()
		}
	}()
	return ln.Addr().String()
}

func (l *lab) login(addr string) error {
	conn := l.dial()
	defer conn.Close()
	c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "me", Timeout: 5 * time.Second, HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // a test server
		Auth: []ssh.AuthMethod{ssh.PublicKeysCallback(agent.NewClient(conn).Signers)}})
	if err == nil {
		_ = c.Close()
	}
	return err
}

func TestLogins(t *testing.T) {
	l := newLab(t)
	ed, rs, ec := keys(t)
	for name, k := range map[string]any{"ed": ed, "rsa": rs, "ec": ec} {
		if err := l.d.store.add(name, k, false); err != nil {
			t.Fatal(err)
		}
	}
	addrs := map[string]string{"ed": server(t, l.keyFor("ed")), "ec": server(t, l.keyFor("ec")),
		"rsa":     server(t, l.keyFor("rsa"), ssh.KeyAlgoRSASHA256),
		"rsa-512": server(t, l.keyFor("rsa"), ssh.KeyAlgoRSASHA512)}
	if l.login(addrs["ed"]) == nil {
		t.Fatal("a login before the switch was on")
	}
	l.must("macSwitch", args{"on": true, "id": "a", "new": true})
	for name, addr := range addrs {
		if err := l.login(addr); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A daemon that is started again while the vault is open stays on.
	l.stop()
	l.start()
	if err := l.login(addrs["ed"]); err != nil {
		t.Errorf("after a restart: %v", err)
	}
	// Off ends connections that are open.
	held := agent.NewClient(l.dial())
	if got, err := held.List(); err != nil || len(got) != 3 {
		t.Fatalf("list %v %v", got, err)
	}
	l.must("macSwitch", args{"on": false})
	if got, err := held.List(); err == nil {
		t.Fatalf("still answered after off: %v", got)
	}
	if l.login(addrs["ed"]) == nil {
		t.Fatal("a login after the switch went off")
	}
	l.stop()
	l.start()
	if l.login(addrs["ed"]) == nil {
		t.Fatal("a login after a restart, with the switch off")
	}
}

// loginData is what ssh signs. host is the server's key for the hostbound
// method, or nil for the plain one.
func loginData(key ssh.PublicKey, session, host []byte, change func(*login)) []byte {
	alg := key.Type()
	if alg == ssh.KeyAlgoRSA {
		alg = ssh.KeyAlgoRSASHA512
	}
	r := login{Session: session, Type: userauthRequest, User: "me", Service: connectionProtocol, Method: methodPublicKey, WithSignature: true, Algorithm: alg, Key: key.Marshal()}
	if host != nil {
		r.Method, r.Rest = methodHostbound, ssh.Marshal(struct{ H []byte }{host})
	}
	if change != nil {
		change(&r)
	}
	return ssh.Marshal(r)
}

type peerServer struct {
	key ssh.Signer
	sid []byte
}

func newPeer(t *testing.T) peerServer {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	sid := make([]byte, 32)
	_, _ = rand.Read(sid)
	return peerServer{s, sid}
}

func (p peerServer) host() []byte { return p.key.PublicKey().Marshal() }

func (p peerServer) bind(forward bool) []byte {
	sig, _ := p.key.Sign(rand.Reader, p.sid)
	return ssh.Marshal(struct {
		H, S, Sig []byte
		F         bool
	}{p.host(), p.sid, ssh.Marshal(sig), forward})
}

func TestOnlyLoginsAreSigned(t *testing.T) {
	l := newLab(t)
	l.must("makeKey", args{"name": "k"})
	_, rs, _ := keys(t)
	if err := l.d.store.add("r", rs, false); err != nil {
		t.Fatal(err)
	}
	l.must("macSwitch", args{"on": true, "id": "a", "new": true})
	k, r := l.keyFor("k"), l.keyFor("r")
	p := newPeer(t)
	fresh := func() agent.ExtendedAgent { return agent.NewClient(l.dial()) }

	data := loginData(k, p.sid, nil, nil)
	sig, err := fresh().Sign(k, data)
	if err != nil || k.Verify(data, sig) != nil {
		t.Fatalf("a login: %v", err)
	}
	if _, err := fresh().SignWithFlags(r, loginData(r, p.sid, nil, nil), agent.SignatureFlagRsaSha512); err != nil {
		t.Fatalf("an RSA login: %v", err)
	}
	stranger := newPeer(t).key.PublicKey()
	for what, c := range map[string]struct {
		key  ssh.PublicKey
		data []byte
		fl   agent.SignatureFlags
	}{
		"a file (SSHSIG)":       {k, append([]byte("SSHSIG"), ssh.Marshal(struct{ A, B, C, D string }{"git", "", "sha512", "x"})...), 0},
		"plain text":            {k, []byte("hello"), 0},
		"nothing":               {k, nil, 0},
		"another message":       {k, loginData(k, p.sid, nil, func(l *login) { l.Type = 51 }), 0},
		"another service":       {k, loginData(k, p.sid, nil, func(l *login) { l.Service = "ssh-userauth" }), 0},
		"another method":        {k, loginData(k, p.sid, nil, func(l *login) { l.Method = "hostbased" }), 0},
		"no signature flag":     {k, loginData(k, p.sid, nil, func(l *login) { l.WithSignature = false }), 0},
		"another key inside":    {k, loginData(k, p.sid, nil, func(l *login) { l.Key = stranger.Marshal() }), 0},
		"another algorithm":     {k, loginData(k, p.sid, nil, func(l *login) { l.Algorithm = "ssh-rsa" }), 0},
		"more after it":         {k, append(loginData(k, p.sid, nil, nil), 1), 0},
		"more after a host":     {k, append(loginData(k, p.sid, p.host(), nil), 1), 0},
		"a key we do not have":  {stranger, loginData(stranger, p.sid, nil, nil), 0},
		"RSA with SHA-1":        {r, loginData(r, p.sid, nil, func(l *login) { l.Algorithm = ssh.KeyAlgoRSA }), 0},
		"RSA, two algorithms":   {r, loginData(r, p.sid, nil, nil), agent.SignatureFlagRsaSha256},
		"a certificate request": {k, append([]byte{0, 0, 0, 28}, "ssh-ed25519-cert-v01@openssh.com"...), 0},
	} {
		if _, err := fresh().SignWithFlags(c.key, c.data, c.fl); err == nil {
			t.Errorf("signed: %s", what)
		}
	}
	// Nothing of the agent can be changed from outside.
	a := fresh()
	if a.Add(agent.AddedKey{PrivateKey: rs}) == nil || a.Remove(k) == nil || a.RemoveAll() == nil || a.Lock([]byte("x")) == nil || a.Unlock([]byte("x")) == nil {
		t.Error("add, remove, lock or unlock was taken")
	}
	if got, err := a.List(); err != nil || len(got) != 2 {
		t.Errorf("list %v %v", got, err)
	}
	// Too long a message ends the connection.
	c := l.dial()
	_, _ = c.Write([]byte{0, 1, 0, 1, agentSign})
	if _, err := io.ReadFull(c, make([]byte, 1)); err == nil {
		t.Error("an answer to a message that is too long")
	}
}

func TestBoundConnections(t *testing.T) {
	l := newLab(t)
	l.must("makeKey", args{"name": "k"})
	l.must("macSwitch", args{"on": true, "id": "a", "new": true})
	k := l.keyFor("k")
	p, q := newPeer(t), newPeer(t)
	open := func(binds ...[]byte) (agent.ExtendedAgent, error) {
		a := agent.NewClient(l.dial())
		var last error
		for _, b := range binds {
			_, last = a.Extension(bindExtension, b)
		}
		return a, last
	}
	signs := func(a agent.Agent, data []byte) bool { _, err := a.Sign(k, data); return err == nil }

	a, err := open(p.bind(false))
	if err != nil {
		t.Fatalf("a true binding: %v", err)
	}
	if !signs(a, loginData(k, p.sid, p.host(), nil)) || !signs(a, loginData(k, p.sid, nil, nil)) {
		t.Error("a bound login was refused")
	}
	for what, data := range map[string][]byte{
		"another session":              loginData(k, q.sid, p.host(), nil),
		"another session, plain":       loginData(k, q.sid, nil, nil),
		"another server's key":         loginData(k, p.sid, q.host(), nil),
		"another server, both changed": loginData(k, q.sid, q.host(), nil),
	} {
		if signs(a, data) {
			t.Errorf("signed for %s", what)
		}
	}
	// The same binding again changes nothing. Another one ends it.
	if _, err := a.Extension(bindExtension, p.bind(false)); err != nil || !signs(a, loginData(k, p.sid, p.host(), nil)) {
		t.Errorf("bound twice: %v", err)
	}
	if _, err := a.Extension(bindExtension, q.bind(false)); err == nil || signs(a, loginData(k, q.sid, q.host(), nil)) || signs(a, loginData(k, p.sid, p.host(), nil)) {
		t.Error("a connection changed servers")
	}
	// Forwarded: nothing, whatever the far side binds next.
	for what, binds := range map[string][][]byte{"forwarded": {p.bind(true)}, "forwarded, then bound there": {p.bind(true), q.bind(false)}} {
		a, err := open(binds...)
		if err != nil {
			t.Errorf("%s: %v", what, err)
		}
		if got, err := a.List(); err != nil || len(got) != 0 {
			t.Errorf("%s: list %v %v", what, got, err)
		}
		if signs(a, loginData(k, p.sid, p.host(), nil)) || signs(a, loginData(k, q.sid, q.host(), nil)) {
			t.Errorf("%s: signed", what)
		}
	}
	// A binding with a false signature leaves nothing to ask for.
	lie := peerServer{q.key, p.sid}
	sig, _ := q.key.Sign(rand.Reader, p.sid)
	false1 := ssh.Marshal(struct {
		H, S, Sig []byte
		F         bool
	}{p.host(), p.sid, ssh.Marshal(sig), false})
	for what, b := range map[string][]byte{"another key's signature": false1, "junk": []byte("junk"), "empty": nil, "cut": lie.bind(false)[:40]} {
		a, err := open(b)
		if err == nil {
			t.Errorf("%s: taken", what)
		}
		if got, _ := a.List(); len(got) != 0 || signs(a, loginData(k, p.sid, nil, nil)) {
			t.Errorf("%s: still answered", what)
		}
	}
}

func TestEvents(t *testing.T) {
	l := newLab(t)
	l.must("makeKey", args{"name": "k"})
	l.must("macSwitch", args{"on": true, "id": "a", "new": true})
	c, err := net.Dial("unix", filepath.Join(l.dir, "control"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = fmt.Fprintln(c, `{"jsonrpc":"2.0","id":1,"method":"status"}`)
	in := bufio.NewScanner(c)
	in.Scan()
	k, p := l.keyFor("k"), newPeer(t)
	a := agent.NewClient(l.dial())
	_, _ = a.Extension(bindExtension, p.bind(false))
	_, _ = a.Sign(k, loginData(k, p.sid, p.host(), nil))
	_, _ = a.Sign(k, []byte("a file"))
	for _, want := range []event{
		{Event: "login", Key: "k", User: "me", Host: ssh.FingerprintSHA256(p.key.PublicKey())},
		{Event: "refused", Key: "k", Host: ssh.FingerprintSHA256(p.key.PublicKey()), Why: "not an SSH login"},
	} {
		if !in.Scan() {
			t.Fatal(in.Err())
		}
		var got struct {
			Method string
			Params event
		}
		if err := json.Unmarshal(in.Bytes(), &got); err != nil || got.Method != "used" || got.Params != want {
			t.Errorf("got %s, want %+v", in.Bytes(), want)
		}
	}
}

// Another program can write to the secret socket while a key is brought in.
// Then nothing is kept, whichever value came first.
func TestTwoValuesKeepNothing(t *testing.T) {
	l := newLab(t)
	mine, _, _ := keys(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	for _, pair := range [][2][]byte{
		{pemOf(t, other, ""), pemOf(t, mine, "")},
		{pemOf(t, mine, ""), pemOf(t, other, "")},
		{pemOf(t, mine, ""), []byte("x")},
	} {
		l.must("prepare", args{"name": "laptop"})
		if !l.secret(pair[0]) || !l.secret(pair[1]) {
			t.Fatal("not taken")
		}
		if _, err := l.brought(); err == nil || !strings.Contains(err.Error(), "another program") {
			t.Fatal(err)
		}
		if n := len(l.d.store.public()); n != 0 {
			t.Fatalf("%d keys kept", n)
		}
	}
	// A value alone is not kept before the app asks for it.
	l.must("prepare", args{"name": "laptop"})
	if !l.secret(pemOf(t, other, "")) || len(l.d.store.public()) != 0 {
		t.Fatal("kept before the app asked")
	}
	l.must("forget", nil)
	if _, err := l.brought(); err == nil {
		t.Fatal("still there after a cancel")
	}
}

// A key can ask for a lot of work per passphrase. Logins do not wait for it.
func TestSlowKeyDoesNotStopLogins(t *testing.T) {
	l := newLab(t)
	mine, _, _ := keys(t)
	block, _ := pem.Decode(pemOf(t, mine, "right"))
	// The rounds are after the 16 bytes of salt: 16 becomes 2048.
	at := bytes.Index(block.Bytes, []byte("bcrypt")) + len("bcrypt") + 4 + 4 + 16
	if binary.BigEndian.Uint32(block.Bytes[at:]) != 16 {
		t.Fatal("not where the rounds are")
	}
	binary.BigEndian.PutUint32(block.Bytes[at:], 2048)
	l.must("macSwitch", args{"on": true, "id": "a", "new": true})
	l.must("prepare", args{"name": "slow"})
	if !l.secret(pem.EncodeToMemory(block)) {
		t.Fatal("not taken")
	}
	if need, err := l.brought(); need != "passphrase" || err != nil {
		t.Fatal(need, err)
	}
	done := make(chan struct{})
	go func() { defer close(done); l.d.take([]byte("wrong")) }()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	if _, err := agent.NewClient(l.dial()).List(); err != nil {
		t.Fatal(err)
	}
	l.must("forget", nil)
	select {
	case <-done:
		t.Skip("this computer is too fast for the test")
	default:
	}
	if took := time.Since(start); took > time.Second {
		t.Fatalf("a login waited %s", took)
	}
}

// Silent connections make room for a new one.
func TestIdleConnectionsMakeRoom(t *testing.T) {
	l := newLab(t)
	l.must("macSwitch", args{"on": true, "id": "a", "new": true})
	first := agent.NewClient(l.dial())
	if _, err := first.List(); err != nil {
		t.Fatal(err)
	}
	for range maxClients - 1 {
		l.dial()
	}
	count := func() int { l.d.mu.Lock(); defer l.d.mu.Unlock(); return len(l.d.clients) }
	for end := time.Now().Add(5 * time.Second); count() < maxClients && time.Now().Before(end); {
		time.Sleep(time.Millisecond)
	}
	if _, err := first.List(); err != nil { // so it is not the silent one
		t.Fatal(err)
	}
	for range 5 {
		if _, err := agent.NewClient(l.dial()).List(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := first.List(); err != nil {
		t.Fatalf("the one in use was closed: %v", err)
	}
	// Connections that all asked just now are not closed for another one.
	for range 2 * maxClients {
		_, _ = agent.NewClient(l.dial()).List()
	}
	if _, err := first.List(); err != nil {
		t.Fatalf("a login under way was closed: %v", err)
	}
}

// "On" holds only with the id of the last approval, and a daemon that was
// stopped does not start with it.
func TestSwitchNeedsItsApproval(t *testing.T) {
	l := newLab(t)
	say := func(a args) bool {
		t.Helper()
		var got struct{ On bool }
		if err := l.rpc("macSwitch", a, &got); err != nil {
			t.Fatal(err)
		}
		if got.On != l.d.mac.now() {
			t.Fatal("it says another state than it has")
		}
		return got.On
	}
	if say(args{"on": true}) || say(args{"on": true, "id": "a"}) {
		t.Fatal("on without an approval")
	}
	if !say(args{"on": true, "id": "a", "new": true}) || !say(args{"on": true, "id": "a"}) {
		t.Fatal("not on")
	}
	l.stop()
	l.d.mac.ended()
	l.start()
	if l.d.mac.now() {
		t.Fatal("on before the app spoke")
	}
	if !say(args{"on": true, "id": "a"}) {
		t.Fatal("the approval was forgotten")
	}
	if say(args{"on": false}) || say(args{"on": true, "id": "a"}) {
		t.Fatal("an old approval turned it on")
	}
	if !say(args{"on": true, "id": "b", "new": true}) || say(args{"on": true, "id": "a"}) || say(args{"on": true, "id": "b"}) {
		t.Fatal("a wrong id must turn it off for good")
	}
}
