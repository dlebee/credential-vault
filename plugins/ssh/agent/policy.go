package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"

	"golang.org/x/crypto/ssh"
)

// The agent protocol (draft-ietf-sshm-ssh-agent), as much of it as a login
// needs. Everything else is answered with a failure.
const (
	agentFailure       = 5
	agentSuccess       = 6
	agentList          = 11
	agentListAnswer    = 12
	agentSign          = 13
	agentSignAnswer    = 14
	agentExtension     = 27
	agentExtFailure    = 28
	flagSHA256         = 2
	flagSHA512         = 4
	maxAgentMessage    = 64 << 10 // a login is a few kB
	userauthRequest    = 50
	bindExtension      = "session-bind@openssh.com"
	methodPublicKey    = "publickey"
	methodHostbound    = "publickey-hostbound-v00@openssh.com"
	connectionProtocol = "ssh-connection"
)

// client is one program connected to the agent.
//
// ssh (8.9 and later) first tells the agent which server it is talking to,
// with that server's signature over the session. From then on this connection
// gets signatures for that one session, and none at all when the requests come
// from the server's side (agent forwarding).
type client struct {
	keys source
	tell func(event)
	// asked is called for each whole request.
	asked func()

	bound     bool
	forwarded bool
	dead      bool // a binding that did not hold: nothing more for this one
	session   []byte
	hostKey   []byte
}

// event is a line for the activity log.
type event struct {
	Event string `json:"event"` // login or refused
	Key   string `json:"key,omitempty"`
	User  string `json:"user,omitempty"`
	Host  string `json:"host,omitempty"` // the server key's fingerprint
	Why   string `json:"why,omitempty"`
}

func (c *client) serve(conn net.Conn) {
	for {
		var head [4]byte
		if _, err := io.ReadFull(conn, head[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(head[:])
		if n == 0 || n > maxAgentMessage {
			return
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(conn, msg); err != nil {
			return
		}
		if c.asked != nil {
			c.asked()
		}
		out := c.answer(msg[0], msg[1:])
		if _, err := conn.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(out))), out...)); err != nil {
			return
		}
	}
}

func (c *client) answer(kind byte, body []byte) []byte {
	switch kind {
	case agentList:
		return c.list()
	case agentSign:
		sig, ev, err := c.sign(body)
		if err != nil {
			ev.Event, ev.Why = "refused", err.Error()
			c.tell(ev)
			return []byte{agentFailure}
		}
		ev.Event = "login"
		c.tell(ev)
		return append([]byte{agentSignAnswer}, ssh.Marshal(struct{ Sig []byte }{ssh.Marshal(sig)})...)
	case agentExtension:
		var ext struct {
			Name string
			Rest []byte `ssh:"rest"`
		}
		if ssh.Unmarshal(body, &ext) != nil || ext.Name != bindExtension {
			return []byte{agentFailure}
		}
		if err := c.bind(ext.Rest); err != nil {
			c.dead = true
			c.tell(event{Event: "refused", Why: err.Error()})
			return []byte{agentExtFailure}
		}
		return []byte{agentSuccess}
	}
	return []byte{agentFailure}
}

func (c *client) list() []byte {
	type entry struct {
		Blob    []byte
		Comment string
	}
	var keys []pubKey
	if !c.forwarded && !c.dead {
		keys = c.keys.public()
	}
	out := binary.BigEndian.AppendUint32([]byte{agentListAnswer}, uint32(len(keys)))
	for _, k := range keys {
		out = append(out, ssh.Marshal(entry{k.key.Marshal(), k.name})...)
	}
	return out
}

func (c *client) bind(body []byte) error {
	var m struct {
		Host, Session, Sig []byte
		Forwarding         bool
	}
	if ssh.Unmarshal(body, &m) != nil || len(m.Session) == 0 {
		return errors.New("a binding that cannot be read")
	}
	host, err := ssh.ParsePublicKey(m.Host)
	if err != nil {
		return errors.New("a server key of an unknown kind")
	}
	var sig ssh.Signature
	if ssh.Unmarshal(m.Sig, &sig) != nil || host.Verify(m.Session, &sig) != nil {
		return errors.New("a server's signature that is wrong")
	}
	if c.bound && !c.forwarded && (m.Forwarding || !bytes.Equal(m.Session, c.session) || !bytes.Equal(m.Host, c.hostKey)) {
		return errors.New("a connection that changed servers")
	}
	c.bound, c.session, c.hostKey = true, m.Session, m.Host
	c.forwarded = c.forwarded || m.Forwarding
	return nil
}

// login is what a client signs to log in (RFC 4252, section 7).
type login struct {
	Session       []byte
	Type          byte
	User          string
	Service       string
	Method        string
	WithSignature bool
	Algorithm     string
	Key           []byte
	Rest          []byte `ssh:"rest"`
}

// sign answers a request for a signature. It signs an SSH login and nothing
// else: not a file, a commit or a certificate.
func (c *client) sign(body []byte) (*ssh.Signature, event, error) {
	var ev event
	var m struct {
		Key, Data []byte
		Flags     uint32
	}
	if ssh.Unmarshal(body, &m) != nil {
		return nil, ev, errors.New("a request that cannot be read")
	}
	var key *pubKey
	for _, k := range c.keys.public() {
		if bytes.Equal(k.key.Marshal(), m.Key) {
			key = &k
			break
		}
	}
	if key == nil {
		return nil, ev, errors.New("a key this vault does not have")
	}
	ev.Key = key.name
	if c.bound {
		if hk, err := ssh.ParsePublicKey(c.hostKey); err == nil {
			ev.Host = ssh.FingerprintSHA256(hk)
		}
	}
	switch {
	case c.dead:
		return nil, ev, errors.New("the server's identity was not proven")
	case c.forwarded:
		return nil, ev, errors.New("asked from a server, through agent forwarding")
	}
	var l login
	if ssh.Unmarshal(m.Data, &l) != nil || l.Type != userauthRequest || l.Service != connectionProtocol || !l.WithSignature || !bytes.Equal(l.Key, m.Key) {
		return nil, ev, errors.New("not an SSH login")
	}
	ev.User = l.User
	switch l.Method {
	case methodPublicKey:
		if len(l.Rest) != 0 {
			return nil, ev, errors.New("not an SSH login")
		}
	case methodHostbound:
		var h struct{ Host []byte }
		if ssh.Unmarshal(l.Rest, &h) != nil {
			return nil, ev, errors.New("not an SSH login")
		}
		if c.bound && !bytes.Equal(h.Host, c.hostKey) {
			return nil, ev, errors.New("a login to another server")
		}
	default:
		return nil, ev, errors.New("not an SSH login")
	}
	if c.bound && !bytes.Equal(l.Session, c.session) {
		return nil, ev, errors.New("a login to another server")
	}
	want := key.key.Type()
	if want == ssh.KeyAlgoRSA {
		switch {
		case m.Flags&flagSHA512 != 0:
			want = ssh.KeyAlgoRSASHA512
		case m.Flags&flagSHA256 != 0:
			want = ssh.KeyAlgoRSASHA256
		default:
			return nil, ev, errors.New("the server is too old: it knows RSA keys only with SHA-1")
		}
	}
	if l.Algorithm != want {
		return nil, ev, errors.New("not an SSH login")
	}
	sig, err := c.keys.sign(m.Key, m.Data, want)
	if err != nil {
		return nil, ev, errors.New("the key could not be used")
	}
	return sig, ev, nil
}
