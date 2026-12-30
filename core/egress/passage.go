package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Passage is a way to one host and port for one plugin's daemon, for as long
// as a step takes that the person approved. It is only in memory: a lock, a
// crash or its end leaves nothing open, unlike a rule. A rule that blocks the
// host still blocks it.
type Passage struct {
	ID   Identity
	Host string // a name, or an IPv4 address, which may be a private one
	Port int
	// Plain allows a stream that is not TLS, such as SSH.
	Plain bool
	// Once is for a single connection.
	Once bool
	// For is how long it lasts, connections included.
	For time.Duration
}

type passage struct {
	Passage
	until time.Time
	used  bool
}

// passageReason is what the activity says of a connection through a passage.
const passageReason = "allowed for one sign-in"

// Open opens a passage. The caller has asked the person. closePassage ends it,
// and the connections that went through it.
func (p *Proxy) Open(ps Passage) (closePassage func(), err error) {
	if p == nil {
		return nil, errors.New("egress: open: nil proxy")
	}
	if ps.ID.Vault == "" || !validName(ps.ID.Plugin) || !validName(ps.ID.Daemon) || ps.Host == "" || ps.Port < 1 || ps.Port > 65535 || ps.For <= 0 {
		return nil, errors.New("egress: open: not a passage")
	}
	ps.Host = strings.ToLower(ps.Host)
	way := &passage{Passage: ps, until: p.now().Add(ps.For)}
	p.mu.Lock()
	if p.passages == nil {
		p.passages = map[*passage]struct{}{}
	}
	p.passages[way] = struct{}{}
	p.mu.Unlock()
	end := func() {
		p.mu.Lock()
		_, open := p.passages[way]
		delete(p.passages, way)
		p.mu.Unlock()
		if open {
			_ = p.Recheck(ps.ID.Vault)
		}
	}
	timer := time.AfterFunc(ps.For, end)
	return func() { timer.Stop(); end() }, nil
}

// passageFor is the open passage for a new connection, and uses it up when it
// is for one.
func (p *Proxy) passageFor(id Identity, host string, port int) *passage {
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	for way := range p.passages {
		if way.ID == id && way.Host == strings.ToLower(host) && way.Port == port && now.Before(way.until) && !(way.Once && way.used) {
			way.used = true
			return way
		}
	}
	return nil
}

func (p *Proxy) isOpen(way *passage) bool {
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.passages[way]
	return ok && now.Before(way.until)
}

// Dial connects the app itself to a host the person has just named, to see who
// answers there. The name is resolved once and the addresses are screened as
// for a vault, and a host that a rule of id's vault blocks is refused. The
// caller must send nothing secret.
func (p *Proxy) Dial(ctx context.Context, id Identity, host string, port int) (net.Conn, error) {
	if p == nil {
		return nil, errors.New("egress: dial: nil proxy")
	}
	d, err := p.rules.Allowed(id.Vault, id.Plugin, id.Daemon, host, port)
	if err != nil {
		return nil, err
	}
	if d.Rule != nil && d.Rule.Blocked {
		return nil, errors.New(d.Reason)
	}
	ip, literal := parseLiteral(host)
	ips := []net.IP{ip}
	if !literal {
		if ips, err = p.lookup(ctx, host); err != nil {
			return nil, fmt.Errorf("resolve failed: %s", shortErr(err))
		}
	}
	if _, why := screen(ips, literal); why != "" {
		return nil, errors.New(why)
	}
	c, _, err := p.dialPinned(ctx, host, port, ips)
	return c, err
}
