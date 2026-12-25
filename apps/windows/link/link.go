//go:build windows

package link

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/xtaci/smux"
)

// maxMessage is the longest message either side takes.
const maxMessage = 8 << 20

// Handler answers one request. It ends early when ctx does: the other side
// gave up.
type Handler func(ctx context.Context, op string, in json.RawMessage) (any, error)

// Stream is what a Handler answers a Peer.Dial with. It gets the connection and
// has it until it returns.
type Stream func(c net.Conn)

// Peer is one end of a connection. Both ends can ask and answer.
type Peer struct {
	sess *smux.Session
	done chan struct{}
	once sync.Once

	omu    sync.Mutex
	one    *smux.Stream // one-way messages, in order
	onMsg  func([]byte)
	handle Handler
}

type request struct {
	Op string `json:"op"`
	// Stream asks for a Stream: the connection stays, for bytes both ways.
	Stream bool            `json:"stream,omitempty"`
	In     json.RawMessage `json:"in,omitempty"`
}

type reply struct {
	Out json.RawMessage `json:"out,omitempty"`
	Err string          `json:"err,omitempty"`
}

// ErrGone means the other side closed or ended.
var ErrGone = errors.New("link: the other side is gone")

const opMessages = "\x00messages"

// NewPeer starts one end over c. onMessage gets the other side's one-way
// messages, one at a time and in order; h answers its requests. server is true
// on exactly one end.
func NewPeer(c net.Conn, server bool, h Handler, onMessage func([]byte)) (*Peer, error) {
	conf := smux.DefaultConfig()
	conf.Version = 2
	conf.KeepAliveDisabled = true // a pipe says when its other end is gone
	conf.MaxReceiveBuffer = 32 << 20
	conf.MaxStreamBuffer = 4 << 20
	open := smux.Client
	if server {
		open = smux.Server
	}
	sess, err := open(c, conf)
	if err != nil {
		return nil, err
	}
	p := &Peer{sess: sess, done: make(chan struct{}), handle: h, onMsg: onMessage}
	go p.accept()
	return p, nil
}

func (p *Peer) accept() {
	defer p.Close()
	for {
		st, err := p.sess.AcceptStream()
		if err != nil {
			return
		}
		go p.serve(st)
	}
}

func (p *Peer) serve(st *smux.Stream) {
	defer st.Close()
	var r request
	raw, err := readMsg(st)
	if err != nil || json.Unmarshal(raw, &r) != nil {
		return
	}
	if r.Op == opMessages {
		for {
			m, err := readMsg(st)
			if err != nil {
				return
			}
			if p.onMsg != nil {
				p.onMsg(m)
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if !r.Stream {
		go func() { // the asker sends nothing more: a read ends when it gives up
			_, _ = st.Read(make([]byte, 1))
			cancel()
		}()
	}
	var stream Stream
	var out reply
	if p.handle == nil {
		out.Err = "not answered here"
	} else if v, err := p.handle(ctx, r.Op, r.In); err != nil {
		out.Err = err.Error()
	} else if stream, _ = v.(Stream); r.Stream != (stream != nil) {
		out.Err = "not answered this way"
	} else if v != nil && stream == nil {
		if out.Out, err = json.Marshal(v); err != nil {
			out.Err = err.Error()
		}
	}
	b, _ := json.Marshal(out)
	clear(out.Out)
	err = writeMsg(st, b)
	clear(b)
	if r.Stream && out.Err == "" {
		if err == nil {
			stream(st)
		}
		return
	}
	// Closing drops what the asker has not read: let it close first.
	select {
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
	}
}

// Remote is an error the other side answered with.
type Remote struct{ Text string }

func (e Remote) Error() string { return e.Text }

// Call asks the other side and waits for its answer, or until ctx ends.
func (p *Peer) Call(ctx context.Context, op string, in, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	st, err := p.sess.OpenStream()
	if err != nil {
		return ErrGone
	}
	defer st.Close()
	stop := context.AfterFunc(ctx, func() { _ = st.Close() })
	defer stop()
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	b, err := json.Marshal(request{Op: op, In: raw})
	if err != nil {
		return err
	}
	clear(raw)
	err = writeMsg(st, b)
	clear(b)
	if err == nil {
		b, err = readMsg(st)
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrGone
	}
	defer clear(b)
	var r reply
	if err := json.Unmarshal(b, &r); err != nil {
		return fmt.Errorf("link: answer: %w", err)
	}
	defer clear(r.Out)
	if r.Err != "" {
		return Remote{r.Err}
	}
	if out == nil || r.Out == nil {
		return nil
	}
	return json.Unmarshal(r.Out, out)
}

// Dial asks the other side for a connection of its own, which lasts until
// either side closes it. ctx only bounds the asking.
func (p *Peer) Dial(ctx context.Context, op string, in any) (net.Conn, error) {
	raw, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(request{Op: op, In: raw, Stream: true})
	if err != nil {
		return nil, err
	}
	st, err := p.sess.OpenStream()
	if err != nil {
		return nil, ErrGone
	}
	stop := context.AfterFunc(ctx, func() { _ = st.Close() })
	if err = writeMsg(st, b); err == nil {
		b, err = readMsg(st)
	}
	var r reply
	switch {
	case !stop():
		err = ctx.Err()
	case err != nil:
		err = ErrGone
	default:
		if err = json.Unmarshal(b, &r); err == nil && r.Err != "" {
			err = Remote{r.Err}
		}
	}
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	return st, nil
}

// Send sends a one-way message. Messages arrive in the order they were sent.
func (p *Peer) Send(m []byte) error {
	p.omu.Lock()
	defer p.omu.Unlock()
	if p.one == nil {
		st, err := p.sess.OpenStream()
		if err != nil {
			return ErrGone
		}
		b, _ := json.Marshal(request{Op: opMessages})
		if err := writeMsg(st, b); err != nil {
			return ErrGone
		}
		p.one = st
	}
	// A window that stopped reading must not hold up the vaults.
	_ = p.one.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := writeMsg(p.one, m); err != nil {
		go p.Close() // half a message may be out: this connection is done
		return ErrGone
	}
	return nil
}

// Done is closed when the connection ends.
func (p *Peer) Done() <-chan struct{} { return p.done }

// Close ends the connection. Handlers of the other side's requests are told.
func (p *Peer) Close() {
	p.once.Do(func() {
		_ = p.sess.Close()
		close(p.done)
	})
}

func writeMsg(w io.Writer, m []byte) error {
	if len(m) > maxMessage {
		return errors.New("link: message too long")
	}
	b := append(binary.BigEndian.AppendUint32(make([]byte, 0, len(m)+4), uint32(len(m))), m...)
	_, err := w.Write(b)
	clear(b)
	return err
}

func readMsg(r io.Reader) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n > maxMessage {
		return nil, errors.New("link: message too long")
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}
