package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/spec/wire"
)

// DefaultListenWait is how long Start waits for a daemon to listen on its
// control socket. A daemon that stays up without listening past this bound
// fails Start.
const DefaultListenWait = 5 * time.Second

const (
	listenDialMin = 5 * time.Millisecond
	listenDialMax = 100 * time.Millisecond
)

// ControlMessage is one JSON line a daemon wrote on its control connection.
type ControlMessage struct {
	// Daemon is the daemon that wrote Msg.
	Daemon string
	// Msg is the JSON object, without the newline. Callers must not modify it.
	Msg json.RawMessage
}

type sub struct {
	ch   chan ControlMessage
	done chan struct{}
}

// errDidNotListen is returned when a daemon stays up without listening.
var errDidNotListen = errors.New("daemon did not listen on control socket")

func dialControl(path string) (net.Conn, error) {
	return net.Dial("unix", path)
}

// connect dials the daemon's control socket, reads replies, and reconnects
// after the connection drops. It never listens on the socket.
func (p *proc) connect(ctx context.Context) {
	defer p.connectWG.Done()
	delay := listenDialMin
	for {
		if ctx.Err() != nil {
			return
		}
		c, err := dialControl(p.controlPath)
		if err != nil {
			if sleepErr := sleepContext(ctx, delay); sleepErr != nil {
				return
			}
			if delay < listenDialMax {
				delay *= 2
				if delay > listenDialMax {
					delay = listenDialMax
				}
			}
			continue
		}
		delay = listenDialMin
		if ctx.Err() != nil || !p.setControl(c) {
			c.Close()
			return
		}
		p.readControl(c)
	}
}

func (p *proc) setControl(c net.Conn) bool {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return false
	}
	old := p.ctrl
	p.ctrl = c
	p.mu.Unlock()
	if old != nil && old != c {
		old.Close()
	}
	return true
}

func (p *proc) closeControl() {
	p.mu.Lock()
	p.closed = true
	c := p.ctrl
	p.ctrl = nil
	p.mu.Unlock()
	if c != nil {
		c.Close()
	}
	_ = removeSock(p.controlPath)
	p.clearChannelSockets()
}

func (p *proc) readControl(c net.Conn) {
	defer func() {
		p.mu.Lock()
		if p.ctrl == c {
			p.ctrl = nil
		}
		p.mu.Unlock()
		c.Close()
	}()
	br := bufio.NewReaderSize(c, 32<<10)
	for {
		line, err := readLimitedLine(br, wire.MaxControlLine)
		if err != nil {
			return
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] != '{' || !json.Valid(line) {
			continue
		}
		if p.deliver != nil {
			p.deliver(append([]byte(nil), line...))
		}
	}
}

// waitControl waits until the daemon is listening and the supervisor has
// connected, the daemon has exited, ctx is done, or bound elapses.
// An exit before listen is not an error: the restart loop handles it.
func (p *proc) waitControl(ctx context.Context, bound time.Duration) error {
	if bound <= 0 {
		bound = DefaultListenWait
	}
	timer := time.NewTimer(bound)
	defer timer.Stop()
	delay := listenDialMin
	for {
		p.mu.Lock()
		connected := p.ctrl != nil
		exited := !p.running && p.lastExit != ""
		p.mu.Unlock()
		if connected || exited {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		sleep := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			sleep.Stop()
			return ctx.Err()
		case <-timer.C:
			sleep.Stop()
			p.mu.Lock()
			connected = p.ctrl != nil
			exited = !p.running && p.lastExit != ""
			p.mu.Unlock()
			if connected || exited {
				return nil
			}
			return errDidNotListen
		case <-sleep.C:
		}
		if delay < listenDialMax {
			delay *= 2
			if delay > listenDialMax {
				delay = listenDialMax
			}
		}
	}
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// readLimitedLine reads one newline-terminated line without taking more than
// max content bytes. The newline is not returned. A line past the cap returns
// an error and stops; the caller closes the connection.
func readLimitedLine(r *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > 0 {
			content := frag
			nl := len(content) > 0 && content[len(content)-1] == '\n'
			if nl {
				content = content[:len(content)-1]
			}
			if len(buf)+len(content) > max {
				return nil, fmt.Errorf("supervisor: %w", wire.ErrLineTooLong)
			}
			buf = append(buf, content...)
			if nl {
				return buf, nil
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			if err == io.EOF && len(buf) == 0 {
				return nil, io.EOF
			}
			if err == io.EOF {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
}

// Send writes msg and a newline to the daemon's control connection.
// msg is one JSON object and must not contain a newline.
func (s *Supervisor) Send(plugin, daemon string, msg []byte) error {
	if s == nil {
		return fmt.Errorf("supervisor: %w", ErrUnknownPlugin)
	}
	if len(bytes.TrimSpace(msg)) == 0 {
		return errors.New("supervisor: empty control message")
	}
	if bytes.ContainsAny(msg, "\r\n") {
		return errors.New("supervisor: control message must be one line")
	}
	if len(msg) > wire.MaxControlLine {
		return fmt.Errorf("supervisor: %w", wire.ErrLineTooLong)
	}
	p, err := s.lookup(plugin, daemon)
	if err != nil {
		return err
	}
	p.mu.Lock()
	w := p.ctrl
	p.mu.Unlock()
	if w == nil {
		return fmt.Errorf("supervisor: %w", ErrNotConnected)
	}
	buf := make([]byte, len(msg)+1)
	copy(buf, msg)
	buf[len(msg)] = '\n'
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	if _, err := w.Write(buf); err != nil {
		return fmt.Errorf("supervisor: write control: %w", err)
	}
	return nil
}

// Subscribe returns daemon control lines for plugin. The cancel function
// stops delivery and is safe to call more than once.
//
// A send waits until this subscriber receives the line. That wait blocks the
// daemon's control read, so a line is not discarded while a subscriber is
// attached. A line that arrives while nobody is subscribed is discarded.
func (s *Supervisor) Subscribe(plugin string) (<-chan ControlMessage, func(), error) {
	if s == nil {
		return nil, nil, fmt.Errorf("supervisor: %w", ErrUnknownPlugin)
	}
	if !s.HasPlugin(plugin) {
		return nil, nil, fmt.Errorf("supervisor: %w", ErrUnknownPlugin)
	}
	sub := &sub{
		ch:   make(chan ControlMessage, 32),
		done: make(chan struct{}),
	}
	s.mu.Lock()
	s.subs[plugin] = append(s.subs[plugin], sub)
	s.mu.Unlock()
	var once sync.Once
	cancel := func() {
		once.Do(func() {
			s.mu.Lock()
			list := s.subs[plugin]
			for i, x := range list {
				if x == sub {
					s.subs[plugin] = append(list[:i], list[i+1:]...)
					break
				}
			}
			s.mu.Unlock()
			close(sub.done)
		})
	}
	return sub.ch, cancel, nil
}

// fanout delivers one daemon line to every current subscriber.
// It blocks until each subscriber accepts the line, which applies
// backpressure to the daemon's control read. With no subscriber the line
// is discarded. A cancelled subscriber or a stopping supervisor ends the wait.
func (s *Supervisor) fanout(plugin, daemon string, msg []byte) {
	s.mu.Lock()
	ctx := s.ctx
	subs := append([]*sub(nil), s.subs[plugin]...)
	s.mu.Unlock()
	if ctx == nil || len(subs) == 0 {
		return
	}
	cm := ControlMessage{Daemon: daemon, Msg: json.RawMessage(msg)}
	for _, sub := range subs {
		select {
		case <-ctx.Done():
			return
		case <-sub.done:
		case sub.ch <- cm:
		}
	}
}

// ControlSocket returns the unix socket the daemon listens on for control.
func (s *Supervisor) ControlSocket(plugin, daemon string) (string, error) {
	p, err := s.lookup(plugin, daemon)
	if err != nil {
		return "", err
	}
	return p.controlPath, nil
}

// ChannelSocket returns the unix socket the daemon listens on for channel.
func (s *Supervisor) ChannelSocket(plugin, daemon, channel string) (string, error) {
	p, err := s.lookup(plugin, daemon)
	if err != nil {
		return "", err
	}
	path, ok := p.channels[channel]
	if !ok {
		return "", fmt.Errorf("supervisor: %w", ErrUnknownChannel)
	}
	return path, nil
}
