package engine

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/dlebee/credential-vault/spec/vmux"
	"io"
	"net"
	"os"
	"time"

	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/spec/wire"
)

func (e *Engine) waitAgent(ctx context.Context, m vm.Machine) error {
	if ctx == nil {
		ctx = context.Background()
	}
	safety, cancel := context.WithTimeout(ctx, agentSafety)
	defer cancel()
	var last error
	for {
		if err := safety.Err(); err != nil {
			if last == nil {
				last = fmt.Errorf("engine: guest agent did not answer")
			}
			return fmt.Errorf("engine: wait for guest agent: %w", last)
		}
		c, err := m.Dial(safety, agent.DefaultVsockPort)
		if err != nil {
			last = err
			if !e.waitRetry(safety) {
				if last == nil {
					last = err
				}
				return fmt.Errorf("engine: wait for guest agent: %w", last)
			}
			continue
		}
		_, err = e.agentStatus(c)
		c.Close()
		if err == nil {
			return nil
		}
		last = err
		if !e.waitRetry(safety) {
			return fmt.Errorf("engine: wait for guest agent: %w", last)
		}
	}
}

// waitRetry pauses between agent dials. The injected clock is not used:
// tests freeze that clock, and a frozen AfterFunc would never fire. The
// pause is a retry interval, not a success deadline.
func (e *Engine) waitRetry(ctx context.Context) bool {
	timer := time.NewTimer(20 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func (e *Engine) dialAgent(ctx context.Context, m vm.Machine) (net.Conn, error) {
	return m.Dial(ctx, agent.DefaultVsockPort)
}

// What the vault sends is read as an untrusted program's output: never
// more than these sizes, and never waited for longer than these times. A
// vault that sends more, or nothing, fails the one request and holds
// nothing else up.
const (
	// guestReplyMax is the largest JSON reply read from the vault.
	guestReplyMax = 1 << 20
	// guestAckMax is the largest one-line acknowledgement read.
	guestAckMax = 4 << 10
	// agentQuick is for requests the agent answers from memory: status,
	// what is installed, a key for the login box, the first line of an
	// egress connection.
	agentQuick = 30 * time.Second
	// agentWork is for requests that do work in the vault: opening the
	// disk, starting or stopping daemons, removing a tool.
	agentWork = 5 * time.Minute
	// agentPush is for one file sent into the vault and installed there.
	// A runtime layer is hundreds of megabytes.
	agentPush = 15 * time.Minute
)

// bound gives one exchange on c until limit, and ends it when ctx does.
// The returned func stops watching ctx.
func bound(ctx context.Context, c net.Conn, limit time.Duration) func() {
	_ = c.SetDeadline(time.Now().Add(limit))
	stop := context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Now()) })
	return func() { stop() }
}

func (e *Engine) agentStatus(c net.Conn) (agent.Status, error) {
	_ = c.SetDeadline(time.Now().Add(agentQuick))
	if err := writeJSONLine(c, map[string]any{"op": "status"}); err != nil {
		return agent.Status{}, err
	}
	var st agent.Status
	dec := json.NewDecoder(io.LimitReader(c, guestReplyMax))
	if err := dec.Decode(&st); err != nil {
		return agent.Status{}, err
	}
	return st, nil
}

func (e *Engine) agentPush(ctx context.Context, m vm.Machine, op string, fields map[string]any, body []byte) error {
	_, err := e.agentPushReply(ctx, m, op, fields, body)
	return err
}

// agentPushReply is agentPush that also returns the digest of the file
// list the vault reports for what it installed ("" when it reports none).
func (e *Engine) agentPushReply(ctx context.Context, m vm.Machine, op string, fields map[string]any, body []byte) (string, error) {
	c, err := e.dialAgent(ctx, m)
	if err != nil {
		return "", err
	}
	defer c.Close()
	defer bound(ctx, c, agentPush)()
	sum := sha256.Sum256(body)
	fields["op"] = op
	fields["sha256"] = hex.EncodeToString(sum[:])
	fields["size"] = len(body)
	if err := writeJSONLine(c, fields); err != nil {
		return "", err
	}
	if _, err := c.Write(body); err != nil {
		return "", err
	}
	if err := wire.ReadReply(c); err != nil {
		return "", err
	}
	if op != "tool" {
		return "", nil
	}
	return installDigest(c), nil
}

func (e *Engine) agentStart(ctx context.Context, m vm.Machine, daemons []map[string]any) error {
	c, err := e.dialAgent(ctx, m)
	if err != nil {
		return err
	}
	defer c.Close()
	defer bound(ctx, c, agentWork)()
	if err := writeJSONLine(c, map[string]any{"op": "start", "daemons": daemons}); err != nil {
		return err
	}
	return wire.ReadReply(c)
}

func (e *Engine) agentStop(ctx context.Context, m vm.Machine, plugin string) error {
	c, err := e.dialAgent(ctx, m)
	if err != nil {
		return err
	}
	defer c.Close()
	defer bound(ctx, c, agentWork)()
	if err := writeJSONLine(c, map[string]any{"op": "stop", "plugin": plugin}); err != nil {
		return err
	}
	return wire.ReadReply(c)
}

func readOK(c net.Conn) error {
	return wire.ReadReply(c)
}

func writeJSONLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

func readFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}

// readIdentity reads an egress connection's first line: a proxy identity,
// or the vmux preface (mux true), after which rest carries smux.
func readIdentity(c net.Conn) (plugin, daemon string, rest net.Conn, mux bool, err error) {
	// The first line comes at once from the vault's own proxy. A
	// connection that sends none is closed instead of kept.
	_ = c.SetReadDeadline(time.Now().Add(agentQuick))
	br := bufio.NewReaderSize(c, 4<<10)
	line, err := readLine(br, 512)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		return "", "", nil, false, err
	}
	if string(line) == vmux.Preface {
		return "", "", &prefixConn{Conn: c, r: br}, true, nil
	}
	var id agent.ProxyIdentity
	if err := json.Unmarshal(line, &id); err != nil {
		return "", "", nil, false, err
	}
	if id.Plugin == "" || id.Daemon == "" {
		return "", "", nil, false, fmt.Errorf("engine: empty proxy identity")
	}
	return id.Plugin, id.Daemon, &prefixConn{Conn: c, r: br}, false, nil
}

func readLine(r *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(frag) > 0 {
			content := frag
			nl := content[len(content)-1] == '\n'
			if nl {
				content = content[:len(content)-1]
			}
			if len(buf)+len(content) > max {
				return nil, fmt.Errorf("engine: identity line too long")
			}
			buf = append(buf, content...)
			if nl {
				return buf, nil
			}
		}
		if err != nil {
			return nil, err
		}
	}
}

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }
