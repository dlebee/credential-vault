package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/guest/supervisor"
	"github.com/dlebee/credential-vault/spec/wire"
)

const controlDialTimeout = 2 * time.Second

func (a *Agent) serveOpen(ctx context.Context, conn *connReader, o wire.Open) {
	switch {
	case o.IsControl():
		a.serveControl(ctx, conn, o.Plugin)
	case o.IsChannel():
		a.serveChannel(conn, o)
	default:
		_ = writeResult(conn, &wire.ReplyError{Reason: "invalid open"})
	}
}

func (a *Agent) serveControl(ctx context.Context, conn *connReader, plugin string) {
	if a.sup == nil || !a.sup.HasPlugin(plugin) {
		_ = writeResult(conn, &wire.ReplyError{Reason: "unknown plugin"})
		return
	}
	if err := writeResult(conn, nil); err != nil {
		return
	}

	var mu sync.Mutex
	enc := wire.NewEncoder(conn)
	fctx, fcancel := context.WithCancel(ctx)
	defer fcancel()

	toApp := func(daemon string, msg []byte) {
		mu.Lock()
		werr := enc.Encode(wire.Control{Daemon: daemon, Msg: json.RawMessage(msg)})
		mu.Unlock()
		if werr == nil {
			return
		}
		if errors.Is(werr, wire.ErrMalformed) || errors.Is(werr, wire.ErrInvalidName) || errors.Is(werr, wire.ErrLineTooLong) {
			return
		}
		_ = conn.Close()
	}
	links := newDaemonLinks(a.sup, plugin, toApp)
	// Notes the supervisor writes for this plugin (integration calls for
	// the audit log) go out on this same stream.
	a.setControlOut(plugin, toApp)
	defer a.setControlOut(plugin, nil)
	defer links.close()
	go func() {
		<-fctx.Done()
		links.close()
	}()
	go links.connectAll(fctx)

	dec := wire.NewDecoder(conn)
	for {
		c, err := dec.Decode()
		if err != nil {
			break
		}
		line, err := appRequest(c.Msg)
		if err != nil {
			// Integration calls (cv/git/v1/git-credential, ...) carry
			// tokens and kubeconfigs between daemons in this vault. They
			// come only through the supervisor's relay, never from the Mac,
			// so plugin.wasm cannot ask a daemon for them.
			writeDaemonError(&mu, enc, c, err)
			continue
		}
		if err := links.send(fctx, c.Daemon, line); err != nil {
			writeDaemonError(&mu, enc, c, err)
		}
	}
	fcancel()
	links.close()
	links.wait()
}

var (
	errIntegrationFromApp = errors.New("integration calls come only from plugins in this vault")
	errRequestFromApp     = errors.New("control lines from the app must be one JSON-RPC request")
)

// appRequestFields are the only members a line from the app may have: the
// engine sends JSON-RPC requests and nothing else (protocol.Request).
var appRequestFields = []string{"jsonrpc", "id", "method", "params"}

// appRequest checks one line the app sends to a daemon and returns the line
// to forward in its place.
//
// Daemons decode with encoding/json, which matches member names ignoring
// case (Unicode simple folding) and keeps the last of several. A check
// that read only the exact key "method" would judge one method while the
// daemon ran another, for example {"Method":"cv/git/v1/git-credential"}.
// So the line must be a single object whose members are exactly the
// request fields, each spelled in lower case, none repeated in any case.
// The method must be a string without a slash: integration calls
// (<namespace>/v<N>/<call>) come only from daemons in this vault.
//
// The returned line is re-encoded from the members checked here, so the
// daemon reads exactly what was judged.
func appRequest(msg json.RawMessage) (json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(msg))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errRequestFromApp
	}
	fields := make(map[string]json.RawMessage, len(appRequestFields))
	var seen []string
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, errRequestFromApp
		}
		k, ok := t.(string)
		if !ok {
			return nil, errRequestFromApp
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, errRequestFromApp
		}
		for _, prev := range seen {
			if strings.EqualFold(prev, k) {
				return nil, errRequestFromApp
			}
		}
		seen = append(seen, k)
		if !knownAppField(k) {
			return nil, errRequestFromApp
		}
		fields[k] = v
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, errRequestFromApp
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errRequestFromApp
	}

	raw, ok := fields["method"]
	if !ok || len(raw) == 0 || raw[0] != '"' {
		return nil, errRequestFromApp
	}
	var method string
	if err := json.Unmarshal(raw, &method); err != nil {
		return nil, errRequestFromApp
	}
	if strings.Contains(method, "/") {
		return nil, errIntegrationFromApp
	}
	canon, err := json.Marshal(method)
	if err != nil {
		return nil, errRequestFromApp
	}
	fields["method"] = canon

	var out bytes.Buffer
	out.WriteByte('{')
	first := true
	for _, name := range appRequestFields {
		v, ok := fields[name]
		if !ok {
			continue
		}
		if !first {
			out.WriteByte(',')
		}
		first = false
		out.WriteByte('"')
		out.WriteString(name)
		out.WriteString(`":`)
		out.Write(v)
	}
	out.WriteByte('}')
	return out.Bytes(), nil
}

func knownAppField(k string) bool {
	for _, name := range appRequestFields {
		if k == name {
			return true
		}
	}
	return false
}

func writeDaemonError(mu *sync.Mutex, enc *wire.Encoder, c wire.Control, cause error) {
	body, ok := rpcError(c.Msg, daemonErrorText(cause))
	if !ok {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	_ = enc.Encode(wire.Control{Daemon: c.Daemon, Msg: body})
}

func daemonErrorText(err error) string {
	switch {
	case errors.Is(err, supervisor.ErrUnknownDaemon):
		return "unknown daemon"
	case errors.Is(err, supervisor.ErrNotConnected):
		return "daemon not connected"
	case errors.Is(err, supervisor.ErrUnknownPlugin):
		return "unknown plugin"
	case errors.Is(err, errIntegrationFromApp), errors.Is(err, errRequestFromApp):
		return err.Error()
	default:
		return "daemon control failed"
	}
}

// rpcError builds a JSON-RPC error object for a request. A notification
// (no id) produces ok == false and no reply.
func rpcError(msg json.RawMessage, message string) (json.RawMessage, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(msg, &fields); err != nil {
		return nil, false
	}
	id, ok := fields["id"]
	if !ok || len(id) == 0 {
		return nil, false
	}
	raw, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      json.RawMessage(id),
		"error": map[string]any{
			"code":    -32000,
			"message": message,
		},
	})
	if err != nil {
		return nil, false
	}
	return raw, true
}

func (a *Agent) serveChannel(conn *connReader, o wire.Open) {
	if a.sup == nil {
		_ = writeResult(conn, &wire.ReplyError{Reason: "unknown plugin"})
		return
	}
	path, err := a.sup.ChannelSocket(o.Plugin, o.Daemon, o.Channel)
	if err != nil {
		_ = writeResult(conn, &wire.ReplyError{Reason: channelReason(err)})
		return
	}
	d, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		_ = writeResult(conn, &wire.ReplyError{Reason: "channel not available"})
		return
	}
	defer d.Close()
	if err := writeResult(conn, nil); err != nil {
		return
	}
	_, _ = wire.Splice(conn, d)
}

func channelReason(err error) string {
	switch {
	case errors.Is(err, supervisor.ErrUnknownPlugin):
		return "unknown plugin"
	case errors.Is(err, supervisor.ErrUnknownDaemon):
		return "unknown daemon"
	case errors.Is(err, supervisor.ErrUnknownChannel):
		return "unknown channel"
	default:
		return "channel not available"
	}
}

const (
	controlConnectBound = 5 * time.Second
	controlConnectMin   = 20 * time.Millisecond
	controlConnectMax   = 200 * time.Millisecond
)

// daemonLinks holds one control connection per daemon for one app control
// connection. When the app control connection opens, every daemon of that
// plugin is dialed (retrying until it listens, bounded) so notifications
// written before the first app send are forwarded. A dropped connection is
// replaced on the next send, including after a daemon restart.
type daemonLinks struct {
	sup    *supervisor.Supervisor
	plugin string
	onMsg  func(daemon string, msg []byte)

	mu     sync.Mutex
	closed bool
	conns  map[string]*daemonLink
	wg     sync.WaitGroup
}

type daemonLink struct {
	conn    net.Conn
	writeMu sync.Mutex
}

func newDaemonLinks(sup *supervisor.Supervisor, plugin string, onMsg func(string, []byte)) *daemonLinks {
	return &daemonLinks{
		sup:    sup,
		plugin: plugin,
		onMsg:  onMsg,
		conns:  map[string]*daemonLink{},
	}
}

func (d *daemonLinks) connectAll(ctx context.Context) {
	if d.sup == nil {
		return
	}
	deadline := time.Now().Add(controlConnectBound)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	var names []string
	for _, st := range d.sup.Status() {
		if st.Plugin == d.plugin {
			names = append(names, st.Name)
		}
	}
	for _, name := range names {
		d.wg.Add(1)
		go func(daemon string) {
			defer d.wg.Done()
			delay := controlConnectMin
			for {
				if ctx.Err() != nil || time.Now().After(deadline) {
					return
				}
				if _, err := d.get(ctx, daemon); err == nil {
					return
				}
				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				if delay < controlConnectMax {
					delay *= 2
					if delay > controlConnectMax {
						delay = controlConnectMax
					}
				}
			}
		}(name)
	}
}

func (d *daemonLinks) send(ctx context.Context, daemon string, msg []byte) error {
	link, err := d.get(ctx, daemon)
	if err != nil {
		return err
	}
	if err := link.write(msg); err != nil {
		d.drop(daemon, link)
		link, err = d.get(ctx, daemon)
		if err != nil {
			return err
		}
		if err := link.write(msg); err != nil {
			d.drop(daemon, link)
			return fmt.Errorf("agent: %w", supervisor.ErrNotConnected)
		}
	}
	return nil
}

func (d *daemonLinks) get(ctx context.Context, daemon string) (*daemonLink, error) {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, fmt.Errorf("agent: %w", supervisor.ErrNotConnected)
	}
	if link := d.conns[daemon]; link != nil {
		d.mu.Unlock()
		return link, nil
	}
	d.mu.Unlock()

	path, err := d.sup.ControlSocket(d.plugin, daemon)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: controlDialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, fmt.Errorf("agent: %w", supervisor.ErrNotConnected)
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		conn.Close()
		return nil, fmt.Errorf("agent: %w", supervisor.ErrNotConnected)
	}
	if existing := d.conns[daemon]; existing != nil {
		conn.Close()
		return existing, nil
	}
	link := &daemonLink{conn: conn}
	d.conns[daemon] = link
	d.wg.Add(1)
	go d.readLoop(daemon, link)
	return link, nil
}

func (l *daemonLink) write(msg []byte) error {
	if len(bytes.TrimSpace(msg)) == 0 {
		return errors.New("agent: empty control message")
	}
	if bytes.ContainsAny(msg, "\r\n") {
		return errors.New("agent: control message must be one line")
	}
	if len(msg) > wire.MaxControlLine {
		return fmt.Errorf("agent: %w", wire.ErrLineTooLong)
	}
	buf := make([]byte, len(msg)+1)
	copy(buf, msg)
	buf[len(msg)] = '\n'
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	_, err := l.conn.Write(buf)
	return err
}

func (d *daemonLinks) readLoop(daemon string, link *daemonLink) {
	defer d.wg.Done()
	defer d.drop(daemon, link)
	br := bufio.NewReaderSize(link.conn, 32<<10)
	for {
		line, err := readLimitedLine(br, wire.MaxControlLine)
		if err != nil {
			return
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] != '{' || !json.Valid(line) {
			continue
		}
		if d.onMsg != nil {
			d.onMsg(daemon, append([]byte(nil), line...))
		}
	}
}

func (d *daemonLinks) drop(daemon string, link *daemonLink) {
	d.mu.Lock()
	cur := d.conns[daemon]
	if cur == link {
		delete(d.conns, daemon)
	}
	d.mu.Unlock()
	if link != nil && link.conn != nil {
		link.conn.Close()
	}
}

func (d *daemonLinks) close() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	d.closed = true
	conns := d.conns
	d.conns = map[string]*daemonLink{}
	d.mu.Unlock()
	for _, link := range conns {
		if link != nil && link.conn != nil {
			link.conn.Close()
		}
	}
}

func (d *daemonLinks) wait() {
	d.wg.Wait()
}

// readLimitedLine reads one newline-terminated line without taking more than
// max content bytes. The newline is not returned.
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
				return nil, fmt.Errorf("agent: %w", wire.ErrLineTooLong)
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

// setControlOut records (or, with nil, forgets) where lines for plugin's
// open control stream to the app are written.
func (a *Agent) setControlOut(plugin string, out func(daemon string, msg []byte)) {
	a.outMu.Lock()
	defer a.outMu.Unlock()
	if a.out == nil {
		a.out = map[string]func(string, []byte){}
	}
	if out == nil {
		delete(a.out, plugin)
		return
	}
	a.out[plugin] = out
}

// toControlOut writes a supervisor note to plugin's control stream, if one
// is open. The supervisor calls it for integration audit notes.
func (a *Agent) toControlOut(plugin, daemon string, note []byte) {
	a.outMu.Lock()
	out := a.out[plugin]
	a.outMu.Unlock()
	if out != nil {
		out(daemon, note)
	}
}
