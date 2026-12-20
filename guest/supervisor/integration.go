package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dlebee/credential-vault/spec/wire"
)

// Integration is what one plugin's manifest says about integrations, as
// the engine passes it at start. A call's full name is
// <Namespace of the accepting plugin>/<v<N>/<call>>.
type Integration struct {
	// Namespace is this plugin's namespace, such as cv/kubernetes.
	Namespace string `json:"namespace"`
	// Title is the plugin's display name, for callers to show.
	Title string `json:"title,omitempty"`
	// Accepts are v<N>/<call> entries other plugins may answer for it.
	Accepts []string `json:"accepts,omitempty"`
	// Provides maps a target plugin id to what this plugin answers for it.
	Provides map[string]Provided `json:"provides,omitempty"`
}

// Provided is what a plugin answers for one other plugin.
type Provided struct {
	Name  string   `json:"name"`
	Calls []string `json:"calls"`
}

// IntegrationCallTimeout bounds one relayed call.
const IntegrationCallTimeout = 3 * time.Minute

// MethodIntegrationCalled is the notification the supervisor writes to the
// calling plugin's subscribers after each relayed call, for the audit log.
const MethodIntegrationCalled = "integration.called"

const relayIDPrefix = "cv-int-"

type relay struct {
	mu      sync.Mutex
	hook    func(plugin, daemon string, note []byte)
	integ   map[string]*Integration
	waiters map[string]chan json.RawMessage
	seq     atomic.Uint64
}

// intRequest is one line a daemon writes on CV_INTEGRATION_SOCKET.
type intRequest struct {
	ID     json.RawMessage `json:"id"`
	Call   string          `json:"call"`
	To     string          `json:"to,omitempty"`
	For    string          `json:"for,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
}

type intError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type intReply struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *intError       `json:"error,omitempty"`
}

// ProviderInfo is one plugin that answers a call, as "providers" returns it.
type ProviderInfo struct {
	Plugin string `json:"plugin"`
	Title  string `json:"title"`
}

func (s *Supervisor) setIntegration(plugin string, in *Integration) {
	s.relay.mu.Lock()
	defer s.relay.mu.Unlock()
	if s.relay.integ == nil {
		s.relay.integ = map[string]*Integration{}
	}
	if in == nil {
		delete(s.relay.integ, plugin)
		return
	}
	s.relay.integ[plugin] = in
}

func (s *Supervisor) integration(plugin string) *Integration {
	s.relay.mu.Lock()
	defer s.relay.mu.Unlock()
	return s.relay.integ[plugin]
}

// providers lists the running plugins that answer full for the caller.
func (s *Supervisor) providers(caller *Integration, callerID, call string) []ProviderInfo {
	s.relay.mu.Lock()
	defer s.relay.mu.Unlock()
	var out []ProviderInfo
	for id, in := range s.relay.integ {
		if id == callerID || !providesCall(in, callerID, caller.Namespace, call) {
			continue
		}
		title := in.Title
		if title == "" {
			title = id
		}
		out = append(out, ProviderInfo{Plugin: id, Title: title})
	}
	slices.SortFunc(out, func(a, b ProviderInfo) int { return strings.Compare(a.Title, b.Title) })
	return out
}

func providesCall(in *Integration, callerID, namespace, call string) bool {
	if in == nil {
		return false
	}
	p, ok := in.Provides[callerID]
	return ok && p.Name == namespace && slices.Contains(p.Calls, call)
}

// relayReply takes a daemon line that answers a relayed call. It returns
// false for every other line, which then goes to the app as before.
func (s *Supervisor) relayReply(msg []byte) bool {
	if !bytes.Contains(msg, []byte(`"`+relayIDPrefix)) {
		return false
	}
	var head struct {
		ID     string          `json:"id"`
		Method string          `json:"method"`
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(msg, &head); err != nil || head.Method != "" || !strings.HasPrefix(head.ID, relayIDPrefix) {
		return false
	}
	s.relay.mu.Lock()
	ch := s.relay.waiters[head.ID]
	delete(s.relay.waiters, head.ID)
	s.relay.mu.Unlock()
	if ch != nil {
		ch <- append(json.RawMessage(nil), msg...)
	}
	return true
}

// serveIntegration answers one calling daemon's integration socket.
func (s *Supervisor) serveIntegration(ctx context.Context, ln net.Listener, plugin, daemon string) {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	var delay time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// A passing error (out of file descriptors): keep serving.
			if delay = delay * 2; delay == 0 {
				delay = 5 * time.Millisecond
			} else if delay > time.Second {
				delay = time.Second
			}
			time.Sleep(delay)
			continue
		}
		delay = 0
		go s.serveIntegrationConn(ctx, c, plugin, daemon)
	}
}

func (s *Supervisor) serveIntegrationConn(ctx context.Context, c net.Conn, plugin, daemon string) {
	defer c.Close()
	var wmu sync.Mutex
	write := func(r intReply) {
		raw, err := json.Marshal(r)
		if err != nil {
			return
		}
		wmu.Lock()
		defer wmu.Unlock()
		_, _ = c.Write(append(raw, '\n'))
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	br := bufio.NewReaderSize(c, 32<<10)
	for {
		line, err := readLimitedLine(br, wire.MaxControlLine)
		if err != nil {
			return
		}
		var req intRequest
		if err := json.Unmarshal(bytes.TrimSpace(line), &req); err != nil || len(req.ID) == 0 {
			write(intReply{ID: json.RawMessage("null"), Error: &intError{Code: -32600, Message: "invalid request"}})
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			write(s.handleIntegration(ctx, plugin, daemon, req))
		}()
	}
}

func (s *Supervisor) handleIntegration(ctx context.Context, plugin, daemon string, req intRequest) intReply {
	fail := func(code int, msg string) intReply {
		return intReply{ID: req.ID, Error: &intError{Code: code, Message: msg}}
	}
	caller := s.integration(plugin)
	if caller == nil {
		return fail(-32601, "this plugin accepts no integrations")
	}
	if req.Call == "providers" {
		if !slices.Contains(caller.Accepts, req.For) {
			return fail(-32602, fmt.Sprintf("%s does not accept %q", plugin, req.For))
		}
		raw, _ := json.Marshal(map[string]any{"providers": nonNil(s.providers(caller, plugin, req.For))})
		return intReply{ID: req.ID, Result: raw}
	}
	full := caller.Namespace + "/" + req.Call
	if !slices.Contains(caller.Accepts, req.Call) {
		return fail(-32601, fmt.Sprintf("%s does not accept %q", plugin, req.Call))
	}
	target := s.integration(req.To)
	if req.To == plugin || !providesCall(target, plugin, caller.Namespace, req.Call) {
		return fail(-32601, fmt.Sprintf("%q does not provide %s", req.To, full))
	}
	result, err := s.relayCall(ctx, req.To, full, req.Params)
	s.noteIntegration(plugin, daemon, integrationNote(req.To, full, err == nil))
	if err != nil {
		return fail(-32000, err.Error())
	}
	return intReply{ID: req.ID, Result: result}
}

// SetIntegrationHook sets where the integration.called note for the
// audit log goes: the agent writes it into the calling plugin's control
// stream to the app. Without a hook it goes to Subscribe callers.
func (s *Supervisor) SetIntegrationHook(hook func(plugin, daemon string, note []byte)) {
	s.relay.mu.Lock()
	s.relay.hook = hook
	s.relay.mu.Unlock()
}

func (s *Supervisor) noteIntegration(plugin, daemon string, note []byte) {
	s.relay.mu.Lock()
	hook := s.relay.hook
	s.relay.mu.Unlock()
	if hook != nil {
		hook(plugin, daemon, note)
		return
	}
	s.fanout(plugin, daemon, note)
}

func nonNil(p []ProviderInfo) []ProviderInfo {
	if p == nil {
		return []ProviderInfo{}
	}
	return p
}

func integrationNote(to, call string, ok bool) []byte {
	raw, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  MethodIntegrationCalled,
		"params":  map[string]any{"to": to, "call": call, "ok": ok},
	})
	return raw
}

// relayCall sends one JSON-RPC request to the target plugin's daemon and
// waits for its answer.
func (s *Supervisor) relayCall(ctx context.Context, target, method string, params json.RawMessage) (json.RawMessage, error) {
	s.mu.Lock()
	var daemon string
	n := 0
	for _, p := range s.procs {
		if p.plugin == target {
			daemon = p.name
			n++
		}
	}
	s.mu.Unlock()
	if n != 1 {
		return nil, fmt.Errorf("%s is not running", target)
	}
	id := fmt.Sprintf("%s%d", relayIDPrefix, s.relay.seq.Add(1))
	if len(params) == 0 {
		params = json.RawMessage("{}")
	}
	msg, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	ch := make(chan json.RawMessage, 1)
	s.relay.mu.Lock()
	if s.relay.waiters == nil {
		s.relay.waiters = map[string]chan json.RawMessage{}
	}
	s.relay.waiters[id] = ch
	s.relay.mu.Unlock()
	defer func() {
		s.relay.mu.Lock()
		delete(s.relay.waiters, id)
		s.relay.mu.Unlock()
	}()
	if err := s.Send(target, daemon, msg); err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, IntegrationCallTimeout)
	defer cancel()
	select {
	case <-cctx.Done():
		return nil, fmt.Errorf("%s did not answer %s", target, method)
	case raw := <-ch:
		var resp struct {
			Result json.RawMessage `json:"result"`
			Error  *intError       `json:"error"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			return nil, fmt.Errorf("%s answered badly", target)
		}
		if resp.Error != nil {
			return nil, fmt.Errorf("%s: %s", target, resp.Error.Message)
		}
		if len(resp.Result) == 0 {
			return json.RawMessage("null"), nil
		}
		return resp.Result, nil
	}
}
