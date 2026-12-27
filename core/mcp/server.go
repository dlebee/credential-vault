package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/dlebee/credential-vault/core/ports/unlockchoice"
	"github.com/dlebee/credential-vault/core/statemac"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultUnlockWait = 60 * time.Second
	maxLineBytes      = 1 << 20
)

// Server is the MCP server. Construct it with NewServer.
type Server struct {
	engine   Engine
	pairings *Pairings
	clock    Clock
	wait     time.Duration
	// sleep holds back the answer to a wrong pairing code. Tests replace it.
	sleep func(ctx context.Context, d time.Duration)

	limMu           sync.Mutex
	limits          map[string]*pairLimit
	repeats         map[string]*callRepeat
	wrongCodes      int
	lastWrongCode   time.Time
	lastRefusedNote time.Time
	refusedMore     int

	// actMu lets one activity read run at a time; actCache holds the last
	// answers for activityReuse.
	actMu    sync.Mutex
	actCache map[string]activityAnswer
}

type activityAnswer struct {
	at      time.Time
	entries []ActivityEntry
}

// ServerConfig tunes a Server. Zero values use defaults.
type ServerConfig struct {
	// Clock is used for lastSeenAgo and last-used. Nil uses the pairings clock, then WallClock.
	Clock Clock
	// UnlockWait is how long unlock_vault waits for the approval to be
	// answered. Zero uses 60s.
	UnlockWait time.Duration
}

// NewServer returns a server that serves engine through pairings.
func NewServer(engine Engine, pairings *Pairings) *Server {
	return NewServerConfig(engine, pairings, ServerConfig{})
}

// NewServerConfig is NewServer with a clock and unlock wait.
func NewServerConfig(engine Engine, pairings *Pairings, cfg ServerConfig) *Server {
	clock := cfg.Clock
	if clock == nil && pairings != nil && pairings.clock != nil {
		clock = pairings.clock
	}
	if clock == nil {
		clock = WallClock
	}
	wait := cfg.UnlockWait
	if wait <= 0 {
		wait = defaultUnlockWait
	}
	return &Server{engine: engine, pairings: pairings, clock: clock, wait: wait, sleep: sleepCtx}
}

// Serve is ServePeer for a transport that knows nothing about the other end.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer, code string) error {
	return s.ServePeer(ctx, in, out, code, Peer{})
}

// ServePeer reads JSON-RPC 2.0 messages from in, one per line, and writes
// replies to out. code is the pairing code from --token-file. A missing
// or unknown code, or MCP turned off, is refused before anything is
// served: the first request is answered with a clear message and ServePeer
// returns, so the caller closes the connection. A message over the size
// limit ends the session. ServePeer returns when in ends or ctx is done.
//
// When in has an Admitted() method, it is called once the pairing code
// has been accepted. A transport uses it to tell a paired session from a
// connection that has not shown a code yet, which it gives little time.
func (s *Server) ServePeer(ctx context.Context, in io.Reader, out io.Writer, code string, peer Peer) error {
	if s == nil {
		return errors.New("mcp: nil server")
	}
	if in == nil || out == nil {
		return errors.New("mcp: nil stdio")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	sess := &session{s: s, out: out, code: code, peer: peer, slots: make(chan struct{}, maxCalls)}
	br := bufio.NewReaderSize(in, 64<<10)
	if refuse := s.admit(ctx, code, peer); refuse != "" {
		sess.refuse(br, refuse)
		return nil
	}
	if a, ok := in.(interface{ Admitted() }); ok {
		a.Admitted()
	}
	for {
		if err := ctx.Err(); err != nil {
			sess.cancelAll()
			sess.calls.Wait()
			return err
		}
		line, err := readLine(br, maxLineBytes)
		if errors.Is(err, errLineTooLong) {
			sess.reply(json.RawMessage("null"), nil, -32700, "message too large")
			break
		}
		if t := strings.TrimSpace(string(line)); t != "" {
			sess.handle(ctx, []byte(t))
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			sess.cancelAll()
			sess.calls.Wait()
			return fmt.Errorf("mcp: read: %w", err)
		}
	}
	sess.cancelAll()
	sess.calls.Wait()
	return nil
}

var errLineTooLong = errors.New("mcp: message too large")

// readLine reads one line of at most max bytes. A longer line is
// errLineTooLong, and no more than max bytes of it are kept in memory.
func readLine(br *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(line)+len(chunk) > max {
			return nil, errLineTooLong
		}
		line = append(line, chunk...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return line, err
	}
}

const (
	refusedOff       = "MCP is turned off: turn it on in credential-vault → Settings → Paired apps"
	refusedNotPaired = "not paired: add a pairing for this app in credential-vault → Settings → Paired apps, then use the command it shows"
)

// admit decides whether a new connection is served. It returns "" or
// the message the connection is refused with.
func (s *Server) admit(ctx context.Context, code string, peer Peer) string {
	if s.pairings == nil {
		return "MCP is not configured"
	}
	if !s.pairings.Enabled() {
		return refusedOff
	}
	// The code is looked up first, in constant time: a code that is right
	// is served at once. Only a wrong one is slowed down, and by itself.
	if code != "" {
		if _, ok := s.pairings.Lookup(code); ok {
			return ""
		}
	}
	s.wrongCode(ctx, peer)
	return refusedNotPaired
}

// refuse answers the first request of a connection that is not served
// with why, and any more that arrived with it, then reads nothing more.
// Notifications are skipped. At most preAuthLines lines are read.
func (sess *session) refuse(br *bufio.Reader, why string) {
	answered := false
	for i := 0; i < preAuthLines; i++ {
		if answered && br.Buffered() == 0 {
			return
		}
		line, err := readLine(br, preAuthLineBytes)
		if t := strings.TrimSpace(string(line)); t != "" {
			var m rpcMsg
			if json.Unmarshal([]byte(t), &m) != nil || m.JSONRPC != "2.0" {
				sess.reply(json.RawMessage("null"), nil, -32700, "expected one JSON-RPC 2.0 message per line")
				return
			}
			if len(m.ID) > 0 {
				sess.reply(m.ID, nil, -32001, why)
				answered = true
			}
		}
		if err != nil {
			return
		}
	}
}

type session struct {
	s    *Server
	out  io.Writer
	code string
	peer Peer
	// slots bounds the tool calls in progress.
	slots chan struct{}

	outMu    sync.Mutex
	mu       sync.Mutex
	inflight map[string]context.CancelFunc
	calls    sync.WaitGroup
}

func (sess *session) write(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	sess.outMu.Lock()
	_, _ = sess.out.Write(append(b, '\n'))
	sess.outMu.Unlock()
}

func (sess *session) reply(id json.RawMessage, result any, code int, msg string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	out := map[string]any{"jsonrpc": "2.0", "id": id}
	if msg != "" {
		out["error"] = map[string]any{"code": code, "message": msg}
	} else {
		out["result"] = result
	}
	sess.write(out)
}

func (sess *session) cancelAll() {
	sess.mu.Lock()
	for _, cancel := range sess.inflight {
		cancel()
	}
	sess.mu.Unlock()
}

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func (sess *session) handle(ctx context.Context, line []byte) {
	var m rpcMsg
	if err := json.Unmarshal(line, &m); err != nil || m.JSONRPC != "2.0" {
		sess.reply(json.RawMessage("null"), nil, -32700, "expected one JSON-RPC 2.0 message per line")
		return
	}

	pair, refuse := sess.authorize()
	if refuse != "" {
		if len(m.ID) > 0 {
			sess.reply(m.ID, nil, -32001, refuse)
		}
		return
	}

	switch m.Method {
	case "initialize":
		var ip struct {
			ProtocolVersion string `json:"protocolVersion"`
			ClientInfo      struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"clientInfo"`
		}
		_ = json.Unmarshal(m.Params, &ip)
		ci := cleanClientInfo(ip.ClientInfo.Name + " " + ip.ClientInfo.Version)
		sess.s.pairings.Touch(pair.ID, ci)
		connect := map[string]string{"client": ci}
		if sess.peer.PID > 0 {
			connect["pid"] = strconv.Itoa(sess.peer.PID)
		}
		sess.s.audit("", AuditConnect, pairFields(pair, connect))
		sess.reply(m.ID, initializeResult(ip.ProtocolVersion), 0, "")
	case "notifications/initialized", "notifications/cancelled":
		if m.Method == "notifications/cancelled" {
			var cp struct {
				RequestID json.RawMessage `json:"requestId"`
			}
			_ = json.Unmarshal(m.Params, &cp)
			sess.mu.Lock()
			if cancel := sess.inflight[string(cp.RequestID)]; cancel != nil {
				cancel()
			}
			sess.mu.Unlock()
		}
	case "ping":
		sess.s.pairings.Touch(pair.ID, "")
		sess.reply(m.ID, map[string]any{}, 0, "")
	case "tools/list":
		sess.s.pairings.Touch(pair.ID, "")
		sess.reply(m.ID, map[string]any{"tools": ToolsListing()}, 0, "")
	case "tools/call":
		var cp struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(m.Params, &cp); err != nil {
			sess.reply(m.ID, nil, -32602, "bad tools/call parameters")
			return
		}
		select {
		case sess.slots <- struct{}{}:
		default:
			sess.reply(m.ID, nil, -32000, fmt.Sprintf("too many calls at once: wait for an answer first (at most %d)", maxCalls))
			return
		}
		sess.s.pairings.Touch(pair.ID, "")
		callCtx, cancel := context.WithCancel(ctx)
		sess.mu.Lock()
		if sess.inflight == nil {
			sess.inflight = map[string]context.CancelFunc{}
		}
		sess.inflight[string(m.ID)] = cancel
		sess.mu.Unlock()
		sess.calls.Add(1)
		go func() {
			defer sess.calls.Done()
			defer func() { <-sess.slots }()
			defer func() {
				sess.mu.Lock()
				delete(sess.inflight, string(m.ID))
				sess.mu.Unlock()
				cancel()
			}()
			res, err := sess.s.callTool(callCtx, pair, cp.Name, cp.Arguments)
			sess.s.auditCall(ctx, pair, cp.Name, cp.Arguments, res, err)
			if err != nil {
				sess.reply(m.ID, map[string]any{
					"content": []any{map[string]any{"type": "text", "text": err.Error()}},
					"isError": true,
				}, 0, "")
				return
			}
			var buf strings.Builder
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			_ = enc.Encode(res)
			text := strings.TrimSpace(buf.String())
			var structured any
			_ = json.Unmarshal([]byte(text), &structured)
			sess.reply(m.ID, map[string]any{
				"content":           []any{map[string]any{"type": "text", "text": text}},
				"structuredContent": structured,
				"isError":           false,
			}, 0, "")
		}()
	default:
		if len(m.ID) > 0 {
			sess.reply(m.ID, nil, -32601, "method not found")
		}
	}
}

func (sess *session) authorize() (Pair, string) {
	if sess.s.pairings == nil {
		return Pair{}, "MCP is not configured"
	}
	if !sess.s.pairings.Enabled() {
		return Pair{}, refusedOff
	}
	if sess.code == "" {
		return Pair{}, refusedNotPaired
	}
	p, ok := sess.s.pairings.Lookup(sess.code)
	if !ok {
		return Pair{}, refusedNotPaired
	}
	return p, ""
}

func (s *Server) callTool(ctx context.Context, pair Pair, name string, args map[string]any) (any, error) {
	if s.engine == nil {
		return nil, errors.New("mcp: nil engine")
	}
	t, ok := toolByName(name)
	if !ok {
		return nil, fmt.Errorf("unknown tool %q", name)
	}
	if args == nil {
		args = map[string]any{}
	}
	if err := checkArgs(t, args); err != nil {
		return nil, err
	}
	showNames := s.pairings.ShowVaultNames()
	vname, _ := args["vault"].(string)

	switch name {
	case "list_vaults":
		list, err := s.engine.ListVaults(ctx)
		if err != nil {
			return nil, fmt.Errorf("list vaults: %w", err)
		}
		out := make([]VaultInfo, 0, len(list))
		for _, v := range list {
			out = append(out, s.viewOf(v, showNames, false))
		}
		return map[string]any{"vaults": out}, nil

	case "describe_vault":
		if !showNames {
			return nil, errors.New("paired apps cannot see vault names")
		}
		v, err := s.findVault(ctx, vname, pair)
		if err != nil {
			return nil, err
		}
		full, err := s.engine.DescribeVault(ctx, vname)
		if err != nil {
			if errors.Is(err, ErrNoVault) {
				return nil, errNoVault(vname, pair)
			}
			return nil, fmt.Errorf("describe vault: %w", err)
		}
		if full.Name == "" {
			full = v
		}
		return s.viewOf(full, true, true), nil

	case "get_vault_activity":
		if !showNames {
			return nil, errors.New("paired apps cannot see vault names")
		}
		if _, err := s.findVault(ctx, vname, pair); err != nil {
			return nil, err
		}
		limit := defaultActivity
		if n, ok := asInt(args["limit"]); ok {
			limit = n
		}
		entries, err := s.activity(ctx, vname, limit, pair)
		if err != nil {
			return nil, fmt.Errorf("activity: %w", err)
		}
		return map[string]any{"vault": vname, "entries": entries}, nil

	case "whoami":
		scope := any("every vault")
		if !showNames {
			scope = "open or locked only"
		}
		out := map[string]any{
			"name":       pair.Name,
			"vaults":     scope,
			"canUnlock":  true,
			"canLock":    true,
			"pairedAt":   pair.PairedAt,
			"promptSays": dialogText(unlockReason(pair.Name, "<vault>", "<N> minutes", "<your reason>")),
		}
		if l, ok := s.engine.(UnlockMethodLister); ok {
			if ms, err := l.UnlockMethods(ctx); err == nil {
				out["unlockMethods"] = ms
			}
		}
		return out, nil

	case "unlock_vault":
		if !showNames {
			return nil, errors.New("paired apps cannot see vault names")
		}
		why, _ := args["reason"].(string)
		minutes := 0
		if n, ok := asInt(args["minutes"]); ok {
			minutes = n
		}
		if v, present := args["method"]; present {
			method, ok := v.(string)
			if !ok || !validMethodID(method) {
				return nil, errors.New("method must be an unlock method id from whoami")
			}
			// The vault manager checks it against the unlock rule; the
			// rule, its threshold and a cancel are unchanged.
			ctx = unlockchoice.With(ctx, method)
		}
		extend := false
		if v, present := args["extend"]; present {
			var ok bool
			if extend, ok = v.(bool); !ok {
				return nil, errors.New("extend must be true or false")
			}
		}
		return s.unlock(ctx, pair, vname, why, minutes, extend)

	case "add_temporary_rule":
		if !showNames {
			return nil, errors.New("paired apps cannot see vault names")
		}
		why, _ := args["reason"].(string)
		host, _ := args["host"].(string)
		minutes, _ := asInt(args["minutes"])
		return s.addRule(ctx, pair, vname, host, why, minutes)

	case "remove_temporary_rule":
		if !showNames {
			return nil, errors.New("paired apps cannot see vault names")
		}
		host, _ := args["host"].(string)
		return s.removeRule(ctx, pair, vname, host)

	case "lock_vault":
		if !showNames {
			return nil, errors.New("paired apps cannot see vault names")
		}
		v, err := s.findVault(ctx, vname, pair)
		if err != nil {
			return nil, err
		}
		if v.State != "open" {
			return map[string]any{"vault": vname, "result": "already-locked"}, nil
		}
		if ok, until := s.lockTurn(pair, vname); !ok {
			return map[string]any{"vault": vname, "result": "paused", "until": until.UTC().Format(time.RFC3339),
				"message": fmt.Sprintf("you locked %d vaults you did not open in the last %s, so this one was left open; you can lock again at the time in until. The user can lock it in credential-vault", lockLimit, humanDuration(lockWindow))}, nil
		}
		if err := s.engine.Lock(ctx, vname); err != nil {
			return nil, fmt.Errorf("couldn't lock: %w", err)
		}
		return map[string]any{"vault": vname, "result": "locked"}, nil
	}
	return nil, fmt.Errorf("unknown tool %q", name)
}

func errNoVault(name string, p Pair) error {
	return fmt.Errorf("no vault %q for %s", name, p.Name)
}

func (s *Server) findVault(ctx context.Context, name string, pair Pair) (VaultInfo, error) {
	list, err := s.engine.ListVaults(ctx)
	if err != nil {
		return VaultInfo{}, fmt.Errorf("list vaults: %w", err)
	}
	for _, v := range list {
		if v.Name == name {
			return v, nil
		}
	}
	return VaultInfo{}, errNoVault(name, pair)
}

func (s *Server) viewOf(v VaultInfo, showNames, full bool) VaultInfo {
	out := v
	if out.WindowMinutes == 0 && out.Window > 0 {
		out.WindowMinutes = int(out.Window.Minutes())
	}
	if out.State == "open" && out.MinutesLeft == 0 && !out.OpenUntil.IsZero() {
		left := out.OpenUntil.Sub(s.clock.Now())
		if left > 0 {
			out.MinutesLeft = int(left.Minutes()) + 1
		}
	}
	now := s.clock.Now()
	// The engine's slice is not written to: calls run side by side.
	out.Accounts = append([]Account(nil), v.Accounts...)
	for i := range out.Accounts {
		if out.Accounts[i].LastSeenAgo == "" {
			out.Accounts[i].LastSeenAgo = ago(now, out.Accounts[i].LastSeen)
		}
	}
	out.CanUnlock = true
	out.CanLock = true
	if !showNames {
		return VaultInfo{State: out.State}
	}
	if !full {
		out.Rules = nil
	}
	if out.Plugins == nil {
		out.Plugins = []string{}
	}
	return out
}

type unlockJSON struct {
	Vault  string    `json:"vault"`
	Result string    `json:"result"`
	Until  time.Time `json:"until,omitzero"`
	// TimeLeft and CoversRequest are for already-open. CoversRequest is
	// left out when no minutes were asked for.
	TimeLeft      string `json:"timeLeft,omitempty"`
	CoversRequest *bool  `json:"coversRequest,omitempty"`
	Message       string `json:"message"`
}

func (s *Server) unlock(ctx context.Context, pair Pair, name, why string, minutes int, extend bool) (unlockJSON, error) {
	v, err := s.findVault(ctx, name, pair)
	if err != nil {
		return unlockJSON{}, err
	}
	clean, err := s.checkedReason(pair, why)
	if err != nil {
		return unlockJSON{}, err
	}
	if clean == "" {
		// The prompt always says why: an app cannot ask without words.
		return unlockJSON{}, errors.New("say what you will do in reason, e.g. \"run kubectl get pods\"")
	}

	own := v.Window
	if own <= 0 {
		own = time.Duration(v.WindowMinutes) * time.Minute
	}
	if own <= 0 {
		own = 15 * time.Minute
	}
	asked := time.Duration(minutes) * time.Minute
	window := own
	if asked > 0 && asked < own {
		window = asked
	}

	open := v.State == "open"
	if open {
		need := asked
		if extend {
			need = window
		}
		if !extend || v.OpenUntil.Sub(s.clock.Now()) >= need {
			return s.alreadyOpen(name, v.OpenUntil, asked, own), nil
		}
	}

	gate, pausedUntil, done := s.beginPrompt(pair)
	switch gate {
	case "busy":
		return unlockJSON{Vault: name, Result: gate, Message: busyMessage}, nil
	case "paused":
		return unlockJSON{Vault: name, Result: gate, Until: pausedUntil, Message: pausedMessage()}, nil
	}
	outcome := ""
	defer func() { done(outcome) }()

	// The wait is for the user's answer. Once the prompt is answered the
	// vault starting is not cut short by it.
	wctx, timedOut, cancel := s.approvalWait(ctx)
	defer cancel()
	// Before Touch ID the state key may not be in memory, so the pairing
	// could only be read. The unlock checks it right after Touch ID,
	// before the vault starts.
	pairID := pair.ID
	wctx = statemac.WithGate(wctx, func() error { return s.pairings.Confirm(pairID) })
	var res UnlockResult
	nothing := "nothing was opened"
	if open {
		nothing = "the vault keeps the time it had"
		res, err = s.engine.Extend(wctx, name, pair.Name, extendReason(pair.Name, name, humanDuration(window), clean), window)
	} else {
		res, err = s.engine.Unlock(wctx, name, pair.Name, unlockReason(pair.Name, name, humanDuration(window), clean), window)
	}
	result := res.Result
	if err != nil {
		switch {
		case errors.Is(err, ErrAlreadyOpen):
			result = "already-open"
		case errors.Is(err, ErrBusy):
			return unlockJSON{Vault: name, Result: "busy", Message: "this vault is already being unlocked by the user or another app; nothing was asked. Call list_vaults in a moment to see whether it is open"}, nil
		case errors.Is(err, ErrLocked):
			return unlockJSON{Vault: name, Result: "locked", Message: "the vault locked before the user approved; call unlock_vault again to unlock it"}, nil
		case errors.Is(err, ErrNoVault):
			return unlockJSON{}, errNoVault(name, pair)
		case errors.Is(err, ErrBadMethod):
			return unlockJSON{}, errors.New("method is not one of the unlock methods whoami lists; nothing was asked")
		case timedOut():
			result = "timeout"
		case errors.Is(err, ErrDenied):
			result = "denied"
		case errors.Is(err, ErrTimeout) || (errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil):
			result = "timeout"
		case errors.Is(err, ErrCancelled) || errors.Is(err, context.Canceled):
			result = "cancelled"
		default:
			// Anything else counts like an approval that was not given,
			// and the app is not told the engine's words for it.
			result = "failed"
		}
	}
	if result == "" {
		result = "unlocked"
	}
	outcome = result
	switch result {
	case "unlocked":
		s.noteOpened(pair, name, res.Until)
		return unlockJSON{Vault: name, Result: "unlocked", Until: res.Until, Message: "unlocked; it locks by itself at until"}, nil
	case "failed":
		if open {
			return unlockJSON{Vault: name, Result: result, Message: "the vault couldn't be kept open longer; " + nothing + ". The user can see why in credential-vault"}, nil
		}
		return unlockJSON{Vault: name, Result: result, Message: "the vault couldn't open; " + nothing + ". The user can see why in credential-vault"}, nil
	case "extended":
		s.noteOpened(pair, name, res.Until)
		msg := "extended; it locks by itself at until"
		if asked > own {
			msg += ". " + mostTime(own)
		}
		return unlockJSON{Vault: name, Result: result, Until: res.Until, Message: msg}, nil
	case "already-open":
		// Opened by someone else since the list was read.
		until := res.Until
		if until.IsZero() {
			if now, err := s.findVault(ctx, name, pair); err == nil {
				until = now.OpenUntil
			}
		}
		return s.alreadyOpen(name, until, asked, own), nil
	case "denied":
		return unlockJSON{Vault: name, Result: result, Message: "the user didn't approve; " + nothing}, nil
	case "timeout":
		return unlockJSON{Vault: name, Result: result, Message: fmt.Sprintf("no answer within %d seconds; %s", int(s.wait.Seconds()), nothing)}, nil
	case "cancelled":
		return unlockJSON{Vault: name, Result: result, Message: "the request was cancelled; " + nothing}, nil
	default:
		return unlockJSON{Vault: name, Result: result, Until: res.Until, Message: result}, nil
	}
}

// approvalWait returns a context for one approval. It ends s.wait from now
// unless the engine reports the prompt answered first (ApprovalAnswered);
// from then on only ctx ends it. timedOut reports whether the wait ran out.
func (s *Server) approvalWait(ctx context.Context) (wctx context.Context, timedOut func() bool, stop func()) {
	wctx, cancel := context.WithCancel(ctx)
	var fired atomic.Bool
	timer := time.AfterFunc(s.wait, func() {
		fired.Store(true)
		cancel()
	})
	wctx = withAnswered(wctx, func() { timer.Stop() })
	return wctx, fired.Load, func() {
		timer.Stop()
		cancel()
	}
}

// activity reads what pair may see of vault's activity. One read runs at
// a time, and an answer is given again for activityReuse, so calls from
// paired apps cannot keep the log being read over and over.
func (s *Server) activity(ctx context.Context, vault string, limit int, pair Pair) ([]ActivityEntry, error) {
	s.actMu.Lock()
	defer s.actMu.Unlock()
	key := pair.ID + "\x00" + vault + "\x00" + strconv.Itoa(limit)
	now := s.clock.Now()
	for k, c := range s.actCache {
		if now.Sub(c.at) >= activityReuse || now.Before(c.at) {
			delete(s.actCache, k)
		}
	}
	if c, ok := s.actCache[key]; ok {
		return c.entries, nil
	}
	entries, err := s.engine.Activity(ctx, vault, limit, Caller{ID: pair.ID, Name: pair.Name})
	if err != nil {
		return nil, err
	}
	if entries == nil {
		entries = []ActivityEntry{}
	}
	if s.actCache == nil {
		s.actCache = map[string]activityAnswer{}
	}
	s.actCache[key] = activityAnswer{at: now, entries: entries}
	return entries, nil
}

// alreadyOpen answers for a vault that is open: whether the time left
// covers the time asked for. Nothing is asked and nothing changes. asked
// of zero means the app named no time.
func (s *Server) alreadyOpen(name string, until time.Time, asked, own time.Duration) unlockJSON {
	out := unlockJSON{Vault: name, Result: "already-open", Until: until}
	left := until.Sub(s.clock.Now())
	out.TimeLeft = timeLeft(left)
	if asked <= 0 {
		out.Message = "already open, with " + out.TimeLeft + " left; no approval needed"
		return out
	}
	covers := left >= asked
	out.CoversRequest = &covers
	if covers {
		out.Message = "already open for the time you asked for, with " + out.TimeLeft + " left; no approval needed"
		return out
	}
	out.Message = "already open, but not for the time you asked for: " + out.TimeLeft + " left. It was not extended. " +
		"If that is not enough, call again with extend true, which asks the user"
	if asked > own {
		out.Message += ". " + mostTime(own)
	}
	return out
}

func mostTime(own time.Duration) string {
	return "This vault stays open for at most " + humanDuration(own) + " at a time"
}

// checkedReason is the app's words made safe to quote, or an error when
// they read like prompt text or name another paired app.
func (s *Server) checkedReason(pair Pair, why string) (string, error) {
	clean, err := cleanReason(why)
	if err != nil {
		return "", err
	}
	var others []string
	for _, n := range s.pairings.Names() {
		if nameKey(n) != nameKey(pair.Name) {
			others = append(others, n)
		}
	}
	if msg := reasonProblem(clean, others); msg != "" {
		return "", errors.New(msg)
	}
	return clean, nil
}

type ruleJSON struct {
	Vault   string    `json:"vault"`
	Host    string    `json:"host"`
	Result  string    `json:"result"`
	Until   time.Time `json:"until,omitzero"`
	Message string    `json:"message"`
}

func (s *Server) addRule(ctx context.Context, pair Pair, name, host, why string, minutes int) (ruleJSON, error) {
	v, err := s.findVault(ctx, name, pair)
	if err != nil {
		return ruleJSON{}, err
	}
	clean, err := s.checkedReason(pair, why)
	if err != nil {
		return ruleJSON{}, err
	}
	if clean == "" {
		return ruleJSON{}, errors.New("say what you need the host for in reason")
	}
	if v.State != "open" {
		return ruleJSON{Vault: name, Host: host, Result: "locked", Message: "the vault is locked; use unlock_vault first"}, nil
	}
	gate, pausedUntil, done := s.beginPrompt(pair)
	switch gate {
	case "busy":
		return ruleJSON{Vault: name, Host: host, Result: gate, Message: busyMessage}, nil
	case "paused":
		return ruleJSON{Vault: name, Host: host, Result: gate, Until: pausedUntil, Message: pausedMessage()}, nil
	}
	out := ruleJSON{Vault: name, Host: host}
	defer func() { done(out.Result) }()

	wctx, cancel := context.WithTimeout(ctx, s.wait)
	defer cancel()
	// An app unpaired while the prompt is up gets nothing.
	wctx = statemac.WithGate(wctx, func() error { return s.pairings.Confirm(pair.ID) })
	d := time.Duration(minutes) * time.Minute
	res, err := s.engine.AddRule(wctx, name, RuleRequest{Host: host, For: d, App: pair.Name, AppID: pair.ID, Reason: clean})
	switch {
	case err == nil:
		out.Host, out.Until = res.Host, res.Until
		switch {
		case !res.Asked && res.Until.IsZero():
			out.Result, out.Message = "already-allowed", "a rule already allows this host; nothing was asked and nothing was changed"
		case !res.Asked:
			// Covered by a rule that is already there: no approval was
			// given for this request, so it does not count as one.
			out.Result, out.Message = "already-allowed", "a rule already allows this host until the time in until; nothing was asked and nothing was changed"
		default:
			out.Result, out.Message = "allowed", "allowed until the time in until, then its connections are closed"
		}
	case errors.Is(err, ErrRuleBlocked):
		out.Result, out.Message = "blocked", "the user blocked this host; only they can unblock it, on the vault's Rules tab"
	case errors.Is(err, ErrTimeout) || (errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil):
		out.Result, out.Message = "timeout", fmt.Sprintf("no answer within %d seconds; nothing was changed", int(s.wait.Seconds()))
	case errors.Is(err, ErrCancelled) || errors.Is(err, context.Canceled):
		out.Result, out.Message = "cancelled", "the request was cancelled; nothing was changed"
	case errors.Is(err, ErrDenied):
		out.Result, out.Message = "denied", "the user didn't approve; nothing was changed"
	default:
		return ruleJSON{}, fmt.Errorf("the rule couldn't be added: %w", err)
	}
	return out, nil
}

func (s *Server) removeRule(ctx context.Context, pair Pair, name, host string) (ruleJSON, error) {
	v, err := s.findVault(ctx, name, pair)
	if err != nil {
		return ruleJSON{}, err
	}
	out := ruleJSON{Vault: name, Host: host}
	if v.State != "open" {
		out.Result, out.Message = "locked", "the vault is locked, so nothing can use the rule; it still ends at its time"
		return out, nil
	}
	switch err := s.engine.RemoveRule(ctx, name, host, Caller{ID: pair.ID, Name: pair.Name}); {
	case err == nil:
		out.Result, out.Message = "removed", "removed; connections that only this rule allowed are closed"
	case errors.Is(err, ErrNoRule):
		out.Result, out.Message = "no-rule", "there is no rule for this host that you asked for; nothing was changed"
	default:
		return ruleJSON{}, fmt.Errorf("the rule couldn't be removed: %w", err)
	}
	return out, nil
}

// validMethodID accepts 1 to 64 of a-z, A-Z, 0-9, '-' and '_'.
func validMethodID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
