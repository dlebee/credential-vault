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
	"strings"
	"sync"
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
}

// ServerConfig tunes a Server. Zero values use defaults.
type ServerConfig struct {
	// Clock is used for lastSeenAgo and last-used. Nil uses the pairings clock, then WallClock.
	Clock Clock
	// UnlockWait is how long unlock_vault waits for Touch ID. Zero uses 60s.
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
	return &Server{engine: engine, pairings: pairings, clock: clock, wait: wait}
}

// Serve reads JSON-RPC 2.0 messages from in, one per line, and writes
// replies to out. code is the pairing code from --token-file. A missing
// or unknown code, or MCP turned off, refuses every request with a clear
// message. Serve returns when in ends or ctx is done.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer, code string) error {
	if s == nil {
		return errors.New("mcp: nil server")
	}
	if in == nil || out == nil {
		return errors.New("mcp: nil stdio")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	sess := &session{s: s, out: out, code: code}
	br := bufio.NewReaderSize(in, 64<<10)
	for {
		if err := ctx.Err(); err != nil {
			sess.cancelAll()
			sess.calls.Wait()
			return err
		}
		line, err := br.ReadBytes('\n')
		if len(line) > maxLineBytes {
			sess.reply(json.RawMessage("null"), nil, -32700, "message too large")
			if err != nil {
				break
			}
			continue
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

type session struct {
	s    *Server
	out  io.Writer
	code string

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
		ci := strings.TrimSpace(ip.ClientInfo.Name + " " + ip.ClientInfo.Version)
		sess.s.pairings.Touch(pair.ID, ci)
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
			defer func() {
				sess.mu.Lock()
				delete(sess.inflight, string(m.ID))
				sess.mu.Unlock()
				cancel()
			}()
			res, err := sess.s.callTool(callCtx, pair, cp.Name, cp.Arguments)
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
		return Pair{}, "MCP is turned off: turn it on in credential-vault → Settings → Paired apps"
	}
	if sess.code == "" {
		return Pair{}, "not paired: add a pairing for this app in credential-vault → Settings → Paired apps, then use the command it shows"
	}
	p, ok := sess.s.pairings.Lookup(sess.code)
	if !ok {
		return Pair{}, "not paired: add a pairing for this app in credential-vault → Settings → Paired apps, then use the command it shows"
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
		limit := 20
		if n, ok := asInt(args["limit"]); ok {
			limit = n
		}
		entries, err := s.engine.Activity(ctx, vname, limit)
		if err != nil {
			return nil, fmt.Errorf("activity: %w", err)
		}
		if entries == nil {
			entries = []ActivityEntry{}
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

	wctx, cancel := context.WithTimeout(ctx, s.wait)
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
		case errors.Is(err, ErrDenied):
			result = "denied"
		case errors.Is(err, ErrTimeout) || (errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil):
			result = "timeout"
		case errors.Is(err, ErrCancelled) || errors.Is(err, context.Canceled):
			result = "cancelled"
		case errors.Is(err, ErrAlreadyOpen):
			result = "already-open"
		case errors.Is(err, ErrLocked):
			return unlockJSON{Vault: name, Result: "locked", Message: "the vault locked before the user approved; call unlock_vault again to unlock it"}, nil
		case errors.Is(err, ErrNoVault):
			return unlockJSON{}, errNoVault(name, pair)
		case open:
			return unlockJSON{}, fmt.Errorf("the vault couldn't be extended: %w", err)
		default:
			return unlockJSON{}, fmt.Errorf("the vault couldn't open: %w", err)
		}
	}
	switch result {
	case "unlocked", "":
		return unlockJSON{Vault: name, Result: "unlocked", Until: res.Until, Message: "unlocked; it locks by itself at until"}, nil
	case "extended":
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
	clean := cleanReason(why)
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
	wctx, cancel := context.WithTimeout(ctx, s.wait)
	defer cancel()
	// An app unpaired while the prompt is up gets nothing.
	wctx = statemac.WithGate(wctx, func() error { return s.pairings.Confirm(pair.ID) })
	d := time.Duration(minutes) * time.Minute
	res, err := s.engine.AddRule(wctx, name, RuleRequest{Host: host, For: d, App: pair.Name, Reason: clean})
	out := ruleJSON{Vault: name, Host: host}
	switch {
	case err == nil:
		out.Host, out.Until = res.Host, res.Until
		out.Result, out.Message = "allowed", "allowed until the time in until, then its connections are closed"
		if res.Until.IsZero() {
			out.Result, out.Message = "already-allowed", "a rule already allows this host; nothing was changed"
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
	switch err := s.engine.RemoveRule(ctx, name, host, pair.Name); {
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
