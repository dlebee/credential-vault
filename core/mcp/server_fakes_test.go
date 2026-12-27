//go:build fakes

package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"github.com/dlebee/credential-vault/core/ports/unlockchoice"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/statemac"
)

type fakeEngine struct {
	mu       sync.Mutex
	approver biometric.Approver
	vaults   map[string]VaultInfo
	activity map[string][]ActivityEntry
	unlocks  []unlockCall
	extends  []unlockCall
	lockMid  bool // the vault locks while the extend prompt is up
	ruleAsks []RuleRequest
	ruleErr  error
	removals []string
	audits   []auditCall
	// listGate, when set, holds ListVaults until it is closed.
	listGate chan struct{}
	// ruleCovered makes AddRule answer as for a host a rule already
	// allows: no prompt, nothing asked.
	ruleCovered bool
	// unlockErr, when set, is what Unlock returns after its prompt was
	// answered with an approval. boot, when set, holds an approved Unlock
	// (the vault starting) until it is closed.
	unlockErr error
	boot      chan struct{}
	// activityCalls are the callers Activity was read for.
	activityCalls []Caller
}

type auditCall struct {
	Vault  string
	Kind   string
	Fields map[string]string
}

func (f *fakeEngine) Audit(vault, kind string, fields map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audits = append(f.audits, auditCall{Vault: vault, Kind: kind, Fields: fields})
}

// audited returns the recorded entries of one kind.
func (f *fakeEngine) audited(kind string) []auditCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []auditCall
	for _, a := range f.audits {
		if a.Kind == kind {
			out = append(out, a)
		}
	}
	return out
}

func (f *fakeEngine) RemoveRule(_ context.Context, vault, host string, by Caller) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removals = append(f.removals, vault+" "+host+" "+by.Name+" "+by.ID)
	return f.ruleErr
}

func (f *fakeEngine) AddRule(ctx context.Context, vault string, req RuleRequest) (RuleResult, error) {
	f.mu.Lock()
	f.ruleAsks = append(f.ruleAsks, req)
	f.mu.Unlock()
	if err := statemac.RunGate(ctx); err != nil {
		return RuleResult{}, err
	}
	if f.ruleErr != nil {
		return RuleResult{}, f.ruleErr
	}
	f.mu.Lock()
	covered := f.ruleCovered
	f.mu.Unlock()
	return RuleResult{Host: req.Host + ":443", Until: time.Date(2026, 12, 19, 0, 40, 0, 0, time.UTC), Asked: !covered}, nil
}

type unlockCall struct {
	Vault  string
	App    string
	Reason string
	Window time.Duration
	Method string // the unlock method chosen for the request, if any
}

func newFakeEngine(a biometric.Approver) *fakeEngine {
	now := time.Date(2026, 12, 19, 0, 10, 0, 0, time.UTC)
	return &fakeEngine{
		approver: a,
		vaults: map[string]VaultInfo{
			"prod": {
				Name: "prod", State: "locked", Window: 15 * time.Minute, WindowMinutes: 15,
				MemoryMB: 2048, CPUs: 2, Plugins: []string{"hello"},
				Accounts:     []Account{{Plugin: "github-cli", Account: "octocat", LastSeen: now.Add(-time.Hour)}},
				KubeContexts: []string{"aks-prod"},
				GitHosts:     []string{"github.com"},
				Rules:        []RuleInfo{{Host: "github.com:443", Reason: "git", From: "git"}},
			},
			"dev": {
				Name: "dev", State: "open", Window: 15 * time.Minute, WindowMinutes: 15,
				OpenUntil: now.Add(10 * time.Minute), MinutesLeft: 10,
				MemoryMB: 2048, CPUs: 2, Plugins: []string{"hello"},
			},
		},
		activity: map[string][]ActivityEntry{
			"prod": {{
				Time: now, Event: "vault.locked",
				Detail: map[string]string{"cause": "window"},
			}},
		},
	}
}

func (f *fakeEngine) Approver() biometric.Approver { return f.approver }

func (f *fakeEngine) ListVaults(context.Context) ([]VaultInfo, error) {
	f.mu.Lock()
	gate := f.listGate
	f.mu.Unlock()
	if gate != nil {
		<-gate
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]VaultInfo, 0, len(f.vaults))
	for _, name := range []string{"dev", "prod"} {
		if v, ok := f.vaults[name]; ok {
			out = append(out, v)
		}
	}
	return out, nil
}

func (f *fakeEngine) DescribeVault(_ context.Context, name string) (VaultInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.vaults[name]
	if !ok {
		return VaultInfo{}, ErrNoVault
	}
	return v, nil
}

func (f *fakeEngine) Unlock(ctx context.Context, vault, app, reason string, window time.Duration) (UnlockResult, error) {
	f.mu.Lock()
	f.unlocks = append(f.unlocks, unlockCall{Vault: vault, App: app, Reason: reason, Window: window, Method: unlockchoice.From(ctx)})
	v, ok := f.vaults[vault]
	f.mu.Unlock()
	if !ok {
		return UnlockResult{}, ErrNoVault
	}
	if v.State == "open" {
		return UnlockResult{Result: "already-open", Until: v.OpenUntil}, ErrAlreadyOpen
	}
	res, err := f.approver.Approve(ctx, biometric.Request{Vault: vault, Reason: reason})
	ApprovalAnswered(ctx)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return UnlockResult{}, ErrCancelled
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return UnlockResult{}, ErrTimeout
		}
		return UnlockResult{}, err
	}
	switch res {
	case biometric.Approved:
		f.mu.Lock()
		boot, failed := f.boot, f.unlockErr
		f.mu.Unlock()
		if boot != nil {
			select {
			case <-boot:
			case <-ctx.Done():
				return UnlockResult{}, ctx.Err()
			}
		}
		if failed != nil {
			return UnlockResult{}, failed
		}
		until := time.Date(2026, 12, 19, 0, 25, 0, 0, time.UTC)
		f.mu.Lock()
		v.State = "open"
		v.OpenUntil = until
		f.vaults[vault] = v
		f.mu.Unlock()
		return UnlockResult{Result: "unlocked", Until: until}, nil
	case biometric.TimedOut:
		return UnlockResult{}, ErrTimeout
	case biometric.Cancelled:
		return UnlockResult{}, ErrDenied
	default:
		return UnlockResult{}, ErrDenied
	}
}

func (f *fakeEngine) Extend(ctx context.Context, vault, app, reason string, window time.Duration) (UnlockResult, error) {
	f.mu.Lock()
	f.extends = append(f.extends, unlockCall{Vault: vault, App: app, Reason: reason, Window: window, Method: unlockchoice.From(ctx)})
	f.mu.Unlock()
	res, err := f.approver.Approve(ctx, biometric.Request{Vault: vault, Reason: reason})
	switch {
	case err != nil:
		return UnlockResult{}, err
	case res == biometric.TimedOut:
		return UnlockResult{}, ErrTimeout
	case res != biometric.Approved:
		return UnlockResult{}, ErrDenied
	case f.lockMid:
		return UnlockResult{}, ErrLocked
	}
	if err := statemac.RunGate(ctx); err != nil {
		return UnlockResult{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	v := f.vaults[vault]
	v.OpenUntil = time.Date(2026, 12, 19, 0, 10, 0, 0, time.UTC).Add(window)
	f.vaults[vault] = v
	return UnlockResult{Result: "extended", Until: v.OpenUntil}, nil
}

func (f *fakeEngine) Lock(_ context.Context, vault string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.vaults[vault]
	if !ok {
		return ErrNoVault
	}
	v.State = "locked"
	v.OpenUntil = time.Time{}
	f.vaults[vault] = v
	return nil
}

func (f *fakeEngine) Activity(_ context.Context, vault string, limit int, caller Caller) ([]ActivityEntry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.activityCalls = append(f.activityCalls, caller)
	if _, ok := f.vaults[vault]; !ok {
		return nil, ErrNoVault
	}
	all := f.activity[vault]
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	out := make([]ActivityEntry, len(all))
	copy(out, all)
	return out, nil
}

type stdioClient struct {
	t  *testing.T
	in io.WriteCloser
	br *bufio.Reader
	id int
}

func startSession(t *testing.T, srv *Server, code string) *stdioClient {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, inR, outW, code)
		// As a transport does when Serve returns: both ways are closed.
		_ = inR.Close()
		_ = outW.Close()
	}()
	t.Cleanup(func() {
		cancel()
		_ = inW.Close()
		_ = outR.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("server did not stop")
		}
	})
	return &stdioClient{t: t, in: inW, br: bufio.NewReader(outR)}
}

func (c *stdioClient) rpc(method string, params any) map[string]any {
	c.t.Helper()
	c.id++
	msg := map[string]any{"jsonrpc": "2.0", "id": c.id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	b, err := json.Marshal(msg)
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := c.in.Write(append(b, '\n')); err != nil {
		c.t.Fatalf("%s write: %v", method, err)
	}
	line, err := c.br.ReadBytes('\n')
	if err != nil {
		c.t.Fatalf("%s read: %v", method, err)
	}
	var out map[string]any
	if err := json.Unmarshal(line, &out); err != nil {
		c.t.Fatalf("%s decode %s: %v", method, line, err)
	}
	return out
}

func (c *stdioClient) notify(method string) {
	c.t.Helper()
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method})
	if _, err := c.in.Write(append(b, '\n')); err != nil {
		c.t.Fatal(err)
	}
}

func (c *stdioClient) call(tool string, args map[string]any) (string, bool, map[string]any) {
	c.t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	out := c.rpc("tools/call", map[string]any{"name": tool, "arguments": args})
	if out["error"] != nil {
		c.t.Fatalf("%s rpc error: %v", tool, out)
	}
	res, _ := out["result"].(map[string]any)
	if res == nil {
		c.t.Fatalf("%s: no result: %v", tool, out)
	}
	content, _ := res["content"].([]any)
	if len(content) == 0 {
		c.t.Fatalf("%s: no content: %v", tool, res)
	}
	text, _ := content[0].(map[string]any)["text"].(string)
	return text, res["isError"] == true, res
}

func setupMCP(t *testing.T) (*Server, *Pairings, *fakeEngine, *biofake.Approver, PairResult) {
	t.Helper()
	root := t.TempDir()
	approver := biofake.New()
	approver.Script(biometric.Approved, biometric.Approved) // enable, pair
	pairs, err := OpenPairings(PairingsConfig{
		Root: root, Approver: approver,
		Clock: frozenClock{t: time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := pairs.SetEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	paired, err := pairs.Pair(ctx, DesktopPairName)
	if err != nil {
		t.Fatal(err)
	}
	eng := newFakeEngine(approver)
	srv := NewServerConfig(eng, pairs, ServerConfig{
		Clock:      frozenClock{t: time.Date(2026, 12, 19, 0, 10, 0, 0, time.UTC)},
		UnlockWait: 50 * time.Millisecond,
	})
	return srv, pairs, eng, approver, paired
}

func TestStdioInitializeListAndTools(t *testing.T) {
	srv, _, _, approver, paired := setupMCP(t)
	c := startSession(t, srv, paired.Code)

	init := c.rpc("initialize", map[string]any{
		"protocolVersion": "2025-06-18",
		"clientInfo":      map[string]any{"name": "claude-desktop", "version": "1.0"},
	})
	res, _ := init["result"].(map[string]any)
	if res["protocolVersion"] != "2025-06-18" {
		t.Fatalf("initialize: %v", init)
	}
	info, _ := res["serverInfo"].(map[string]any)
	if info["name"] != "credential-vault" {
		t.Fatalf("serverInfo %v", info)
	}
	c.notify("notifications/initialized")

	listed := c.rpc("tools/list", nil)
	tools, _ := listed["result"].(map[string]any)["tools"].([]any)
	var names []string
	for _, item := range tools {
		names = append(names, item.(map[string]any)["name"].(string))
	}
	if strings.Join(names, ",") != "list_vaults,describe_vault,get_vault_activity,whoami,unlock_vault,lock_vault,add_temporary_rule,remove_temporary_rule" {
		t.Fatalf("tools %v", names)
	}

	text, isErr, _ := c.call("list_vaults", nil)
	if isErr || !strings.Contains(text, `"name":"prod"`) || !strings.Contains(text, `"account":"octocat"`) ||
		!strings.Contains(text, `"aks-prod"`) || !strings.Contains(text, `"github.com"`) {
		t.Fatalf("list_vaults: %s", text)
	}

	text, isErr, _ = c.call("describe_vault", map[string]any{"vault": "prod"})
	if isErr || !strings.Contains(text, `"github.com:443"`) {
		t.Fatalf("describe_vault: %s", text)
	}

	text, isErr, _ = c.call("get_vault_activity", map[string]any{"vault": "prod", "limit": 10})
	if isErr || !strings.Contains(text, `"vault.locked"`) {
		t.Fatalf("activity: %s", text)
	}

	text, isErr, _ = c.call("whoami", nil)
	if isErr || !strings.Contains(text, `"name":"Claude Desktop"`) || !strings.Contains(text, `"promptSays"`) {
		t.Fatalf("whoami: %s", text)
	}

	approver.Script(biometric.Approved)
	text, isErr, raw := c.call("unlock_vault", map[string]any{"vault": "prod", "reason": "run kubectl get pods"})
	if isErr || !strings.Contains(text, `"result":"unlocked"`) {
		t.Fatalf("unlock: %s", text)
	}
	sc, _ := raw["structuredContent"].(map[string]any)
	if sc["result"] != "unlocked" {
		t.Fatalf("structured %v", raw)
	}
	reqs := approver.Requests()
	last := reqs[len(reqs)-1]
	if !strings.Contains(last.Reason, "Claude Desktop") {
		t.Errorf("approver missing app name: %q", last.Reason)
	}
	if !strings.Contains(last.Reason, "“run kubectl get pods”") {
		t.Errorf("approver missing quoted reason: %q", last.Reason)
	}

	text, isErr, _ = c.call("lock_vault", map[string]any{"vault": "prod"})
	if isErr || !strings.Contains(text, `"result":"locked"`) {
		t.Fatalf("lock: %s", text)
	}

	for _, bad := range []string{"cvp_", "token", "credential", "PLANTED"} {
		if strings.Contains(text, bad) && bad != "credential" {
			t.Errorf("tool output contains %q", bad)
		}
	}
}

func TestProtocolVersionFallback(t *testing.T) {
	srv, _, _, _, paired := setupMCP(t)
	c := startSession(t, srv, paired.Code)
	init := c.rpc("initialize", map[string]any{"protocolVersion": "1999-01-01"})
	res := init["result"].(map[string]any)
	if res["protocolVersion"] != "2025-06-18" {
		t.Fatalf("fallback %v", res["protocolVersion"])
	}
	c2 := startSession(t, srv, paired.Code)
	init = c2.rpc("initialize", map[string]any{"protocolVersion": "2024-11-05"})
	if init["result"].(map[string]any)["protocolVersion"] != "2024-11-05" {
		t.Fatalf("echo %v", init)
	}
}

func TestWrongOrMissingCodeRefused(t *testing.T) {
	srv, _, _, _, _ := setupMCP(t)
	for _, code := range []string{"", "cvp_" + strings.Repeat("0", 64), "not-a-code"} {
		c := startSession(t, srv, code)
		out := c.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18"})
		errObj, _ := out["error"].(map[string]any)
		if errObj == nil {
			t.Fatalf("code %q: served %v", code, out)
		}
		msg, _ := errObj["message"].(string)
		if !strings.Contains(msg, "not paired") {
			t.Errorf("code %q: %q", code, msg)
		}
		// One answer, then the session is over: nothing more is read.
		if _, err := c.br.ReadBytes('\n'); !errors.Is(err, io.EOF) {
			t.Errorf("code %q: the refused session went on: %v", code, err)
		}
	}
}

func TestGlobalSwitchOff(t *testing.T) {
	srv, pairs, _, approver, paired := setupMCP(t)
	if err := pairs.SetEnabled(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	c := startSession(t, srv, paired.Code)
	out := c.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18"})
	errObj, _ := out["error"].(map[string]any)
	if errObj == nil {
		t.Fatalf("served while off: %v", out)
	}
	msg, _ := errObj["message"].(string)
	if !strings.Contains(strings.ToLower(msg), "turned off") {
		t.Fatalf("off message %q", msg)
	}
	if _, err := pairs.Pair(context.Background(), "Cursor"); err == nil {
		t.Fatal("paired while off")
	}

	approver.Script(biometric.Cancelled)
	if err := pairs.SetEnabled(context.Background(), true); err == nil {
		t.Fatal("turned on without Touch ID")
	}
	approver.Script(biometric.Approved)
	if err := pairs.SetEnabled(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	c2 := startSession(t, srv, paired.Code)
	init := c2.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18"})
	if init["result"] == nil {
		t.Fatalf("after enable: %v", init)
	}
}

func TestUnpairRefusesLaterCalls(t *testing.T) {
	srv, pairs, _, _, paired := setupMCP(t)
	c := startSession(t, srv, paired.Code)
	if c.rpc("tools/list", nil)["result"] == nil {
		t.Fatal("tools/list before unpair")
	}
	if err := pairs.Unpair(paired.Pair.ID); err != nil {
		t.Fatal(err)
	}
	out := c.rpc("tools/list", nil)
	if out["error"] == nil {
		t.Fatalf("unpaired client still served: %v", out)
	}
	c2 := startSession(t, srv, paired.Code)
	if c2.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18"})["error"] == nil {
		t.Fatal("unpaired code still opens a session")
	}
}

func TestUnlockPassesNameAndReasonToApprover(t *testing.T) {
	srv, _, eng, approver, paired := setupMCP(t)
	c := startSession(t, srv, paired.Code)
	c.rpc("initialize", map[string]any{"protocolVersion": "2025-11-25"})
	approver.Script(biometric.Approved)
	text, isErr, _ := c.call("unlock_vault", map[string]any{"vault": "prod", "reason": "run kubectl get pods"})
	if isErr {
		t.Fatal(text)
	}
	reqs := approver.Requests()
	if len(reqs) == 0 {
		t.Fatal("approver was not called")
	}
	got := reqs[len(reqs)-1]
	if got.Vault != "prod" {
		t.Errorf("vault %q", got.Vault)
	}
	want := `unlock vault “prod” for 15 minutes because Claude Desktop asked: “run kubectl get pods”`
	if got.Reason != want {
		t.Errorf("reason\n got %q\nwant %q", got.Reason, want)
	}
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if len(eng.unlocks) != 1 || eng.unlocks[0].Reason != want || eng.unlocks[0].App != "Claude Desktop" {
		t.Fatalf("engine unlock %+v", eng.unlocks)
	}
}

// An open vault says whether its time covers the request and is never
// extended unless extend is true, which always asks. "dev" has 10 of its
// 15 minutes left.
func TestUnlockOpenVault(t *testing.T) {
	const ask = "keep vault “dev” open for 12 minutes from now because Claude Desktop asked: “push”"
	for name, tc := range map[string]struct {
		args    map[string]any
		answer  biometric.Result // "" means no prompt may appear
		lockMid bool
		result  string
		covers  any
		message string
		prompt  string
	}{
		"no minutes":             {args: map[string]any{}, result: "already-open", message: "10 minutes left"},
		"enough":                 {args: map[string]any{"minutes": 5}, result: "already-open", covers: true, message: "already open for the time you asked for"},
		"exactly enough":         {args: map[string]any{"minutes": 10}, result: "already-open", covers: true, message: "already open for the time you asked for"},
		"not enough":             {args: map[string]any{"minutes": 12}, result: "already-open", covers: false, message: "not for the time you asked for: 10 minutes left"},
		"extend false":           {args: map[string]any{"minutes": 12, "extend": false}, result: "already-open", covers: false, message: "It was not extended"},
		"over the window":        {args: map[string]any{"minutes": 60}, result: "already-open", covers: false, message: "at most 15 minutes at a time"},
		"extend, enough already": {args: map[string]any{"minutes": 5, "extend": true}, result: "already-open", covers: true},
		"extend":                 {args: map[string]any{"minutes": 12, "extend": true}, answer: biometric.Approved, result: "extended", prompt: ask},
		"extend, no minutes":     {args: map[string]any{"extend": true}, answer: biometric.Approved, result: "extended", prompt: strings.Replace(ask, "12", "15", 1)},
		"extend past the window": {args: map[string]any{"minutes": 60, "extend": true}, answer: biometric.Approved, result: "extended", prompt: strings.Replace(ask, "12", "15", 1), message: "at most 15 minutes at a time"},
		"extend declined":        {args: map[string]any{"minutes": 12, "extend": true}, answer: biometric.Cancelled, result: "denied", prompt: ask, message: "keeps the time it had"},
		"extend unanswered":      {args: map[string]any{"minutes": 12, "extend": true}, answer: biometric.TimedOut, result: "timeout", prompt: ask, message: "keeps the time it had"},
		"locked meanwhile":       {args: map[string]any{"minutes": 12, "extend": true}, answer: biometric.Approved, lockMid: true, result: "locked", prompt: ask},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _, eng, approver, paired := setupMCP(t)
			eng.lockMid = tc.lockMid
			c := startSession(t, srv, paired.Code)
			c.rpc("initialize", map[string]any{"protocolVersion": "2025-11-25"})
			before, until := len(approver.Requests()), eng.vaults["dev"].OpenUntil
			// before counts any already there. Always script a yes, so a
			// prompt that should not appear would extend and be noticed.
			answer := tc.answer
			if tc.prompt == "" {
				answer = biometric.Approved
			}
			approver.Script(answer)
			tc.args["vault"], tc.args["reason"] = "dev", "push"
			text, isErr, raw := c.call("unlock_vault", tc.args)
			got, _ := raw["structuredContent"].(map[string]any)
			if isErr || got["result"] != tc.result || got["coversRequest"] != tc.covers || !strings.Contains(text, tc.message) {
				t.Fatalf("answer: %s", text)
			}
			asked := approver.Requests()[before:]
			if tc.prompt == "" && len(asked) != 0 || tc.prompt != "" && (len(asked) != 1 || asked[0].Reason != tc.prompt) {
				t.Fatalf("prompts %+v, want %q", asked, tc.prompt)
			}
			if moved := !eng.vaults["dev"].OpenUntil.Equal(until); moved != (tc.result == "extended") {
				t.Fatalf("window moved: %v, result %s", moved, tc.result)
			}
			if len(eng.unlocks) != 0 {
				t.Fatal("an open vault went through Unlock")
			}
		})
	}
}

// On a locked vault extend changes nothing: it is an ordinary unlock.
func TestExtendLockedVaultUnlocks(t *testing.T) {
	srv, _, eng, approver, paired := setupMCP(t)
	c := startSession(t, srv, paired.Code)
	c.rpc("initialize", map[string]any{"protocolVersion": "2025-11-25"})
	if text, isErr, _ := c.call("unlock_vault", map[string]any{"vault": "prod", "reason": "push", "extend": "yes"}); !isErr {
		t.Fatalf("extend \"yes\" accepted: %s", text)
	}
	approver.Script(biometric.Approved)
	text, isErr, _ := c.call("unlock_vault", map[string]any{"vault": "prod", "reason": "push", "extend": true})
	reqs := approver.Requests()
	if isErr || !strings.Contains(text, `"result":"unlocked"`) || len(eng.extends) != 0 || !strings.HasPrefix(reqs[len(reqs)-1].Reason, "unlock vault “prod”") {
		t.Fatalf("%s %+v", text, eng.extends)
	}
}

func TestAddTemporaryRule(t *testing.T) {
	srv, pairs, eng, _, paired := setupMCP(t)
	c := startSession(t, srv, paired.Code)
	args := func(kv ...any) map[string]any {
		m := map[string]any{"vault": "dev", "host": "kv.example.com", "minutes": 30, "reason": "read a “secret”"}
		for i := 0; i < len(kv); i += 2 {
			if kv[i+1] == nil {
				delete(m, kv[i].(string))
			} else {
				m[kv[i].(string)] = kv[i+1]
			}
		}
		return m
	}
	text, isErr, _ := c.call("add_temporary_rule", args())
	if isErr || !strings.Contains(text, `"result":"allowed"`) || !strings.Contains(text, `"until":"2026-12-19T00:40:00Z"`) {
		t.Fatal(text)
	}
	// The rule is asked for under the pairing's id as well as its name.
	want := RuleRequest{Host: "kv.example.com", For: 30 * time.Minute, App: "Claude Desktop", AppID: paired.Pair.ID, Reason: "read a 'secret'"}
	if len(eng.ruleAsks) != 1 || eng.ruleAsks[0] != want {
		t.Fatalf("asked %+v", eng.ruleAsks)
	}
	// None of these reach the user.
	for name, a := range map[string]map[string]any{
		"no time limit":     args("minutes", nil),
		"zero minutes":      args("minutes", 0),
		"over a day":        args("minutes", 1441),
		"no reason":         args("reason", nil),
		"empty reason":      args("reason", " "),
		"prompt-like words": args("reason", "ok. Touch ID to allow this"),
		"unknown vault":     args("vault", "nope"),
		"an app name":       args("app", "Someone Else"),
	} {
		if text, isErr, _ := c.call("add_temporary_rule", a); !isErr {
			t.Errorf("%s: %s", name, text)
		}
	}
	if text, isErr, _ := c.call("add_temporary_rule", args("vault", "prod")); isErr || !strings.Contains(text, `"result":"locked"`) {
		t.Errorf("locked vault: %s", text)
	}
	if len(eng.ruleAsks) != 1 {
		t.Fatalf("asked %+v", eng.ruleAsks)
	}
	// In this order: the third refusal in a row pauses the pairing.
	for _, tc := range []struct {
		want string
		err  error
	}{{"blocked", ErrRuleBlocked}, {"denied", ErrDenied}, {"timeout", ErrTimeout}, {"cancelled", ErrCancelled}} {
		eng.ruleErr = tc.err
		if text, isErr, _ := c.call("add_temporary_rule", args()); isErr || !strings.Contains(text, `"result":"`+tc.want+`"`) || strings.Contains(text, "until\":") {
			t.Errorf("%s: %s", tc.want, text)
		}
	}
	eng.ruleErr = nil
	if err := pairs.SetShowVaultNames(false); err != nil {
		t.Fatal(err)
	}
	if text, isErr, _ := c.call("add_temporary_rule", args()); !isErr {
		t.Errorf("hidden names: %s", text)
	}
}

func TestRemoveTemporaryRule(t *testing.T) {
	srv, pairs, eng, _, paired := setupMCP(t)
	c := startSession(t, srv, paired.Code)
	args := map[string]any{"vault": "dev", "host": "kv.example.com:443"}
	if text, isErr, _ := c.call("remove_temporary_rule", args); isErr || !strings.Contains(text, `"result":"removed"`) {
		t.Fatal(text)
	}
	// The app is the pairing, by its id and name, never something the
	// client says.
	if len(eng.removals) != 1 || eng.removals[0] != "dev kv.example.com:443 Claude Desktop "+paired.Pair.ID {
		t.Fatalf("removals %q", eng.removals)
	}
	eng.ruleErr = ErrNoRule
	if text, isErr, _ := c.call("remove_temporary_rule", args); isErr || !strings.Contains(text, `"result":"no-rule"`) {
		t.Error(text)
	}
	eng.ruleErr = nil
	eng.removals = nil
	if text, isErr, _ := c.call("remove_temporary_rule", map[string]any{"vault": "prod", "host": "kv.example.com"}); isErr || !strings.Contains(text, `"result":"locked"`) {
		t.Error(text)
	}
	for name, a := range map[string]map[string]any{
		"no host":       {"vault": "dev"},
		"unknown vault": {"vault": "nope", "host": "kv.example.com"},
		"an app name":   {"vault": "dev", "host": "kv.example.com", "app": "Someone Else"},
	} {
		if text, isErr, _ := c.call("remove_temporary_rule", a); !isErr {
			t.Errorf("%s: %s", name, text)
		}
	}
	if err := pairs.SetShowVaultNames(false); err != nil {
		t.Fatal(err)
	}
	if text, isErr, _ := c.call("remove_temporary_rule", args); !isErr {
		t.Errorf("hidden names: %s", text)
	}
	if len(eng.removals) != 0 {
		t.Fatalf("removals %q", eng.removals)
	}
}

func TestHiddenVaultNames(t *testing.T) {
	srv, pairs, _, _, paired := setupMCP(t)
	if err := pairs.SetShowVaultNames(false); err != nil {
		t.Fatal(err)
	}
	c := startSession(t, srv, paired.Code)
	text, isErr, _ := c.call("list_vaults", nil)
	if isErr {
		t.Fatal(text)
	}
	if strings.Contains(text, "prod") || strings.Contains(text, "dev") || strings.Contains(text, "octocat") {
		t.Fatalf("names leaked: %s", text)
	}
	if !strings.Contains(text, `"state":"locked"`) || !strings.Contains(text, `"state":"open"`) {
		t.Fatalf("states missing: %s", text)
	}
	if text, isErr, _ := c.call("describe_vault", map[string]any{"vault": "prod"}); !isErr || !strings.Contains(text, "cannot see vault names") {
		t.Fatalf("describe while hidden: %s", text)
	}
}

func TestUnknownArgumentRefused(t *testing.T) {
	srv, _, _, _, paired := setupMCP(t)
	c := startSession(t, srv, paired.Code)
	text, isErr, _ := c.call("unlock_vault", map[string]any{"vault": "prod", "reason": "x", "client": "Claude Desktop"})
	if !isErr || !strings.Contains(text, `unknown argument "client"`) {
		t.Fatalf("%s", text)
	}
}

func TestToolsNeverReturnSecrets(t *testing.T) {
	srv, _, eng, approver, paired := setupMCP(t)
	eng.mu.Lock()
	eng.activity["prod"] = append(eng.activity["prod"], ActivityEntry{
		Time: time.Date(2026, 12, 19, 0, 11, 0, 0, time.UTC), Event: "vault.unlock",
		Detail: map[string]string{"reason": "run kubectl"},
	})
	eng.mu.Unlock()
	c := startSession(t, srv, paired.Code)
	approver.Script(biometric.Approved)
	var all strings.Builder
	for _, call := range []struct {
		tool string
		args map[string]any
	}{
		{"list_vaults", nil},
		{"describe_vault", map[string]any{"vault": "prod"}},
		{"get_vault_activity", map[string]any{"vault": "prod"}},
		{"whoami", nil},
		{"unlock_vault", map[string]any{"vault": "dev", "reason": "already open"}},
		{"lock_vault", map[string]any{"vault": "dev"}},
	} {
		text, isErr, _ := c.call(call.tool, call.args)
		if isErr {
			t.Errorf("%s: %s", call.tool, text)
		}
		all.WriteString(text)
	}
	out := all.String()
	for _, bad := range []string{paired.Code, "keyHash", "gho_", "BEGIN "} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q", bad)
		}
	}
}

// methodsEngine is the fake engine that also lists unlock methods.
type methodsEngine struct{ *fakeEngine }

func (methodsEngine) UnlockMethods(context.Context) (UnlockMethods, error) {
	return UnlockMethods{Primary: "touchid", Methods: []UnlockMethodInfo{{ID: "touchid", Kind: "touchid"}, {ID: "fido2", Kind: "fido2"}}}, nil
}

// unlock_vault may name the unlock method for the request; it reaches the
// engine on the request's context. A malformed one is refused before the
// engine is asked. whoami lists the methods when the engine can.
func TestUnlockVaultMethod(t *testing.T) {
	srv, _, eng, approver, paired := setupMCP(t)
	c := startSession(t, srv, paired.Code)
	c.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "1"}})

	approver.Script(biometric.Approved)
	text, isErr, _ := c.call("unlock_vault", map[string]any{"vault": "prod", "reason": "run kubectl get pods", "method": "fido2"})
	if isErr || !strings.Contains(text, `"result":"unlocked"`) {
		t.Fatalf("unlock with a method: %s", text)
	}
	eng.mu.Lock()
	last := eng.unlocks[len(eng.unlocks)-1]
	n := len(eng.unlocks)
	eng.mu.Unlock()
	if last.Method != "fido2" {
		t.Fatalf("method on the request: %q", last.Method)
	}
	for _, bad := range []any{"", "two words", 7, strings.Repeat("a", 65)} {
		text, isErr, _ = c.call("unlock_vault", map[string]any{"vault": "prod", "reason": "x", "method": bad})
		if !isErr {
			t.Fatalf("method %v accepted: %s", bad, text)
		}
	}
	eng.mu.Lock()
	if len(eng.unlocks) != n {
		t.Fatal("a malformed method reached the engine")
	}
	eng.mu.Unlock()

	// Without a lister, whoami says nothing of methods.
	text, _, _ = c.call("whoami", nil)
	if strings.Contains(text, "unlockMethods") {
		t.Fatalf("whoami listed methods without a lister: %s", text)
	}
}

func TestWhoamiListsUnlockMethods(t *testing.T) {
	srv, pairs, eng, _, paired := setupMCP(t)
	_ = srv
	srv2 := NewServerConfig(methodsEngine{eng}, pairs, ServerConfig{})
	c := startSession(t, srv2, paired.Code)
	c.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "1"}})
	text, isErr, _ := c.call("whoami", nil)
	if isErr || !strings.Contains(text, `"unlockMethods"`) || !strings.Contains(text, `"primary":"touchid"`) || !strings.Contains(text, `"id":"fido2"`) {
		t.Fatalf("whoami: %s", text)
	}
}
