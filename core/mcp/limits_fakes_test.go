//go:build fakes

package mcp

import (
	"context"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	"github.com/dlebee/credential-vault/core/ports/biometric"
)

// handClock is a clock a test moves by hand.
type handClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *handClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *handClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// setupLimits is setupMCP with a clock the test moves and sleeps that
// are recorded instead of waited for.
func setupLimits(t *testing.T) (*Server, *Pairings, *fakeEngine, *biofake.Approver, PairResult, *handClock, *[]time.Duration) {
	t.Helper()
	_, pairs, eng, approver, paired := setupMCP(t)
	clock := &handClock{t: time.Date(2026, 12, 19, 0, 10, 0, 0, time.UTC)}
	srv := NewServerConfig(eng, pairs, ServerConfig{Clock: clock, UnlockWait: 50 * time.Millisecond})
	var mu sync.Mutex
	slept := &[]time.Duration{}
	srv.sleep = func(_ context.Context, d time.Duration) {
		mu.Lock()
		*slept = append(*slept, d)
		mu.Unlock()
		clock.add(d)
	}
	return srv, pairs, eng, approver, paired, clock, slept
}

// send writes one request without waiting for its answer.
func (c *stdioClient) send(method string, params any) int {
	c.t.Helper()
	c.id++
	b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": c.id, "method": method, "params": params})
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := c.in.Write(append(b, '\n')); err != nil {
		c.t.Fatalf("%s write: %v", method, err)
	}
	return c.id
}

// recv reads the next answer: its id and its structured tool result.
func (c *stdioClient) recv() (int, map[string]any, map[string]any) {
	c.t.Helper()
	line, err := c.br.ReadBytes('\n')
	if err != nil {
		c.t.Fatalf("read: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(line, &out); err != nil {
		c.t.Fatalf("decode %s: %v", line, err)
	}
	id, _ := out["id"].(float64)
	res, _ := out["result"].(map[string]any)
	structured, _ := res["structuredContent"].(map[string]any)
	return int(id), structured, out
}

func resultOf(t *testing.T, c *stdioClient, tool string, args map[string]any) map[string]any {
	t.Helper()
	text, isErr, raw := c.call(tool, args)
	if isErr {
		t.Fatalf("%s: %s", tool, text)
	}
	got, _ := raw["structuredContent"].(map[string]any)
	return got
}

func TestOnePromptAtATimePerPairing(t *testing.T) {
	srv, pairs, eng, approver, paired, _, _ := setupLimits(t)
	approver.Script(biometric.Approved)
	other, err := pairs.Pair(context.Background(), "Cursor")
	if err != nil {
		t.Fatal(err)
	}
	up, release := make(chan struct{}, 4), make(chan struct{})
	approver.SetOnPrompt(func(biometric.Request) {
		up <- struct{}{}
		<-release
	})
	c := startSession(t, srv, paired.Code)
	approver.Script(biometric.Approved)
	shown := len(approver.Requests())
	first := c.send("tools/call", map[string]any{"name": "unlock_vault", "arguments": map[string]any{"vault": "prod", "reason": "deploy"}})
	<-up

	// While the first prompt is up, the same pairing's asks are answered busy,
	// on this connection and on another one, and nothing more is shown.
	for name, args := range map[string]map[string]any{
		"unlock_vault":       {"vault": "prod", "reason": "again"},
		"add_temporary_rule": {"vault": "dev", "host": "kv.example.com", "minutes": 5, "reason": "read"},
	} {
		c.send("tools/call", map[string]any{"name": name, "arguments": args})
		if _, got, raw := c.recv(); got["result"] != "busy" || !strings.Contains(got["message"].(string), "still waiting") {
			t.Fatalf("%s while a prompt is up: %v", name, raw)
		}
	}
	c2 := startSession(t, srv, paired.Code)
	if got := resultOf(t, c2, "unlock_vault", map[string]any{"vault": "prod", "reason": "third"}); got["result"] != "busy" {
		t.Fatalf("second connection: %v", got)
	}
	if n := len(approver.Requests()) - shown; n != 1 {
		t.Fatalf("%d prompts shown", n)
	}
	if len(eng.ruleAsks) != 0 {
		t.Fatalf("a rule was asked for while busy: %+v", eng.ruleAsks)
	}

	// Another pairing is not held up: its prompt shows.
	c3 := startSession(t, srv, other.Code)
	approver.Script(biometric.Cancelled)
	third := c3.send("tools/call", map[string]any{"name": "unlock_vault", "arguments": map[string]any{"vault": "prod", "reason": "other app"}})
	<-up

	close(release)
	if id, got, raw := c.recv(); id != first || got["result"] != "unlocked" {
		t.Fatalf("first call: %v", raw)
	}
	if id, got, raw := c3.recv(); id != third || got["result"] == "busy" {
		t.Fatalf("other pairing: %v", raw)
	}
	// Once the prompt is answered the pairing may ask again.
	approver.SetOnPrompt(nil)
	approver.Script(biometric.Approved)
	if got := resultOf(t, c, "add_temporary_rule", map[string]any{"vault": "prod", "host": "kv.example.com", "minutes": 5, "reason": "read"}); got["result"] != "allowed" {
		t.Fatalf("after the prompt: %v", got)
	}
}

func TestThreeRefusalsPauseThePairing(t *testing.T) {
	srv, pairs, eng, approver, paired, clock, _ := setupLimits(t)
	approver.Script(biometric.Approved)
	other, err := pairs.Pair(context.Background(), "Cursor")
	if err != nil {
		t.Fatal(err)
	}
	c := startSession(t, srv, paired.Code)
	ask := func(want string) map[string]any {
		t.Helper()
		got := resultOf(t, c, "unlock_vault", map[string]any{"vault": "prod", "reason": "deploy"})
		if got["result"] != want {
			t.Fatalf("result %v, want %s", got, want)
		}
		return got
	}

	// An approval between refusals starts the count again.
	approver.Script(biometric.Cancelled, biometric.TimedOut, biometric.Approved)
	ask("denied")
	ask("timeout")
	ask("unlocked")
	eng.mu.Lock()
	v := eng.vaults["prod"]
	v.State = "locked"
	eng.vaults["prod"] = v
	eng.mu.Unlock()
	if len(eng.audited(AuditPaused)) != 0 {
		t.Fatal("paused before three refusals in a row")
	}

	approver.Script(biometric.Cancelled, biometric.TimedOut, biometric.Cancelled)
	ask("denied")
	ask("timeout")
	ask("denied")
	shown := len(approver.Requests())

	approver.Script(biometric.Approved, biometric.Approved)
	paused := ask("paused")
	until := clock.Now().Add(promptPause).UTC().Format(time.RFC3339)
	if paused["until"] != until || !strings.Contains(paused["message"].(string), "paused") {
		t.Fatalf("paused answer %v, want until %s", paused, until)
	}
	if got := resultOf(t, c, "add_temporary_rule", map[string]any{"vault": "dev", "host": "kv.example.com", "minutes": 5, "reason": "read"}); got["result"] != "paused" {
		t.Fatalf("rule while paused: %v", got)
	}
	if len(approver.Requests()) != shown || len(eng.ruleAsks) != 0 {
		t.Fatal("a paused pairing reached a prompt")
	}
	// Reads and locking still work, and another pairing is not paused.
	if text, isErr, _ := c.call("list_vaults", nil); isErr {
		t.Fatal(text)
	}
	c2 := startSession(t, srv, other.Code)
	if got := resultOf(t, c2, "unlock_vault", map[string]any{"vault": "prod", "reason": "other"}); got["result"] != "unlocked" {
		t.Fatalf("other pairing: %v", got)
	}
	eng.mu.Lock()
	v.State = "locked"
	eng.vaults["prod"] = v
	eng.mu.Unlock()

	entries := eng.audited(AuditPaused)
	if len(entries) != 1 || entries[0].Vault != "" || entries[0].Fields["pair"] != paired.Pair.ID ||
		entries[0].Fields["app"] != DesktopPairName || entries[0].Fields["until"] != until {
		t.Fatalf("mcp.paused entries %+v", entries)
	}

	clock.add(promptPause - time.Second)
	ask("paused")
	clock.add(time.Second)
	ask("unlocked")
}

// A prompt the app withdraws was still shown, so it counts like a no: an
// app cannot show prompts without end by cancelling each one.
func TestWithdrawnPromptsCountAsRefusals(t *testing.T) {
	_, pairs, eng, approver, paired := setupMCP(t)
	srv := NewServerConfig(eng, pairs, ServerConfig{UnlockWait: time.Minute})
	c := startSession(t, srv, paired.Code)
	up := make(chan struct{}, 1)
	approver.SetOnPrompt(func(biometric.Request) { up <- struct{}{} })
	approver.SetDelay(time.Minute)
	for i := 0; i < promptFailures; i++ {
		id := c.send("tools/call", map[string]any{"name": "unlock_vault", "arguments": map[string]any{"vault": "prod", "reason": "deploy"}})
		<-up
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": map[string]any{"requestId": id}})
		if _, err := c.in.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
		if _, got, raw := c.recv(); got["result"] != "cancelled" {
			t.Fatalf("cancelled call: %v", raw)
		}
	}
	shown := len(approver.Requests())
	if got := resultOf(t, c, "unlock_vault", map[string]any{"vault": "prod", "reason": "deploy"}); got["result"] != "paused" {
		t.Fatalf("after %d withdrawn prompts: %v", promptFailures, got)
	}
	if len(approver.Requests()) != shown || len(eng.audited(AuditPaused)) != 1 {
		t.Fatal("a paused pairing reached a prompt, or the pause was not recorded")
	}
}

func TestWrongCodesAreSlowedDown(t *testing.T) {
	srv, _, eng, _, paired, clock, slept := setupLimits(t)
	refused := func(code string) string {
		t.Helper()
		c := startSession(t, srv, code)
		out := c.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18"})
		errObj, _ := out["error"].(map[string]any)
		msg, _ := errObj["message"].(string)
		return msg
	}
	bad := "cvp_" + strings.Repeat("0", 64)
	for i := 0; i < wrongCodeLimit; i++ {
		if msg := refused(bad); !strings.Contains(msg, "not paired") {
			t.Fatalf("try %d: %q", i, msg)
		}
	}
	if len(*slept) != 0 {
		t.Fatalf("waited before the limit: %v", *slept)
	}
	if n := len(eng.audited(AuditRefused)); n != wrongCodeLimit {
		t.Fatalf("%d mcp.refused entries", n)
	}

	// From here one code is checked every wrongCodeDelay, right or wrong.
	// The clock stands still, so each try queues behind the one before.
	srv.sleep = func(_ context.Context, d time.Duration) { *slept = append(*slept, d) }
	refused(bad)
	refused(bad)
	if msg := refused(paired.Code); msg != "" {
		t.Fatalf("the right code was refused: %q", msg)
	}
	want := []time.Duration{wrongCodeDelay, 2 * wrongCodeDelay}
	if len(*slept) != 2 || (*slept)[0] != want[0] || (*slept)[1] != want[1] {
		t.Fatalf("waits %v, want %v", *slept, want)
	}

	// A queue longer than wrongCodeQueue refuses without checking the code.
	for i := 0; i < int(wrongCodeQueue/wrongCodeDelay); i++ {
		refused(bad)
	}
	before := len(eng.audited(AuditRefused))
	if msg := refused(paired.Code); !strings.Contains(msg, "too many wrong pairing codes") {
		t.Fatalf("over the queue: %q", msg)
	}
	if len(eng.audited(AuditRefused)) != before {
		t.Fatal("an unchecked code was recorded as wrong")
	}

	// Quiet for wrongCodeForget: no wait again.
	clock.add(wrongCodeForget + wrongCodeQueue + time.Minute)
	*slept = nil
	if msg := refused(paired.Code); msg != "" || len(*slept) != 0 {
		t.Fatalf("after the quiet time: %q, waits %v", msg, *slept)
	}
}

// endless is a reader that never ends and never sends a line break.
type endless struct{ read int }

func (e *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	e.read += len(p)
	return len(p), nil
}

func TestRefusedConnectionReadsLittle(t *testing.T) {
	srv, _, _, _, _ := setupMCP(t)
	in := &endless{}
	var out strings.Builder
	done := make(chan error, 1)
	go func() { done <- srv.Serve(context.Background(), in, &out, "cvp_"+strings.Repeat("0", 64)) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a refused connection is still being read")
	}
	if in.read > 2*preAuthLineBytes+64<<10 {
		t.Fatalf("read %d bytes from a refused connection", in.read)
	}
	if out.Len() != 0 {
		t.Fatalf("answered %q", out.String())
	}

	// Requests that arrived together are each answered, up to the limit.
	var burst strings.Builder
	for i := 1; i <= 3*preAuthLines; i++ {
		burst.WriteString(`{"jsonrpc":"2.0","id":` + strconv.Itoa(i) + `,"method":"tools/list"}` + "\n")
	}
	out.Reset()
	if err := srv.Serve(context.Background(), strings.NewReader(burst.String()), &out, ""); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out.String(), "not paired"); n != preAuthLines {
		t.Fatalf("%d answers to a burst of requests, want %d", n, preAuthLines)
	}

	// Notifications alone get no answer and end the connection too.
	var lines strings.Builder
	for i := 0; i < 50; i++ {
		lines.WriteString(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n")
	}
	lines.WriteString(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n")
	out.Reset()
	if err := srv.Serve(context.Background(), strings.NewReader(lines.String()), &out, ""); err != nil || out.Len() != 0 {
		t.Fatalf("%v %q", err, out.String())
	}
}

func TestOversizedMessageEndsTheSession(t *testing.T) {
	srv, _, _, _, paired := setupMCP(t)
	in := &endless{}
	var out strings.Builder
	done := make(chan error, 1)
	go func() { done <- srv.Serve(context.Background(), in, &out, paired.Code) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("an endless line is still being read")
	}
	if in.read > maxLineBytes+128<<10 {
		t.Fatalf("read %d bytes of one line", in.read)
	}
	if !strings.Contains(out.String(), "message too large") {
		t.Fatalf("answer %q", out.String())
	}

	// A line of exactly the limit is still read.
	big := `{"jsonrpc":"2.0","id":7,"method":"ping","params":{"pad":"` + strings.Repeat("x", maxLineBytes-70) + `"}}`
	if len(big) > maxLineBytes {
		t.Fatalf("test line is %d bytes", len(big))
	}
	out.Reset()
	if err := srv.Serve(context.Background(), strings.NewReader(big+"\n"), &out, paired.Code); err != nil || !strings.Contains(out.String(), `"id":7`) {
		t.Fatalf("%v %q", err, out.String())
	}
}

func TestToolCallsInProgressAreCapped(t *testing.T) {
	srv, _, _, approver, paired, _, _ := setupLimits(t)
	up, release := make(chan struct{}, 1), make(chan struct{})
	approver.SetOnPrompt(func(biometric.Request) {
		up <- struct{}{}
		<-release
	})
	approver.Script(biometric.Approved)
	c := startSession(t, srv, paired.Code)
	// One call holds the prompt; the rest of the slots are held by calls
	// the engine has not answered yet.
	held := c.send("tools/call", map[string]any{"name": "unlock_vault", "arguments": map[string]any{"vault": "prod", "reason": "deploy"}})
	<-up
	sess := make(chan struct{})
	srvEng := srv.engine.(*fakeEngine)
	srvEng.mu.Lock()
	srvEng.listGate = sess
	srvEng.mu.Unlock()
	for i := 1; i < maxCalls; i++ {
		c.send("tools/call", map[string]any{"name": "list_vaults", "arguments": map[string]any{}})
	}
	over := c.send("tools/call", map[string]any{"name": "list_vaults", "arguments": map[string]any{}})
	id, _, raw := c.recv()
	errObj, _ := raw["error"].(map[string]any)
	msg, _ := errObj["message"].(string)
	if id != over || !strings.Contains(msg, "too many calls at once") {
		t.Fatalf("call over the cap: %v", raw)
	}
	// Other requests are still answered, and a finished call frees its slot.
	if out := c.rpc("ping", nil); out["result"] == nil {
		t.Fatalf("ping: %v", out)
	}
	close(sess)
	close(release)
	seen := map[int]bool{}
	for i := 0; i < maxCalls; i++ {
		id, _, raw := c.recv()
		if raw["error"] != nil {
			t.Fatalf("held call failed: %v", raw)
		}
		seen[id] = true
	}
	if !seen[held] {
		t.Fatal("the held call was never answered")
	}
	if text, isErr, _ := c.call("list_vaults", nil); isErr {
		t.Fatal(text)
	}
}

func TestCallsAreAudited(t *testing.T) {
	srv, _, eng, approver, paired, clock, _ := setupLimits(t)
	c := startSession(t, srv, paired.Code)
	c.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "claude\n“code”", "version": "2.1"}})
	connects := eng.audited(AuditConnect)
	if len(connects) != 1 || connects[0].Vault != "" || connects[0].Fields["pair"] != paired.Pair.ID ||
		connects[0].Fields["app"] != DesktopPairName || connects[0].Fields["client"] != "claude 'code' 2.1" {
		t.Fatalf("mcp.connect %+v", connects)
	}
	if _, has := connects[0].Fields["pid"]; has {
		t.Fatalf("a pid without a peer: %+v", connects[0])
	}

	secret := "kubectl delete everything"
	approver.Script(biometric.Cancelled)
	c.call("unlock_vault", map[string]any{"vault": "prod", "reason": secret})
	c.call("unlock_vault", map[string]any{"vault": "prod", "reason": "Touch ID to allow this"})
	c.call("lock_vault", map[string]any{"vault": "dev"})
	c.call("describe_vault", map[string]any{"vault": "nosuch"})
	c.call("describe_vault", map[string]any{"vault": "../etc"})
	c.call("made_up", map[string]any{"vault": "prod", "x": secret})
	c.call("whoami", nil)

	type call struct{ log, tool, vault, result string }
	var got []call
	for _, a := range eng.audited(AuditCall) {
		if a.Fields["pair"] != paired.Pair.ID || a.Fields["app"] != DesktopPairName {
			t.Fatalf("entry without the pairing: %+v", a)
		}
		for k, v := range a.Fields {
			if strings.Contains(v, "kubectl") || strings.Contains(v, "Touch ID") || strings.Contains(v, "etc") {
				t.Fatalf("argument text in the audit field %s: %+v", k, a)
			}
		}
		got = append(got, call{a.Vault, a.Fields["tool"], a.Fields["vault"], a.Fields["result"]})
	}
	want := []call{
		{"prod", "unlock_vault", "", "denied"},
		{"prod", "unlock_vault", "", "refused"},
		{"dev", "lock_vault", "", "locked"},
		{"", "describe_vault", "nosuch", "refused"},
		{"", "describe_vault", "", "refused"},
		{"prod", "unknown", "", "refused"},
		{"", "whoami", "", "ok"},
	}
	if len(got) != len(want) {
		t.Fatalf("calls %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("call %d: %+v, want %+v", i, got[i], want[i])
		}
	}

	// The same read again within a minute is counted, not recorded.
	for i := 0; i < 3; i++ {
		c.call("whoami", nil)
	}
	if n := len(eng.audited(AuditCall)); n != len(want) {
		t.Fatalf("repeats recorded: %d entries", n)
	}
	clock.add(callRepeatGap)
	c.call("whoami", nil)
	all := eng.audited(AuditCall)
	if last := all[len(all)-1]; len(all) != len(want)+1 || last.Fields["repeats"] != "3" {
		t.Fatalf("after the gap: %+v", last)
	}
	// Changes are recorded every time.
	c.call("lock_vault", map[string]any{"vault": "dev"})
	c.call("lock_vault", map[string]any{"vault": "dev"})
	if n := len(eng.audited(AuditCall)); n != len(want)+3 {
		t.Fatalf("lock calls recorded: %d entries", n)
	}
}

func TestConnectRecordsThePeer(t *testing.T) {
	srv, _, eng, _, paired := setupMCP(t)
	in := strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}` + "\n")
	if err := srv.ServePeer(context.Background(), in, io.Discard, paired.Code, Peer{PID: 4242}); err != nil {
		t.Fatal(err)
	}
	if got := eng.audited(AuditConnect); len(got) != 1 || got[0].Fields["pid"] != "4242" {
		t.Fatalf("mcp.connect %+v", got)
	}
	if err := srv.ServePeer(context.Background(), strings.NewReader("{}\n"), io.Discard, "wrong", Peer{PID: 4243}); err != nil {
		t.Fatal(err)
	}
	if got := eng.audited(AuditRefused); len(got) != 1 || got[0].Vault != "" || got[0].Fields["pid"] != strconv.Itoa(4243) || len(got[0].Fields) != 1 {
		t.Fatalf("mcp.refused %+v", got)
	}
}

func TestFilterActivity(t *testing.T) {
	at := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	secret := "SECRET-TEXT"
	in := []audit.Entry{
		{Time: at, Kind: "vault.unlocked", Fields: map[string]string{"for": "15m0s", "reason": "unlock vault “dev” for 15 minutes because Claude asked: “deploy”", "extra": secret}},
		{Time: at, Kind: "vault.locked", Fields: map[string]string{"cause": "user"}},
		{Time: at, Kind: "vault.unlock-failed", Fields: map[string]string{"cause": "open", "stage": "boot", "error": secret}},
		{Time: at, Kind: "vault.configured", Fields: map[string]string{"memoryMB": "2048", "cpus": "2", "for": "15m0s", "label": secret}},
		{Time: at, Kind: "plugin.install", Plugin: "github-cli", Fields: map[string]string{"version": "1.2.0", "tag": secret, "repository": secret}},
		{Time: at, Kind: "plugin.update", Plugin: "github-cli", Fields: map[string]string{"version": "1.3.0", "from": secret}},
		{Time: at, Kind: "plugin.remove", Plugin: "github-cli", Fields: map[string]string{"version": "1.3.0", "tag": secret}},
		{Time: at, Kind: "rules.add", Fields: map[string]string{"host": "kv.example.com:443", "until": "2026-12-19T00:40:00Z", "app": secret, "reason": secret}},
		{Time: at, Kind: "rules.ask", Plugin: "azure-cli", Fields: map[string]string{"host": "login.example.com:443", "daemon": secret, "reason": secret}},
		{Time: at, Kind: "egress.refused", Plugin: "azure-cli", Fields: map[string]string{"dst_host": "evil.example.com", "dst_port": "443", "dst_ip": secret, "status_detail": secret, "actor": secret, "request_id": secret}},
		{Time: at, Kind: "vault.stopped", Fields: map[string]string{"reason": secret}},
		// Kinds a paired app never sees.
		{Time: at, Kind: "plugin.event.deploy", Plugin: "github-cli", Fields: map[string]string{"message": secret}},
		{Time: at, Kind: "plugin.event.", Plugin: "github-cli", Fields: map[string]string{"version": secret}},
		{Time: at, Kind: "plugin.note", Plugin: "github-cli", Fields: map[string]string{"version": secret}},
		{Time: at, Kind: "plugin.addTool", Plugin: "github-cli", Fields: map[string]string{"tool": secret}},
		{Time: at, Kind: "plugin.start.failed", Plugin: "github-cli", Fields: map[string]string{"error": secret}},
		{Time: at, Kind: "integration.call", Plugin: "github-cli", Fields: map[string]string{"command": secret}},
		{Time: at, Kind: "egress.allowed", Plugin: "github-cli", Fields: map[string]string{"dst_host": secret}},
		{Time: at, Kind: "channel.close", Plugin: "git", Fields: map[string]string{"bytes": secret}},
		{Time: at, Kind: "export.refuse", Plugin: "git", Fields: map[string]string{"name": secret}},
		{Time: at, Kind: "askSecret.ok", Plugin: "git", Fields: map[string]string{"label": secret}},
		{Time: at, Kind: "mac.hookup.link", Plugin: "git", Fields: map[string]string{"file": secret}},
		{Time: at, Kind: "mcp.call", Fields: map[string]string{"app": secret}},
		{Time: at, Kind: "state.refused", Fields: map[string]string{"file": secret}},
		{Time: at, Kind: "something.new", Fields: map[string]string{"host": secret}},
		{Time: at, Kind: "", Fields: map[string]string{"host": secret}},
	}
	got := FilterActivity(in, 50)
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), secret) {
		t.Fatalf("a field outside the allow-list was returned: %s", b)
	}
	want := []ActivityEntry{
		{Time: at, Event: "vault.unlocked", Detail: map[string]string{"for": "15m0s", "reason": "unlock vault “dev” for 15 minutes because Claude asked: “deploy”"}},
		{Time: at, Event: "vault.locked", Detail: map[string]string{"cause": "user"}},
		{Time: at, Event: "vault.unlock-failed", Detail: map[string]string{"stage": "boot"}},
		{Time: at, Event: "vault.configured", Detail: map[string]string{"memoryMB": "2048", "cpus": "2", "for": "15m0s"}},
		{Time: at, Event: "plugin.install", Plugin: "github-cli", Detail: map[string]string{"version": "1.2.0"}},
		{Time: at, Event: "plugin.update", Plugin: "github-cli", Detail: map[string]string{"version": "1.3.0"}},
		{Time: at, Event: "plugin.remove", Plugin: "github-cli", Detail: map[string]string{"version": "1.3.0"}},
		{Time: at, Event: "rules.add", Detail: map[string]string{"host": "kv.example.com:443", "until": "2026-12-19T00:40:00Z"}},
		{Time: at, Event: "rules.ask", Plugin: "azure-cli", Detail: map[string]string{"host": "login.example.com:443"}},
		{Time: at, Event: "egress.refused", Plugin: "azure-cli", Detail: map[string]string{"dst_host": "evil.example.com", "dst_port": "443"}},
		{Time: at, Event: "vault.stopped"},
	}
	wantJSON, _ := json.Marshal(want)
	if string(b) != string(wantJSON) {
		t.Fatalf("got  %s\nwant %s", b, wantJSON)
	}

	// The limit counts what is returned, not what was read.
	hidden := []audit.Entry{{Kind: "egress.allowed"}, {Kind: "plugin.event.x"}, {Kind: "vault.locked"}, {Kind: "integration.call"}, {Kind: "vault.unlocked"}, {Kind: "vault.locked"}}
	if got := FilterActivity(hidden, 2); len(got) != 2 || got[0].Event != "vault.locked" || got[1].Event != "vault.unlocked" {
		t.Fatalf("limit 2: %+v", got)
	}
	if got := FilterActivity(make([]audit.Entry, 0), 0); got == nil || len(got) != 0 {
		t.Fatalf("no entries: %#v", got)
	}
	many := make([]audit.Entry, 200)
	for i := range many {
		many[i].Kind = "vault.locked"
	}
	if n := len(FilterActivity(many, 0)); n != defaultActivity {
		t.Fatalf("default limit returned %d", n)
	}
	if n := len(FilterActivity(many, 1000)); n != maxActivity {
		t.Fatalf("over the most returned %d", n)
	}
}

// Every listed kind is spelled as the code that records it spells it, and
// no plugin kind other than install, update and remove is listed.
func TestActivityKindsArePlain(t *testing.T) {
	for kind, rule := range activityKinds {
		if strings.HasPrefix(kind, "plugin.") && kind != "plugin.install" && kind != "plugin.update" && kind != "plugin.remove" {
			t.Errorf("%s is listed", kind)
		}
		if strings.HasPrefix(kind, "plugin.") && (len(rule.fields) != 1 || rule.fields[0] != "version") {
			t.Errorf("%s keeps %v", kind, rule.fields)
		}
		for _, f := range rule.fields {
			switch f {
			case "error", "command", "output", "path", "file", "bytes", "status_detail", "daemon", "label", "tag":
				t.Errorf("%s keeps %s", kind, f)
			}
		}
	}
}
