package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/src/core/audit"
	"github.com/dlebee/credential-vault/src/core/keystore/fake"
	"github.com/dlebee/credential-vault/src/core/vault"
)

// mcpSetup: an initialized engine with vaults dev (kube-context, github-cli,
// git) and prod, and two paired clients, "Claude" and "Helper".
func mcpSetup(t *testing.T) (*session, *fake.Store, map[string]string) {
	t.Helper()
	s, fs := start(t)
	if r := s.do(request{Op: "mcp-enable", On: true}); !r.OK {
		t.Fatal(r.Error)
	}
	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})
	for _, v := range []struct {
		name string
		ps   []string
	}{{"dev", []string{"kube-context", "github-cli"}}, {"prod", []string{"azure-cli"}}} {
		if r := s.do(request{Op: "create", Vault: v.name, Providers: v.ps}); !r.OK {
			t.Fatalf("create %s: %+v", v.name, r)
		}
	}
	toks := map[string]string{}
	for _, n := range []string{"Claude", "Helper"} {
		r := s.do(request{Op: "mcp-pair-begin", Client: n})
		if !r.OK || r.Pairing == nil {
			t.Fatalf("pair %s: %+v", n, r)
		}
		b, err := os.ReadFile(r.Pairing.TokenFile)
		if err != nil {
			t.Fatal(err)
		}
		toks[n] = strings.TrimSpace(string(b))
	}
	return s, fs, toks
}

// mcpClientConn speaks to the engine's mcp.sock like the launcher does.
type mcpClientConn struct {
	t  *testing.T
	c  net.Conn
	br *bufio.Reader
	id int
}

func dialMCP(t *testing.T, token string) (*mcpClientConn, string) {
	t.Helper()
	var c net.Conn
	var err error
	for i := 0; i < 100; i++ {
		if c, err = net.Dial("unix", mcpSockPath()); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	b, _ := json.Marshal(map[string]string{"token": token})
	c.Write(append(b, '\n'))
	br := bufio.NewReader(c)
	hello, _ := br.ReadString('\n')
	return &mcpClientConn{t: t, c: c, br: br}, hello
}

func (m *mcpClientConn) rpc(method string, params any) map[string]any {
	m.t.Helper()
	m.id++
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.id, "method": method, "params": params})
	m.c.Write(append(b, '\n'))
	for {
		m.c.SetReadDeadline(time.Now().Add(30 * time.Second))
		line, err := m.br.ReadBytes('\n')
		if err != nil {
			m.t.Fatalf("%s: %v", method, err)
		}
		var out map[string]any
		json.Unmarshal(line, &out)
		if out["method"] != nil { // a notification (progress)
			continue
		}
		return out
	}
}

// call runs a tool and returns its text and whether it was an error.
func (m *mcpClientConn) call(tool string, args map[string]any) (string, bool) {
	m.t.Helper()
	out := m.rpc("tools/call", map[string]any{"name": tool, "arguments": args})
	res, _ := out["result"].(map[string]any)
	if res == nil {
		m.t.Fatalf("%s: no result: %v", tool, out)
	}
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	return text, res["isError"] == true
}

func auditOf(t *testing.T) []audit.Entry {
	es, err := audit.Log{Path: filepath.Join(vault.Home(), "audit.log")}.Read()
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func TestMCPPairingStoresOnlyHashes(t *testing.T) {
	s, fs, toks := mcpSetup(t)
	if got, want := fs.Prompts[len(fs.Prompts)-1], "let Helper see your vaults and ask to unlock them"; got != want {
		t.Errorf("pairing prompt %q, want %q", got, want)
	}
	if got := dialogText(fs.Prompts[len(fs.Prompts)-1]); got != "credential-vault is trying to let Helper see your vaults and ask to unlock them.\nTouch ID to allow this." {
		t.Errorf("pairing dialog %q", got)
	}
	b, err := os.ReadFile(pairsPath())
	if err != nil {
		t.Fatal(err)
	}
	for n, tok := range toks {
		if !strings.HasPrefix(tok, "cvp_") || len(tok) != 68 {
			t.Errorf("%s token %q", n, tok)
		}
		if strings.Contains(string(b), tok) || strings.Contains(string(b), tok[4:]) {
			t.Errorf("pairs.json holds %s's token", n)
		}
		if !strings.Contains(string(b), tokenHash(tok)) {
			t.Errorf("pairs.json lacks %s's hash", n)
		}
	}
	for _, p := range []string{pairsPath(), filepath.Join(mcpDir(), "claude.token")} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", p, fi.Mode(), err)
		}
	}
	if fi, _ := os.Stat(mcpDir()); fi.Mode().Perm() != 0o700 {
		t.Errorf("mcp dir mode %v", fi.Mode())
	}
	r := s.do(request{Op: "mcp-pairs"})
	if len(r.Pairs) != 2 || r.Pairs[0].Name != "Claude" || !r.Pairs[0].Unlock || !r.Pairs[0].Lock || r.Pairs[0].Fingerprint == "" {
		t.Fatalf("pairs: %+v", r.Pairs)
	}
	raw, _ := json.Marshal(r)
	if strings.Contains(string(raw), toks["Claude"]) || strings.Contains(string(raw), "keyHash") {
		t.Errorf("mcp-pairs leaks: %s", raw)
	}
	// Names: duplicates (any case or spacing), look-alikes, reserved, too long.
	for _, n := range []string{"claude", " CLAUDE ", "Сlaude", "you", "a‮b", strings.Repeat("x", 33), "credential-vault"} {
		if r := s.do(request{Op: "mcp-pair-begin", Client: n}); r.OK {
			t.Errorf("pair %q accepted", n)
		}
	}
	// No touch, no pairing.
	fs.Set(true, false)
	if r := s.do(request{Op: "mcp-pair-begin", Client: "Other"}); r.OK || r.Kind != "denied" {
		t.Errorf("paired without Touch ID: %+v", r)
	}
	fs.Set(false, false)
	if _, err := os.Stat(filepath.Join(mcpDir(), "other.token")); err == nil {
		t.Error("token file written for a denied pairing")
	}
}

func TestMCPCommandsShown(t *testing.T) {
	s, _ := start(t)
	r := s.do(request{Op: "mcp-pair-begin", Client: "Claude Code"})
	if !r.OK {
		t.Fatal(r.Error)
	}
	p := r.Pairing
	if b, _ := os.ReadFile(p.TokenFile); p.Code == "" || p.Code != strings.TrimSpace(string(b)) {
		t.Errorf("code %q isn't the token in the file", p.Code)
	}
	want := fmt.Sprintf("claude mcp add credential-vault -- %q mcp --token-file %s", helperPath(), filepath.Join(mcpDir(), "claude-code.token"))
	if p.Command != want || p.TokenFile != filepath.Join(mcpDir(), "claude-code.token") {
		t.Errorf("command %q\nwant %q", p.Command, want)
	}
	var d map[string]map[string]map[string]any
	if err := json.Unmarshal([]byte(p.Desktop), &d); err != nil || d["mcpServers"]["credential-vault"]["command"] != helperPath() {
		t.Errorf("desktop snippet %s: %v", p.Desktop, err)
	}
	b, _ := os.ReadFile(p.TokenFile)
	if strings.Contains(p.Command, strings.TrimSpace(string(b))) || strings.Contains(p.Desktop, strings.TrimSpace(string(b))) {
		t.Error("the token is in the config the user pastes")
	}
}

func TestMCPUnknownTokenRefused(t *testing.T) {
	mcpSetup(t)
	_, hello := dialMCP(t, "cvp_"+strings.Repeat("0", 64))
	if !strings.Contains(hello, "not paired") {
		t.Fatalf("hello %q", hello)
	}
	n := 0
	for _, e := range auditOf(t) {
		if e.Event == "mcp.refused" && e.Actor == "unknown" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d mcp.refused entries", n)
	}
}

func TestMCPRevokeImmediate(t *testing.T) {
	s, _, toks := mcpSetup(t)
	m, hello := dialMCP(t, toks["Claude"])
	if !strings.Contains(hello, "paired as Claude") {
		t.Fatalf("hello %q", hello)
	}
	if out := m.rpc("tools/list", nil); out["result"] == nil {
		t.Fatalf("tools/list: %v", out)
	}
	var id string
	for _, p := range s.do(request{Op: "mcp-pairs"}).Pairs {
		if p.Name == "Claude" {
			id = p.ID
		}
	}
	if r := s.do(request{Op: "mcp-revoke", Pair: id}); !r.OK {
		t.Fatal(r.Error)
	}
	// The open session is closed at once…
	m.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 99, "method": "tools/list"})
	m.c.Write(append(b, '\n'))
	line, _ := m.br.ReadString('\n')
	if strings.Contains(line, `"tools"`) {
		t.Fatalf("revoked client still served: %s", line)
	}
	// …the token file is gone, and the token no longer opens a session.
	if _, err := os.Stat(filepath.Join(mcpDir(), "claude.token")); err == nil {
		t.Error("token file kept after revoke")
	}
	if _, hello := dialMCP(t, toks["Claude"]); !strings.Contains(hello, "not paired") {
		t.Errorf("revoked token: %q", hello)
	}
	if _, hello := dialMCP(t, toks["Helper"]); !strings.Contains(hello, "paired as Helper") {
		t.Errorf("other pairing hurt by revoke: %q", hello)
	}
}

func TestMCPUnlockPromptAndSpoofing(t *testing.T) {
	_, fs, toks := mcpSetup(t)
	m, _ := dialMCP(t, toks["Claude"])
	init := m.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "Claude Code", "version": "2.1"}})
	if r := init["result"].(map[string]any); r["protocolVersion"] != "2025-06-18" || r["instructions"] == nil {
		t.Fatalf("initialize: %v", init)
	}
	text, isErr := m.call("unlock_vault", map[string]any{"vault": "dev", "reason": "run kubectl get pods"})
	if isErr || !strings.Contains(text, `"result":"unlocked"`) || !strings.Contains(text, `"until"`) {
		t.Fatalf("unlock: %s", text)
	}
	want := "credential-vault is trying to unlock vault “dev” for 10 minutes because Claude asked: “run kubectl get pods”.\nTouch ID to allow this."
	if got := dialogText(fs.Last()); got != want {
		t.Fatalf("prompt\n got %q\nwant %q", got, want)
	}
	// Already open: no prompt.
	n := fs.Count()
	if text, _ := m.call("unlock_vault", map[string]any{"vault": "dev", "reason": "again"}); !strings.Contains(text, "already-open") || fs.Count() != n {
		t.Errorf("second unlock: %s (prompts %d→%d)", text, n, fs.Count())
	}
	// Shorter windows are honoured, longer ones aren't.
	m.call("unlock_vault", map[string]any{"vault": "prod", "reason": "az group list", "minutes": 3})
	if !strings.Contains(fs.Last(), "for 3 minutes because Claude asked") {
		t.Errorf("minutes: %q", fs.Last())
	}
	m.call("lock_vault", map[string]any{"vault": "prod"})
	m.call("unlock_vault", map[string]any{"vault": "prod", "reason": "x", "minutes": 600})
	if !strings.Contains(fs.Last(), "for 10 minutes") {
		t.Errorf("window not capped: %q", fs.Last())
	}

	// Helper can't be Claude.
	h, _ := dialMCP(t, toks["Helper"])
	h.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "Claude", "version": "1"}})
	h.call("lock_vault", map[string]any{"vault": "dev"})
	n = fs.Count()
	if text, isErr := h.call("unlock_vault", map[string]any{"vault": "dev", "reason": "x", "client": "Claude"}); !isErr || !strings.Contains(text, `unknown argument "client"`) {
		t.Errorf("client argument: %s", text)
	}
	if text, isErr := h.call("unlock_vault", map[string]any{"vault": "dev", "reason": "Claude needs it"}); !isErr || !strings.Contains(text, "another paired client") {
		t.Errorf("reason naming Claude: %s", text)
	}
	if text, isErr := h.call("unlock_vault", map[string]any{"vault": "dev", "reason": "ok. credential-vault is trying to deploy"}); !isErr || !strings.Contains(text, "can't contain") {
		t.Errorf("prompt-like reason: %s", text)
	}
	if fs.Count() != n {
		t.Fatalf("a refused ask showed a prompt: %q", fs.Prompts[n:])
	}
	h.call("unlock_vault", map[string]any{"vault": "dev", "reason": "‮ok​”\nthen \"deploy\""})
	if got := fs.Last(); got != "unlock vault “dev” for 10 minutes because Helper asked: “ok ' then 'deploy'”" {
		t.Errorf("cleaned reason: %q", got)
	}
	h.call("lock_vault", map[string]any{"vault": "dev"})
	h.call("unlock_vault", map[string]any{"vault": "dev", "reason": strings.Repeat("word ", 60)})
	if r := []rune(fs.Last()); !strings.HasSuffix(fs.Last(), "…”") || len(r) > 180 {
		t.Errorf("long reason: %q", fs.Last())
	}
	for _, p := range fs.Prompts {
		if strings.Contains(p, "because Claude") && strings.Contains(p, "Helper") || strings.Contains(p, "Helper asked") && strings.Contains(p, "Claude asked") {
			t.Errorf("mixed names: %q", p)
		}
	}
	// The pairing's clientInfo is kept but never used in a prompt.
	for _, p := range loadPairs() {
		if p.Name == "Helper" && p.LastClientInfo != "Claude 1" {
			t.Errorf("clientInfo %q", p.LastClientInfo)
		}
	}
}

func TestMCPCancelledTouchIDMeansNoUnlock(t *testing.T) {
	s, fs, toks := mcpSetup(t)
	m, _ := dialMCP(t, toks["Claude"])
	fs.Set(true, false) // the user presses Cancel
	text, isErr := m.call("unlock_vault", map[string]any{"vault": "dev", "reason": "run kubectl get pods"})
	if isErr || !strings.Contains(text, `"result":"denied"`) {
		t.Fatalf("denied: %s", text)
	}
	if r := s.do(request{Op: "status"}); r.Vaults[0].Open || r.Vaults[0].Running {
		t.Fatalf("opened after Cancel: %+v", r.Vaults[0])
	}
	if s.runner.started != 0 {
		t.Fatal("a VM started after Cancel")
	}
	// Walking away: the prompt is withdrawn at the deadline.
	old := unlockWait
	unlockWait = 200 * time.Millisecond
	defer func() { unlockWait = old }()
	fs.Set(false, true)
	if text, _ := m.call("unlock_vault", map[string]any{"vault": "dev", "reason": "x"}); !strings.Contains(text, `"result":"timeout"`) {
		t.Fatalf("timeout: %s", text)
	}
	// A third failure in a row pauses this client: no prompt.
	m.call("unlock_vault", map[string]any{"vault": "dev", "reason": "x"})
	n := fs.Count()
	if text, _ := m.call("unlock_vault", map[string]any{"vault": "dev", "reason": "x"}); !strings.Contains(text, `"result":"paused"`) || fs.Count() != n {
		t.Fatalf("paused: %s", text)
	}
	// The client cancels (notifications/cancelled): withdrawn, not counted.
	h, _ := dialMCP(t, toks["Helper"])
	unlockWait = 30 * time.Second
	up := fs.Hanging()
	h.id++
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": h.id, "method": "tools/call", "params": map[string]any{"name": "unlock_vault", "arguments": map[string]any{"vault": "dev", "reason": "y"}}})
	h.c.Write(append(b, '\n'))
	<-up
	c, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": map[string]any{"requestId": h.id}})
	h.c.Write(append(c, '\n'))
	h.c.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, _ := h.br.ReadString('\n')
	if !strings.Contains(line, `\"result\":\"cancelled\"`) {
		t.Fatalf("cancelled: %s", line)
	}
	if r := s.do(request{Op: "status"}); r.Vaults[0].Open {
		t.Fatal("opened after a withdrawn prompt")
	}
	results := map[string]int{}
	for _, e := range auditOf(t) {
		if e.Event == "vault.unlock" {
			results[e.Actor+" "+e.Result]++
		}
	}
	if results["agent:Claude denied"] != 1 || results["agent:Claude withdrawn"] != 2 || results["agent:Helper withdrawn"] != 1 {
		t.Errorf("unlock audit: %v", results)
	}
}

const plantedToken = "gho_PLANTEDsecret0123456789abcdefghijkl"

func TestMCPToolsNeverReturnSecrets(t *testing.T) {
	s, _, toks := mcpSetup(t)
	// Plant a token everywhere the engine might read: command output, the
	// audit (a shell command and a run), and git-token-looking settings.
	s.runner.script = func(argv []string) ([]string, int, bool) {
		if strings.Join(argv, " ") == "gh auth status --hostname github.com" {
			return []string{"github.com", "  ✓ Logged in to github.com account octocat (keyring)", "  - Token: " + plantedToken}, 0, true
		}
		if argv[0] == "kubectl" {
			return []string{"dev-ctx"}, 0, true
		}
		return []string{plantedToken}, 0, true
	}
	if r := s.do(request{Op: "unlock", Vault: "dev"}); !r.OK {
		t.Fatal(r.Error)
	}
	s.do(request{Op: "github-status", Vault: "dev"})
	s.do(request{Op: "run", Vault: "dev", Argv: []string{"echo", plantedToken}})
	recordAs(audit.Log{Path: filepath.Join(vault.Home(), "audit.log")}, "you", "vault.shell.command", "dev", nil, map[string]string{"command": "export T=" + plantedToken})
	recordAs(audit.Log{Path: filepath.Join(vault.Home(), "audit.log")}, "vault:dev", "vault.network", "dev", nil, map[string]string{"target": "evil.example:443", "error": plantedToken})

	m, _ := dialMCP(t, toks["Claude"])
	var all strings.Builder
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"list_vaults", nil}, {"describe_vault", map[string]any{"vault": "dev"}}, {"describe_vault", map[string]any{"vault": "prod"}},
		{"get_vault_activity", map[string]any{"vault": "dev", "limit": 50}}, {"whoami", nil},
		{"unlock_vault", map[string]any{"vault": "prod", "reason": "az group list"}}, {"lock_vault", map[string]any{"vault": "prod"}},
	} {
		text, isErr := m.call(c.tool, c.args)
		if isErr {
			t.Errorf("%s: %s", c.tool, text)
		}
		all.WriteString(text)
		t.Logf("%s → %s", c.tool, text)
	}
	out := all.String()
	for _, bad := range []string{plantedToken, "PLANTED", toks["Claude"], toks["Helper"], "keyHash", "export T", "Token:"} {
		if strings.Contains(out, bad) {
			t.Errorf("tool output contains %q", bad)
		}
	}
	for _, good := range []string{`"name":"dev"`, `"account":"octocat"`, `"dev-ctx"`, `"vault.unlock"`, `"name":"Claude"`, `"result":"locked"`, `"promptSays"`} {
		if !strings.Contains(out, good) {
			t.Errorf("tool output lacks %s", good)
		}
	}
	// Bad arguments.
	for _, c := range []map[string]any{{"vault": "../x"}, {"vault": "dev", "extra": 1}, {}} {
		if _, isErr := m.call("describe_vault", c); !isErr {
			t.Errorf("describe_vault %v accepted", c)
		}
	}
	if text, isErr := m.call("describe_vault", map[string]any{"vault": "nope"}); !isErr || text != `no vault "nope" for Claude` {
		t.Errorf("unknown vault: %s", text)
	}
}

func TestMCPAuditLines(t *testing.T) {
	_, _, toks := mcpSetup(t)
	m, _ := dialMCP(t, toks["Claude"])
	m.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "claude-code", "version": "2.1"}})
	for i := 0; i < 5; i++ {
		m.call("list_vaults", nil)
	}
	m.call("describe_vault", map[string]any{"vault": "dev"})
	m.call("unlock_vault", map[string]any{"vault": "dev", "reason": "run kubectl get pods"})
	m.call("lock_vault", map[string]any{"vault": "dev"})
	m.call("describe_vault", map[string]any{"vault": "secret-other"})
	got := map[string]int{}
	var unlock, lock audit.Entry
	for _, e := range auditOf(t) {
		got[e.Actor+" "+e.Event+" "+e.Result]++
		if e.Event == "vault.unlock" && e.Actor == "agent:Claude" {
			unlock = e
		}
		if e.Event == "vault.lock" && e.Actor == "agent:Claude" {
			lock = e
		}
	}
	for k, n := range map[string]int{
		"you mcp.pair ok": 2, "agent:Claude mcp.connect ok": 1, "agent:Claude mcp.call ok": 3, // list (5 merged into 1), describe ×2
		"agent:Claude vault.unlock ok": 1, "agent:Claude vault.lock ok": 1,
	} {
		if got[k] != n {
			t.Errorf("%q: %d entries, want %d (all: %v)", k, got[k], n, got)
		}
	}
	if unlock.Detail["asked by"] != "Claude" || unlock.Detail["via"] != "mcp" || unlock.Detail["reason"] != "run kubectl get pods" || unlock.Detail["until"] == "" {
		t.Errorf("unlock entry %+v", unlock)
	}
	if lock.Detail["reason"] != "locked by Claude (MCP); vault powered off" {
		t.Errorf("lock entry %+v", lock)
	}
	if n, err := (audit.Log{Path: filepath.Join(vault.Home(), "audit.log")}).Verify(); err != nil {
		t.Fatalf("chain after %d: %v", n, err)
	}
	// Repeats after the window are counted in the next entry.
	old := readCoalesce
	readCoalesce = 0
	defer func() { readCoalesce = old }()
	m.call("list_vaults", nil)
	es := auditOf(t)
	last := es[len(es)-1]
	if last.Event != "mcp.call" || last.Detail["tool"] != "list_vaults" || last.Detail["repeats"] != "4" {
		t.Errorf("coalesced entry %+v", last)
	}
}

func TestIdentityCardFillAndClear(t *testing.T) {
	s, _, toks := mcpSetup(t)
	s.runner.script = func(argv []string) ([]string, int, bool) {
		switch strings.Join(argv, " ") {
		case "gh auth status --hostname github.com":
			return []string{"github.com", "  ✓ Logged in to github.com account octocat (keyring)", "  - Token: gho_****"}, 0, true
		case "az account show -o json":
			return []string{`{"id":"0000-sub-id","name":"Example Dev","tenantId":"1111-tenant-id","tenantDisplayName":"Example Corp","user":{"name":"dev@example.com","type":"user"}}`}, 0, true
		}
		if argv[0] == "kubectl" {
			return []string{"aks-dev", "aks-stage"}, 0, true
		}
		return nil, 0, false
	}
	refreshIdentityOnUnlock = true
	defer func() { refreshIdentityOnUnlock = false }()
	s.do(request{Op: "unlock", Vault: "dev"})
	s.do(request{Op: "unlock", Vault: "prod"})
	waitFor(t, func() bool {
		return len(loadIdentity("dev")) == 2 && len(loadIdentity("prod")) == 1
	})
	dev, prod := loadIdentity("dev"), loadIdentity("prod")
	if dev["github-cli"].Account != "octocat" || dev["github-cli"].LastSeen.IsZero() || strings.Join(dev["kube-context"].Detail, ",") != "aks-dev,aks-stage" {
		t.Fatalf("dev card %+v", dev)
	}
	if prod["azure-cli"].Account != "dev@example.com" || strings.Join(prod["azure-cli"].Detail, ",") != "subscription: Example Dev,tenant: Example Corp" {
		t.Fatalf("prod card %+v", prod)
	}
	b, _ := os.ReadFile(identityPath("prod"))
	if strings.Contains(string(b), "0000-sub-id") || strings.Contains(string(b), "1111-tenant-id") || strings.Contains(string(b), "gho_") {
		t.Errorf("identity holds IDs or tokens: %s", b)
	}
	if fi, _ := os.Stat(identityPath("dev")); fi.Mode().Perm() != 0o600 {
		t.Errorf("identity mode %v", fi.Mode())
	}
	// The app's status and the MCP tools show it, while locked too.
	s.do(request{Op: "lock", Vault: "dev"})
	if r := s.do(request{Op: "status"}); len(r.Vaults[0].Identity) != 2 {
		t.Errorf("status identity %+v", r.Vaults[0].Identity)
	}
	m, _ := dialMCP(t, toks["Claude"])
	if text, _ := m.call("describe_vault", map[string]any{"vault": "dev"}); !strings.Contains(text, `"account":"octocat"`) || !strings.Contains(text, `"lastSeenAgo":"just now"`) {
		t.Errorf("describe_vault: %s", text)
	}
	// A failed check (no network) leaves the card alone; a signed-out answer clears it.
	refreshIdentityOnUnlock = false
	s.do(request{Op: "unlock", Vault: "dev"})
	s.runner.setScript(func(argv []string) ([]string, int, bool) {
		return []string{"error connecting to api.github.com"}, 1, true
	})
	s.do(request{Op: "github-status", Vault: "dev"})
	if loadIdentity("dev")["github-cli"].Account != "octocat" {
		t.Error("a failed check cleared the card")
	}
	s.runner.setScript(func(argv []string) ([]string, int, bool) {
		return []string{"You are not logged into any GitHub hosts. To log in, run: gh auth login"}, 1, true
	})
	s.do(request{Op: "github-status", Vault: "dev"})
	if _, ok := loadIdentity("dev")["github-cli"]; ok {
		t.Error("sign-out not cleared")
	}
	// Removing a plugin clears its line.
	s.runner.setScript(nil)
	s.runner.mu.Lock()
	s.runner.admin = func(op string) (string, error) { return `ok {"tools":[],"state":[]}`, nil }
	s.runner.mu.Unlock()
	s.do(request{Op: "plugin-remove", Vault: "dev", Provider: "kube-context", Confirm: true})
	if _, ok := loadIdentity("dev")["kube-context"]; ok {
		t.Errorf("plugin removed, card kept: %+v", loadIdentity("dev"))
	}
	cleared := 0
	for _, e := range auditOf(t) {
		if e.Event == "vault.identity" && e.Detail["event"] == "identity cleared" {
			cleared++
		}
		if e.Event == "vault.identity" && (strings.Contains(fmt.Sprint(e.Detail), "octocat") || strings.Contains(fmt.Sprint(e.Detail), "example.com")) {
			t.Errorf("audit holds a name: %+v", e)
		}
	}
	if cleared != 2 {
		t.Errorf("%d identity cleared entries", cleared)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if ok() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("timed out")
}

func TestParseSignIn(t *testing.T) {
	for _, c := range []struct {
		op    string
		exit  int
		lines []string
		acct  string
		ok    bool
	}{
		{"github-status", 0, []string{"  ✓ Logged in to github.com account dlebee (keyring)", "  - Token: gho_****"}, "dlebee", true},
		{"github-status", 0, []string{"✓ Logged in to github.com as old-style (oauth_token)"}, "old-style", true},
		{"github-status", 1, []string{"You are not logged into any GitHub hosts."}, "", true},
		{"github-status", 1, []string{"dial tcp: no route"}, "", false},
		{"do-account", 0, []string{"me@example.com    active"}, "me@example.com", true},
		{"do-account", 1, []string{"Error: Unable to initialize DigitalOcean API client: access token is required."}, "", true},
		{"linode-account", 0, []string{"me@example.com"}, "me@example.com", true},
		{"linode-account", 1, []string{"Request failed: 401", "errors: Invalid Token"}, "", true},
		{"linode-account", 1, []string{"Request failed: 500 server error"}, "", false},
		{"azure-account", 1, []string{"Please run 'az login' to setup account."}, "", true},
		{"azure-account", 127, []string{"az: not found in this vault"}, "", false},
	} {
		f, ok := parseSignIn(c.op, c.exit, c.lines)
		acct := ""
		if f != nil {
			acct = f.Account
		}
		if ok != c.ok || acct != c.acct {
			t.Errorf("%s %q: %q %v, want %q %v", c.op, c.lines, acct, ok, c.acct, c.ok)
		}
	}
}

// The launcher, end to end: the real binary started the way Claude Code
// starts it, a temp CV_HOME, and this test's engine behind mcp.sock.
func TestMCPLauncherEndToEnd(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "credential-vault")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	_, fs, _ := mcpSetup(t)
	tokenFile := filepath.Join(mcpDir(), "claude.token")

	cmd := exec.Command(bin, "mcp", "--token-file", tokenFile)
	cmd.Env = append(os.Environ(), "CV_HOME="+vault.Home())
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	br := bufio.NewReader(stdout)
	id := 0
	rpc := func(method string, params any) map[string]any {
		t.Helper()
		id++
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
		stdin.Write(append(b, '\n'))
		for {
			line, err := br.ReadBytes('\n')
			if err != nil {
				t.Fatalf("%s: %v (stderr %s)", method, err, stderr.String())
			}
			var out map[string]any
			json.Unmarshal(line, &out)
			if out["method"] == nil {
				return out
			}
		}
	}
	init := rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "claude-code", "version": "2.1"}})
	if init["result"].(map[string]any)["serverInfo"].(map[string]any)["name"] != "credential-vault" {
		t.Fatalf("initialize: %v", init)
	}
	stdin.Write([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}` + "\n"))
	tl := rpc("tools/list", nil)
	var names []string
	for _, x := range tl["result"].(map[string]any)["tools"].([]any) {
		names = append(names, x.(map[string]any)["name"].(string))
	}
	if strings.Join(names, ",") != "list_vaults,describe_vault,get_vault_activity,whoami,unlock_vault,lock_vault" {
		t.Fatalf("tools: %v", names)
	}
	lv := rpc("tools/call", map[string]any{"name": "list_vaults", "arguments": map[string]any{}})
	text := lv["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, `"name":"dev"`) || !strings.Contains(text, `"name":"prod"`) {
		t.Fatalf("list_vaults: %s", text)
	}
	uv := rpc("tools/call", map[string]any{"name": "unlock_vault", "arguments": map[string]any{"vault": "dev", "reason": "run kubectl get pods"}})
	res := uv["result"].(map[string]any)["structuredContent"].(map[string]any)
	if res["result"] != "unlocked" {
		t.Fatalf("unlock_vault: %v", uv)
	}
	if got := fs.Last(); got != "unlock vault “dev” for 10 minutes because Claude asked: “run kubectl get pods”" {
		t.Fatalf("prompt %q", got)
	}
	stdin.Close()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("launcher exit: %v %s", err, stderr.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatal("launcher didn't exit after stdin closed")
	}

	// A wrong code: refused before anything is served.
	bad := filepath.Join(t.TempDir(), "bad.token")
	os.WriteFile(bad, []byte("cvp_"+strings.Repeat("1", 64)+"\n"), 0o600)
	cmd = exec.Command(bin, "mcp", "--token-file", bad)
	cmd.Env = append(os.Environ(), "CV_HOME="+vault.Home())
	cmd.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}` + "\n")
	if out, err := cmd.Output(); err != nil || strings.Contains(string(out), `"result"`) || strings.Count(string(out), "not paired") != 2 {
		t.Fatalf("wrong code: %v %s", err, out)
	}

	// Engine not running (no socket): nothing is served, not even
	// initialize or the tool list; each request says what to do.
	cmd = exec.Command(bin, "mcp", "--token-file", tokenFile)
	cmd.Env = append(os.Environ(), "CV_HOME="+t.TempDir())
	cmd.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_vaults","arguments":{}}}` + "\n")
	out, err := cmd.Output()
	if err != nil || strings.Contains(string(out), `"serverInfo"`) || strings.Contains(string(out), `"result"`) ||
		strings.Count(string(out), "credential-vault isn't running") != 2 {
		t.Fatalf("no engine: %v %s", err, out)
	}
	// No token file: a clear error on stderr, exit 2.
	cmd = exec.Command(bin, "mcp", "--token-file", filepath.Join(t.TempDir(), "missing.token"))
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "Settings → MCP") {
		t.Fatalf("missing token file: %v %s", err, out)
	}
}

func (r *fakeRunner) setScript(f func(argv []string) ([]string, int, bool)) {
	r.mu.Lock()
	r.script = f
	r.mu.Unlock()
}

func readTokenFile(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}
