package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestMCPOffByDefault(t *testing.T) {
	s, _ := start(t)
	r := s.do(request{Op: "mcp-pairs"})
	if !r.OK || r.MCPOn || !strings.HasPrefix(r.Command, "claude mcp add credential-vault -- \"") || !strings.HasSuffix(r.Command, "\" mcp") {
		t.Fatalf("mcp-pairs: %+v", r)
	}
	time.Sleep(300 * time.Millisecond)
	if _, err := os.Stat(mcpSockPath()); err == nil {
		t.Fatal("mcp.sock exists while MCP is off")
	}
	s.do(request{Op: "mcp-enable", On: true})
	m, hello := dialMCP(t, "")
	if !strings.Contains(hello, `"ok"`) {
		t.Fatalf("hello %q", hello)
	}
	m.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "claude-code"}})
	if r := s.do(request{Op: "mcp-pairs"}); !r.MCPOn {
		t.Error("not on")
	}
	s.do(request{Op: "mcp-enable", On: false})
	waitFor(t, func() bool { _, err := os.Stat(mcpSockPath()); return err != nil })
	m.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := m.br.ReadBytes('\n'); err == nil {
		t.Error("session still open after MCP was turned off")
	}
	es := auditOf(t)
	var seen []string
	for _, e := range es {
		if strings.HasPrefix(e.Event, "mcp.o") {
			seen = append(seen, e.Event)
		}
	}
	if strings.Join(seen, ",") != "mcp.on,mcp.off" {
		t.Errorf("audit: %v", seen)
	}
}

func TestMCPClientWithoutToken(t *testing.T) {
	s, fs, _ := mcpSetup(t)
	m, _ := dialMCP(t, "")
	// Nothing before initialize: the engine doesn't know who it is yet.
	if out := m.rpc("tools/list", nil); out["error"] == nil {
		t.Fatalf("tools/list before initialize: %v", out)
	}
	m.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "claude-code", "version": "2.1"}})
	if text, isErr := m.call("whoami", map[string]any{}); isErr || !strings.Contains(text, `"Claude Code"`) {
		t.Fatalf("whoami: %s", text)
	}
	if text, isErr := m.call("unlock_vault", map[string]any{"vault": "dev", "reason": "run kubectl get pods"}); isErr || !strings.Contains(text, "unlocked") {
		t.Fatalf("unlock: %s", text)
	}
	if got := fs.Last(); got != "unlock vault “dev” for 10 minutes because Claude Code asked: “run kubectl get pods”" {
		t.Fatalf("prompt %q", got)
	}
	r := s.do(request{Op: "mcp-pairs"})
	var id string
	for _, p := range r.Pairs {
		if p.Name == "Claude Code" && p.Auto && !p.Off {
			id = p.ID
		}
	}
	if id == "" {
		t.Fatalf("no Claude Code client listed: %+v", r.Pairs)
	}
	// A second connection reuses the record.
	m2, _ := dialMCP(t, "")
	m2.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "claude-code"}})
	if n := len(s.do(request{Op: "mcp-pairs"}).Pairs); n != len(r.Pairs) {
		t.Errorf("records %d → %d", len(r.Pairs), n)
	}
	// Turned off: open sessions close, new ones are refused.
	if r := s.do(request{Op: "mcp-client", Pair: id, On: false}); !r.OK {
		t.Fatal(r.Error)
	}
	m.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := m.br.ReadBytes('\n'); err == nil {
		t.Error("session still open after the client was turned off")
	}
	m3, _ := dialMCP(t, "")
	if out := m3.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "claude-code"}}); out["error"] == nil {
		t.Errorf("turned-off client connected: %v", out)
	}
	s.do(request{Op: "mcp-client", Pair: id, On: true})
	m4, _ := dialMCP(t, "")
	m4.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "claude-code"}})
	if _, isErr := m4.call("whoami", map[string]any{}); isErr {
		t.Error("turned back on, still refused")
	}
}

func TestClientDisplayName(t *testing.T) {
	for in, want := range map[string]string{
		"claude-code":           "Claude Code",
		"claude-ai":             "Claude",
		"Cursor":                "Cursor",
		"my-agent 1.0":          "my-agent 1.0",
		"Touch ID":              "An MCP client",
		"you":                   "An MCP client",
		"Сlaude":                "laude", // the Cyrillic letter is dropped
		"a‮b":                   "ab",
		"":                      "An MCP client",
		strings.Repeat("x", 50): strings.Repeat("x", 32),
	} {
		if got := clientDisplayName(in); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}
