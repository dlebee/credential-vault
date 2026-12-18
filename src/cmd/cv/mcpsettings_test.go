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
	if !r.OK || r.MCPOn {
		t.Fatalf("mcp-pairs: %+v", r)
	}
	pr := s.do(request{Op: "mcp-pair-begin", Client: "Claude"})
	if !pr.OK {
		t.Fatal(pr.Error)
	}
	time.Sleep(300 * time.Millisecond)
	if _, err := os.Stat(mcpSockPath()); err == nil {
		t.Fatal("mcp.sock exists while MCP is off")
	}
	useFreeMCPPort(t)
	s.do(request{Op: "mcp-enable", On: true})
	m, hello := dialMCP(t, pr.Pairing.Code)
	if !strings.Contains(hello, "paired as Claude") {
		t.Fatalf("hello %q", hello)
	}
	if r := s.do(request{Op: "mcp-pairs"}); !r.MCPOn {
		t.Error("not on")
	}
	s.do(request{Op: "mcp-enable", On: false})
	waitFor(t, func() bool { _, err := os.Stat(mcpSockPath()); return err != nil })
	m.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := m.br.ReadBytes('\n'); err == nil {
		t.Error("session still open after MCP was turned off")
	}
	var seen []string
	for _, e := range auditOf(t) {
		if strings.HasPrefix(e.Event, "mcp.o") {
			seen = append(seen, e.Event)
		}
	}
	if strings.Join(seen, ",") != "mcp.on,mcp.off" {
		t.Errorf("audit: %v", seen)
	}
}

func TestMCPNeedsAPairing(t *testing.T) {
	mcpSetup(t)
	_, hello := dialMCP(t, "")
	if !strings.Contains(hello, "not paired") || !strings.Contains(hello, "Settings → MCP") {
		t.Fatalf("no token: %q", hello)
	}
}

func TestMCPPairingSwitchedOff(t *testing.T) {
	s, _, toks := mcpSetup(t)
	m, _ := dialMCP(t, toks["Claude"])
	m.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18"})
	var id string
	for _, p := range s.do(request{Op: "mcp-pairs"}).Pairs {
		if p.Name == "Claude" {
			id = p.ID
		}
	}
	if r := s.do(request{Op: "mcp-client", Pair: id, On: false}); !r.OK {
		t.Fatal(r.Error)
	}
	m.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := m.br.ReadBytes('\n'); err == nil {
		t.Error("session still open after the pairing was switched off")
	}
	if _, hello := dialMCP(t, toks["Claude"]); !strings.Contains(hello, "turned off") {
		t.Errorf("switched-off pairing connected: %q", hello)
	}
	s.do(request{Op: "mcp-client", Pair: id, On: true})
	m2, hello := dialMCP(t, toks["Claude"])
	if !strings.Contains(hello, "paired as Claude") {
		t.Fatalf("switched back on: %q", hello)
	}
	m2.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18"})
	if _, isErr := m2.call("whoami", map[string]any{}); isErr {
		t.Error("switched back on, still refused")
	}
}
