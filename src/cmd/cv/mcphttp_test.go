package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// useFreeMCPPort points the HTTP server at a free port, before MCP is on.
func useFreeMCPPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	old := mcpHTTPPort
	mcpHTTPPort = ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	t.Cleanup(func() { mcpHTTPPort = old })
}

type httpReply struct {
	status int
	body   map[string]any
	raw    string
}

func postMCP(t *testing.T, hdr map[string]string, msg any) httpReply {
	t.Helper()
	b, _ := json.Marshal(msg)
	var resp *http.Response
	var err error
	for i := 0; i < 100; i++ {
		req, _ := http.NewRequest("POST", mcpURL(), bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range hdr {
			if k == "Host" {
				req.Host = v
			} else {
				req.Header.Set(k, v)
			}
		}
		if resp, err = http.DefaultClient.Do(req); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var body map[string]any
	json.Unmarshal(raw, &body)
	return httpReply{resp.StatusCode, body, string(raw)}
}

func rpcMsgOf(id int, method string, params any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": params}
}

func TestMCPOverHTTP(t *testing.T) {
	_, fs, toks := mcpSetup(t)
	auth := map[string]string{"Authorization": "Bearer " + toks["Claude"]}

	r := postMCP(t, auth, rpcMsgOf(1, "initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "claude-code"}}))
	if r.status != 200 || r.body["result"].(map[string]any)["serverInfo"] == nil {
		t.Fatalf("initialize: %d %s", r.status, r.raw)
	}
	r = postMCP(t, auth, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if r.status != http.StatusAccepted {
		t.Errorf("notification: %d %s", r.status, r.raw)
	}
	r = postMCP(t, auth, rpcMsgOf(2, "tools/call", map[string]any{"name": "list_vaults", "arguments": map[string]any{}}))
	if !strings.Contains(r.raw, `\"name\":\"dev\"`) {
		t.Fatalf("list_vaults: %s", r.raw)
	}
	// X-API-Key works too.
	r = postMCP(t, map[string]string{"X-API-Key": toks["Claude"]}, rpcMsgOf(3, "tools/call", map[string]any{"name": "whoami", "arguments": map[string]any{}}))
	if !strings.Contains(r.raw, `Claude`) || r.body["result"].(map[string]any)["isError"] == true {
		t.Fatalf("X-API-Key: %s", r.raw)
	}
	// Unlock through HTTP: one Touch ID naming the pairing.
	r = postMCP(t, auth, rpcMsgOf(4, "tools/call", map[string]any{"name": "unlock_vault", "arguments": map[string]any{"vault": "dev", "reason": "run kubectl get pods"}}))
	if !strings.Contains(r.raw, "unlocked") {
		t.Fatalf("unlock: %s", r.raw)
	}
	if got := fs.Last(); got != "unlock vault “dev” for 10 minutes because Claude asked: “run kubectl get pods”" {
		t.Fatalf("prompt %q", got)
	}

	// Refused: no code, a wrong code, a web page, another host, GET.
	for name, hdr := range map[string]map[string]string{
		"no code":    {},
		"wrong code": {"Authorization": "Bearer cvp_" + strings.Repeat("2", 64)},
	} {
		r := postMCP(t, hdr, rpcMsgOf(9, "tools/list", nil))
		if r.status != http.StatusUnauthorized || r.body["result"] != nil || !strings.Contains(r.raw, "not paired") {
			t.Errorf("%s: %d %s", name, r.status, r.raw)
		}
	}
	if r := postMCP(t, map[string]string{"Authorization": auth["Authorization"], "Origin": "https://evil.example"}, rpcMsgOf(9, "tools/list", nil)); r.status != http.StatusForbidden {
		t.Errorf("origin: %d", r.status)
	}
	if r := postMCP(t, map[string]string{"Authorization": auth["Authorization"], "Host": "evil.example"}, rpcMsgOf(9, "tools/list", nil)); r.status != http.StatusForbidden {
		t.Errorf("host: %d", r.status)
	}
	resp, err := http.Get(mcpURL())
	if err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET: %v %v", err, resp)
	}
}

func TestMCPHTTPOnlyWhileOn(t *testing.T) {
	s, _ := start(t)
	useFreeMCPPort(t)
	time.Sleep(300 * time.Millisecond)
	if c, err := net.Dial("tcp", "127.0.0.1:"+itoa(mcpHTTPPort)); err == nil {
		c.Close()
		t.Fatal("HTTP listening while MCP is off")
	}
	s.do(request{Op: "mcp-enable", On: true})
	waitFor(t, func() bool {
		c, err := net.Dial("tcp", "127.0.0.1:"+itoa(mcpHTTPPort))
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	s.do(request{Op: "mcp-enable", On: false})
	waitFor(t, func() bool {
		c, err := net.Dial("tcp", "127.0.0.1:"+itoa(mcpHTTPPort))
		if err == nil {
			c.Close()
		}
		return err != nil
	})
}

func itoa(n int) string { return strconv.Itoa(n) }
