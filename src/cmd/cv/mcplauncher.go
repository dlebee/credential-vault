package main

// `credential-vault mcp`: the MCP server an MCP client (Claude Code, Claude
// Desktop) starts over stdio. It holds nothing and decides nothing: it
// reads its token from a file, sends it in one hello line to the engine's
// ~/.cv/run/mcp.sock, then relays JSON-RPC lines both ways. When the app
// isn't running (or the token isn't paired) it still answers initialize
// and tools/list, and every tool call says what to do, so the client shows
// a reason instead of a dead server. It reconnects on the next message.
//
//	credential-vault mcp --token-file ~/.cv/mcp/claude-code.token
//	CV_MCP_TOKEN=cvp_… credential-vault mcp        (apps that take a key)

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

const launcherUsage = "usage: credential-vault mcp --token-file <path>  (or CV_MCP_TOKEN_FILE / CV_MCP_TOKEN)"

func readToken(args []string) (string, error) {
	file := os.Getenv("CV_MCP_TOKEN_FILE")
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--token-file" || a == "-token-file":
			if i+1 >= len(args) {
				return "", errors.New(launcherUsage)
			}
			file = args[i+1]
			i++
		case strings.HasPrefix(a, "--token-file="):
			file = strings.TrimPrefix(a, "--token-file=")
		default:
			return "", fmt.Errorf("unknown argument %q\n%s", a, launcherUsage)
		}
	}
	if file != "" {
		if strings.HasPrefix(file, "~/") {
			h, _ := os.UserHomeDir()
			file = h + file[1:]
		}
		b, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("can't read the token file: %v (add the pairing again in credential-vault → Settings → MCP)", err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	if t := strings.TrimSpace(os.Getenv("CV_MCP_TOKEN")); t != "" {
		return t, nil
	}
	return "", errors.New(launcherUsage + "\nadd a pairing in credential-vault → Settings → MCP; it shows the command to use")
}

type mcpLauncher struct {
	sock, token string
	out         io.Writer
	outMu       sync.Mutex
	mu          sync.Mutex
	conn        net.Conn
	done        chan struct{} // closed when conn's reader ends
}

func (l *mcpLauncher) writeOut(b []byte) {
	l.outMu.Lock()
	l.out.Write(append(b, '\n'))
	l.outMu.Unlock()
}

// connect dials the engine and says hello. It returns the connection, or
// why the engine can't be used.
func (l *mcpLauncher) connect() (net.Conn, error) {
	c, err := net.DialTimeout("unix", l.sock, 2*time.Second)
	if err != nil {
		if _, e := os.Stat(socketPath()); e == nil {
			return nil, errors.New("MCP is turned off: turn it on in credential-vault → Settings → MCP, then try again")
		}
		return nil, errors.New("credential-vault isn't running: open the credential-vault app, then try again")
	}
	b, _ := json.Marshal(map[string]string{"token": l.token})
	c.Write(append(b, '\n'))
	br := bufio.NewReaderSize(c, 1<<20)
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	status, err := br.ReadBytes('\n')
	c.SetReadDeadline(time.Time{})
	if err != nil {
		c.Close()
		return nil, errors.New("credential-vault didn't answer: open the app, then try again")
	}
	var st map[string]string
	json.Unmarshal(status, &st)
	if st["error"] != "" || st["ok"] == "" {
		c.Close()
		msg := st["error"]
		if msg == "" {
			msg = "credential-vault refused this app"
		}
		return nil, errors.New(msg)
	}
	done := make(chan struct{})
	l.done = done
	go func() {
		defer close(done)
		for {
			line, err := br.ReadBytes('\n')
			if len(line) > 0 {
				l.writeOut(append([]byte(nil), line[:len(line)-1]...))
			}
			if err != nil {
				break
			}
		}
		l.mu.Lock()
		if l.conn == c {
			l.conn = nil
		}
		l.mu.Unlock()
		c.Close()
	}()
	return c, nil
}

// local answers a message without the engine: why stands for every tool.
func (l *mcpLauncher) local(line []byte, why string) {
	var m rpcMsg
	if json.Unmarshal(line, &m) != nil {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error"}})
		l.writeOut(b)
		return
	}
	if len(m.ID) == 0 {
		return // a notification
	}
	out := map[string]any{"jsonrpc": "2.0", "id": m.ID}
	switch m.Method {
	case "initialize":
		var ip struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		json.Unmarshal(m.Params, &ip)
		out["result"] = initializeResult(ip.ProtocolVersion)
	case "ping":
		out["result"] = map[string]any{}
	case "tools/list":
		out["result"] = map[string]any{"tools": toolsListing()}
	case "tools/call":
		out["result"] = map[string]any{"content": []any{map[string]any{"type": "text", "text": why}}, "isError": true}
	default:
		out["error"] = map[string]any{"code": -32601, "message": "method not found"}
	}
	b, _ := json.Marshal(out)
	l.writeOut(b)
}

func (l *mcpLauncher) send(line []byte) {
	for try := 0; try < 2; try++ {
		l.mu.Lock()
		c := l.conn
		var why error
		if c == nil {
			c, why = l.connect()
			l.conn = c
		}
		l.mu.Unlock()
		if c == nil {
			l.local(line, why.Error())
			return
		}
		if _, err := c.Write(append(line, '\n')); err == nil {
			return
		}
		l.mu.Lock()
		if l.conn == c {
			l.conn = nil
		}
		l.mu.Unlock()
		c.Close()
	}
	l.local(line, "lost the connection to credential-vault; try again")
}

// runLauncher is `credential-vault mcp`. It returns the exit code.
func runLauncher(args []string, in io.Reader, out, errw io.Writer) int {
	tok, err := readToken(args)
	if err != nil {
		fmt.Fprintln(errw, "credential-vault mcp:", err)
		return 2
	}
	l := &mcpLauncher{sock: mcpSockPath(), token: tok, out: out}
	br := bufio.NewReaderSize(in, 1<<20)
	for {
		line, err := br.ReadBytes('\n')
		if t := strings.TrimSpace(string(line)); t != "" {
			l.send([]byte(t))
		}
		if err != nil {
			break
		}
	}
	// stdin ended: tell the engine (which withdraws a waiting prompt) and
	// pass on the answers still coming.
	l.mu.Lock()
	c, done := l.conn, l.done
	l.mu.Unlock()
	if c != nil {
		if uc, ok := c.(*net.UnixConn); ok {
			uc.CloseWrite()
			select {
			case <-done:
			case <-time.After(15 * time.Second):
			}
		}
		c.Close()
	}
	return 0
}
