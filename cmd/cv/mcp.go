package main

// `cv mcp --token-file <path>` is what the released Claude Desktop
// extension runs. It reads the pairing token, dials the app socket,
// writes {"op":"mcp","token":"..."}, then copies stdin/stdout to the
// stream. When the app is not running, every request (initialize
// included) gets a JSON-RPC error saying to open Credential Vault.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/core/appsock"
)

const appNotRunning = "Credential Vault is not running: open Credential Vault, then try again"

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
}

func runMCP(args []string, in io.Reader, out, errw io.Writer) int {
	path, err := parseTokenFile(args)
	if err != nil {
		fmt.Fprintln(errw, "cv mcp:", err)
		return 2
	}
	tok, err := readPairingToken(path)
	if err != nil {
		fmt.Fprintln(errw, "cv mcp:", err)
		return 2
	}
	sock, err := mcpSockPath(expandHome(path))
	if err != nil {
		fmt.Fprintln(errw, "cv mcp:", err)
		return 1
	}
	return copyMCP(sock, tok, in, out)
}

func copyMCP(sock, token string, in io.Reader, out io.Writer) int {
	l := &mcpCopy{sock: sock, token: token, out: out}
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
	l.finish()
	return 0
}

type mcpCopy struct {
	sock, token string
	out         io.Writer
	outMu       sync.Mutex
	mu          sync.Mutex
	stream      io.ReadWriteCloser
	done        chan struct{}
}

func (l *mcpCopy) writeOut(b []byte) {
	l.outMu.Lock()
	_, _ = l.out.Write(append(b, '\n'))
	l.outMu.Unlock()
}

func (l *mcpCopy) connect() (io.ReadWriteCloser, error) {
	c, err := appsock.Dial(l.sock)
	if err != nil {
		return nil, errors.New(appNotRunning)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := c.MCP(ctx, l.token)
	if err != nil {
		return nil, errors.New(appNotRunning)
	}
	done := make(chan struct{})
	l.done = done
	go func() {
		defer close(done)
		br := bufio.NewReaderSize(stream, 1<<20)
		for {
			line, err := br.ReadBytes('\n')
			if len(line) > 0 {
				trimmed := line
				if trimmed[len(trimmed)-1] == '\n' {
					trimmed = trimmed[:len(trimmed)-1]
				}
				l.writeOut(append([]byte(nil), trimmed...))
			}
			if err != nil {
				break
			}
		}
		l.mu.Lock()
		if l.stream == stream {
			l.stream = nil
		}
		l.mu.Unlock()
		_ = stream.Close()
	}()
	return stream, nil
}

func (l *mcpCopy) local(line []byte, why string) {
	var m rpcMsg
	if json.Unmarshal(line, &m) != nil {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error"}})
		l.writeOut(b)
		return
	}
	if len(m.ID) == 0 {
		return
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32001, "message": why}})
	l.writeOut(b)
}

func (l *mcpCopy) send(line []byte) {
	for try := 0; try < 2; try++ {
		l.mu.Lock()
		s := l.stream
		var why error
		if s == nil {
			s, why = l.connect()
			l.stream = s
		}
		l.mu.Unlock()
		if s == nil {
			l.local(line, why.Error())
			return
		}
		if _, err := s.Write(append(append([]byte(nil), line...), '\n')); err == nil {
			return
		}
		l.mu.Lock()
		if l.stream == s {
			l.stream = nil
		}
		l.mu.Unlock()
		_ = s.Close()
	}
	l.local(line, "lost the connection to Credential Vault; try again")
}

func (l *mcpCopy) finish() {
	l.mu.Lock()
	s, done := l.stream, l.done
	l.mu.Unlock()
	if s == nil {
		return
	}
	if cw, ok := s.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		if done != nil {
			select {
			case <-done:
			case <-time.After(15 * time.Second):
			}
		}
	}
	_ = s.Close()
}
