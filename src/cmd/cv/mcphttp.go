package main

// The MCP server over HTTP, for apps that take a URL and a header:
//
//	http://127.0.0.1:7412/mcp     Authorization: Bearer <code>   (or X-API-Key: <code>)
//
// Streamable HTTP without sessions or streaming, like k8s-buddy: one
// JSON-RPC request per POST, answered as JSON. It listens on 127.0.0.1
// only, and only while MCP is on. Each request runs through the same code
// as the socket (mcpClient), so the code is checked, and the pairing looked
// up, on every request. A client that hangs up withdraws its Touch ID prompt.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

var mcpHTTPPort = 7412

func mcpURL() string { return fmt.Sprintf("http://127.0.0.1:%d/mcp", mcpHTTPPort) }

// bearer is the code from Authorization (its last word, any scheme) or
// X-API-Key.
func bearer(r *http.Request) string {
	if k := strings.TrimSpace(r.Header.Get("X-API-Key")); k != "" {
		return k
	}
	f := strings.Fields(r.Header.Get("Authorization"))
	if len(f) == 0 {
		return ""
	}
	return f[len(f)-1]
}

func localHost(h string) bool {
	host, port, err := net.SplitHostPort(h)
	return err == nil && port == strconv.Itoa(mcpHTTPPort) && (host == "127.0.0.1" || host == "localhost")
}

func jsonErr(w http.ResponseWriter, status int, id json.RawMessage, code int, msg string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}})
}

func (e *engine) mcpHTTP(w http.ResponseWriter, r *http.Request) {
	// Only this Mac: the Host must be ours (no DNS rebinding) and web
	// pages, which always send an Origin, are refused.
	if !localHost(r.Host) {
		http.Error(w, "wrong host", http.StatusForbidden)
		return
	}
	if o := r.Header.Get("Origin"); o != "" {
		http.Error(w, "web pages can't use this", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "POST JSON-RPC messages here", http.StatusMethodNotAllowed)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		jsonErr(w, http.StatusBadRequest, nil, -32700, "can't read the request")
		return
	}
	var m rpcMsg
	if json.Unmarshal(body, &m) != nil || m.JSONRPC != "2.0" {
		jsonErr(w, http.StatusBadRequest, nil, -32700, "expected one JSON-RPC 2.0 message")
		return
	}
	line, _ := json.Marshal(json.RawMessage(body)) // compact: one line

	// Run it through the socket's handler on an in-memory connection.
	ours, theirs := net.Pipe()
	defer ours.Close()
	go e.mcpClient(theirs)
	ctx := r.Context()
	go func() { <-ctx.Done(); ours.Close() }() // client gone: withdraw a waiting prompt
	hello, _ := json.Marshal(map[string]string{"token": bearer(r)})
	go func() { ours.Write(append(append(hello, '\n'), append(line, '\n')...)) }()
	br := bufio.NewReaderSize(ours, 1<<20)
	ours.SetReadDeadline(time.Now().Add(10 * time.Second))
	st, err := br.ReadBytes('\n')
	if err != nil {
		jsonErr(w, http.StatusServiceUnavailable, m.ID, -32001, "credential-vault didn't answer")
		return
	}
	var status map[string]string
	json.Unmarshal(st, &status)
	if status["ok"] == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="credential-vault"`)
		jsonErr(w, http.StatusUnauthorized, m.ID, -32001, status["error"])
		return
	}
	if len(m.ID) == 0 { // a notification: nothing comes back
		ours.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		br.ReadBytes('\n')
		w.WriteHeader(http.StatusAccepted)
		return
	}
	ours.SetReadDeadline(time.Now().Add(unlockWait + 30*time.Second))
	for {
		out, err := br.ReadBytes('\n')
		if err != nil {
			if !errors.Is(ctx.Err(), context.Canceled) {
				jsonErr(w, http.StatusOK, m.ID, -32001, "credential-vault closed the request")
			}
			return
		}
		var reply rpcMsg
		if json.Unmarshal(out, &reply) == nil && reply.Method == "" { // not a progress notification
			w.Header().Set("Content-Type", "application/json")
			w.Write(out)
			return
		}
	}
}

// serveMCPHTTP listens until stop is closed.
func (e *engine) serveMCPHTTP(stop chan struct{}) {
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", e.mcpHTTP)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", mcpHTTPPort))
	if err != nil {
		record(e.log, "engine.mcp-http", "", err, map[string]string{"port": strconv.Itoa(mcpHTTPPort)})
		<-stop
		return
	}
	go func() { <-stop; srv.Close() }()
	srv.Serve(ln)
}
