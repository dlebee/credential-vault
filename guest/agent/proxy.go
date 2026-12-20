package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/spec/wire"
)

// ProxyIdentity is the first line the guest writes on a host egress
// connection, naming the daemon that owns the loopback proxy port.
type ProxyIdentity struct {
	Plugin string `json:"plugin"`
	Daemon string `json:"daemon"`
}

// ServeProxy accepts daemon HTTPS_PROXY connections on ln, reads the CONNECT
// request, and relays it to the host egress port. dialHost opens that host
// connection (vsock 3128 in the VM). plugin and daemon are the identity of
// the port, not anything the client sent. Proxy-Authorization is ignored
// and stripped. The first line on the host connection is a ProxyIdentity
// JSON object. ServeProxy returns when ctx is cancelled or ln is closed.
func ServeProxy(ctx context.Context, ln net.Listener, dialHost func() (net.Conn, error), plugin, daemon string) error {
	if ln == nil {
		return errors.New("agent: nil proxy listener")
	}
	if dialHost == nil {
		return errors.New("agent: nil proxy dial")
	}
	if !validToolName(plugin) || !validToolName(daemon) {
		return errors.New("agent: invalid proxy identity")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-sctx.Done()
		ln.Close()
	}()

	var wg sync.WaitGroup
	defer wg.Wait()
	var delay time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if sctx.Err() != nil {
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				return fmt.Errorf("agent: proxy accept: %w", err)
			}
			delay = AcceptBackoff(delay)
			time.Sleep(delay)
			continue
		}
		delay = 0
		wg.Add(1)
		go func() {
			defer wg.Done()
			serveProxyConn(c, dialHost, plugin, daemon)
		}()
	}
}

func serveProxyConn(client net.Conn, dialHost func() (net.Conn, error), plugin, daemon string) {
	defer client.Close()
	br := bufio.NewReaderSize(client, 8<<10)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method != http.MethodConnect {
		_, _ = io.WriteString(client, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
		return
	}
	host, err := dialHost()
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer host.Close()
	id, err := json.Marshal(ProxyIdentity{Plugin: plugin, Daemon: daemon})
	if err != nil {
		return
	}
	if _, err := host.Write(append(id, '\n')); err != nil {
		return
	}
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	if err := req.Write(host); err != nil {
		return
	}
	_, _ = wire.Splice(&connReader{Conn: client, r: br}, host)
}
