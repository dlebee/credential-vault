package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"sync/atomic"
	"testing"
)

// kubed leaves a vault through an HTTPS proxy. The tests run one for the
// whole package: it connects the names a test has routed and refuses the
// rest, so a test can put a local listener behind a real-looking cluster
// address without kubed knowing. Requests to 127.0.0.1 do not use it.
var testRoutes sync.Map // "host:port" -> func() (net.Conn, error)

func TestMain(m *testing.M) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, "test proxy:", err)
		os.Exit(1)
	}
	go serveTestProxy(ln)
	for _, k := range []string{"https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"} {
		os.Unsetenv(k)
	}
	os.Setenv("HTTPS_PROXY", "http://"+ln.Addr().String())
	os.Exit(m.Run())
}

func serveTestProxy(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			br := bufio.NewReader(c)
			req, err := http.ReadRequest(br)
			if err != nil || req.Method != http.MethodConnect {
				return
			}
			dial, ok := testRoutes.Load(req.Host)
			if !ok {
				_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
				return
			}
			up, err := dial.(func() (net.Conn, error))()
			if err != nil {
				_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
				return
			}
			defer up.Close()
			_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
			go func() { _, _ = io.Copy(up, br) }()
			_, _ = io.Copy(c, up)
		}(conn)
	}
}

// routeUpstream sends connections for hostPort to dial until the test ends.
func routeUpstream(t *testing.T, hostPort string, dial func() (net.Conn, error)) {
	t.Helper()
	testRoutes.Store(hostPort, dial)
	t.Cleanup(func() { testRoutes.Delete(hostPort) })
}

var clusterNames atomic.Int32

// clusterAddress gives srv a cluster address with a name of its own and returns
// it. The server's certificate is not for that name, so the kubeconfig
// needs insecure-skip-tls-verify.
func clusterAddress(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	host := fmt.Sprintf("test-%d.clusters.example", clusterNames.Add(1))
	addr := srv.Listener.Addr().String()
	routeUpstream(t, host+":443", func() (net.Conn, error) { return net.Dial("tcp", addr) })
	return "https://" + host + ":443"
}
