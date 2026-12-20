//go:build fakes

package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/dlebee/credential-vault/core/bridge/wstest"
)

// front is the loopback server Playwright talks to. wstest does not expose
// its mux, so /__test/ is served here and every other path is proxied.
type front struct {
	h      *harness
	ws     *wstest.Server
	ln     net.Listener
	http   *http.Server
	proxy  *httputil.ReverseProxy
	target *url.URL
}

func startFront(h *harness) (*front, error) {
	ws, err := wstest.Start(wstest.Config{Bridge: h.Bridge, UIDir: h.UIDir})
	if err != nil {
		return nil, fmt.Errorf("cv-uitest: wstest: %w", err)
	}
	target, err := url.Parse(ws.URL())
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = ws.Close()
		return nil, err
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		http.Error(w, "upstream failed", http.StatusBadGateway)
	}
	f := &front{h: h, ws: ws, ln: ln, proxy: proxy, target: target}
	mux := http.NewServeMux()
	mux.Handle("/__test/", h.controlHandler())
	mux.HandleFunc("/", f.serveProxy)
	f.http = &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !loopbackRequest(r) {
			http.Error(w, "loopback only", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})}
	go func() { _ = f.http.Serve(ln) }()
	return f, nil
}

func (f *front) serveProxy(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/__test/") {
		http.NotFound(w, r)
		return
	}
	f.proxy.ServeHTTP(w, r)
}

// URL is http://127.0.0.1:<port> for this process.
func (f *front) URL() string {
	return "http://" + f.ln.Addr().String()
}

// Close stops the front server and the wstest upstream.
func (f *front) Close() error {
	var first error
	if f.http != nil {
		if err := f.http.Close(); err != nil && first == nil {
			first = err
		}
	}
	if f.ws != nil {
		if err := f.ws.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}
