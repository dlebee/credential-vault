//go:build linux

package main

// Kubernetes proxy (proven in lab e05). Listens on vsock 8443. The host sends
// kubectl's requests as /clusters/<context>/<api path>; this proxy looks the
// context up in the vault's own kubeconfig (/root/.kube/config), adds the real
// credentials (client-go, so kubelogin exec plugins run here, inside the
// vault), verifies the API server's TLS, and forwards. Upgrades (exec,
// attach, port-forward) and streaming (logs -f, watch) pass through on
// HTTP/1.1. Incoming Authorization and Impersonate-* headers are dropped.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const kubePort = 8443

type kubeProxy struct {
	mu       sync.Mutex
	modTime  time.Time
	contexts map[string]*httputil.ReverseProxy
}

func startKubeProxy() {
	ln, err := listenVsock(kubePort)
	if err != nil {
		say("kube proxy: %v", err)
		return
	}
	kp := &kubeProxy{}
	srv := &http.Server{Handler: kp, ReadHeaderTimeout: 30 * time.Second}
	go srv.Serve(ln)
}

func (kp *kubeProxy) proxyFor(ctx string) (*httputil.ReverseProxy, error) {
	kp.mu.Lock()
	defer kp.mu.Unlock()
	path := "/root/.kube/config"
	st, err := os.Stat(path)
	if err != nil {
		return nil, errors.New("this vault has no kubeconfig yet: open a shell in the vault and run az aks get-credentials")
	}
	if !st.ModTime().Equal(kp.modTime) { // reload after az aks get-credentials etc.
		kp.contexts, kp.modTime = map[string]*httputil.ReverseProxy{}, st.ModTime()
	}
	if p, ok := kp.contexts[ctx]; ok {
		return p, nil
	}
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		&clientcmd.ClientConfigLoadingRules{ExplicitPath: path},
		&clientcmd.ConfigOverrides{CurrentContext: ctx}).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("context %q: %w", ctx, err)
	}
	// Exec sign-ins (doctl for DOKS, kubelogin for AKS) are tools installed
	// in the runtime root, which client-go can't start; run them there
	// ourselves and send the token they return.
	if ep := cfg.ExecProvider; ep != nil {
		cfg.ExecProvider = nil
		src := &execToken{cmd: ep.Command, args: ep.Args, apiVersion: ep.APIVersion}
		for _, v := range ep.Env {
			src.env = append(src.env, v.Name+"="+v.Value)
		}
		cfg.WrapTransport = func(rt http.RoundTripper) http.RoundTripper { return &bearerRT{rt: rt, src: src} }
	}
	egress, _ := url.Parse("http://127.0.0.1:3128")
	cfg.Proxy = http.ProxyURL(egress)
	cfg.TLSClientConfig.NextProtos = []string{"http/1.1"} // upgrades need HTTP/1.1
	tr, err := rest.TransportFor(cfg)
	if err != nil {
		return nil, err
	}
	up, err := url.Parse(cfg.Host)
	if err != nil {
		return nil, err
	}
	prefix := "/clusters/" + ctx
	rp := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(up)
			pr.Out.URL.Path = strings.TrimSuffix(up.Path, "/") + strings.TrimPrefix(pr.In.URL.Path, prefix)
			pr.Out.URL.RawPath = ""
			pr.Out.Host = up.Host
			for k := range pr.Out.Header {
				lk := strings.ToLower(k)
				if lk == "authorization" || lk == "proxy-authorization" || strings.HasPrefix(lk, "impersonate-") {
					pr.Out.Header.Del(k)
				}
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			kubeError(w, http.StatusBadGateway, "vault: cannot reach the cluster: "+err.Error())
		},
	}
	kp.contexts[ctx] = rp
	return rp, nil
}

func (kp *kubeProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, "/clusters/")
	if !ok {
		kubeError(w, http.StatusNotFound, "vault: expected /clusters/<context>/...")
		return
	}
	ctx, _, _ := strings.Cut(rest, "/")
	p, err := kp.proxyFor(ctx)
	if err != nil {
		kubeError(w, http.StatusServiceUnavailable, "vault: "+err.Error())
		return
	}
	p.ServeHTTP(w, r)
}

// kubeError answers in the API server's Status format, so kubectl prints it.
func kubeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","message":%q,"code":%d}`, msg, code)
}

// --- vsock as net.Listener (from lab e05: a plain os.File breaks keep-alive) ---

type vconn struct {
	*os.File
	fd     int
	local  vaddr
	remote vaddr
}

type vaddr struct{ cid, port uint32 }

func (a vaddr) Network() string { return "vsock" }
func (a vaddr) String() string  { return fmt.Sprintf("%d:%d", a.cid, a.port) }

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func fixErr(err error) error {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return timeoutErr{}
	}
	return err
}

func (c *vconn) Read(b []byte) (int, error)  { n, err := c.File.Read(b); return n, fixErr(err) }
func (c *vconn) Write(b []byte) (int, error) { n, err := c.File.Write(b); return n, fixErr(err) }
func (c *vconn) LocalAddr() net.Addr         { return c.local }
func (c *vconn) RemoteAddr() net.Addr        { return c.remote }
func (c *vconn) CloseWrite() error           { return unix.Shutdown(c.fd, unix.SHUT_WR) }

type vlistener struct {
	fd   int
	port uint32
}

func listenVsock(port uint32) (net.Listener, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: port}); err != nil {
		return nil, err
	}
	if err := unix.Listen(fd, 128); err != nil {
		return nil, err
	}
	return &vlistener{fd: fd, port: port}, nil
}

func (l *vlistener) Accept() (net.Conn, error) {
	for {
		nfd, sa, err := unix.Accept4(l.fd, unix.SOCK_CLOEXEC)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		r := vaddr{}
		if vm, ok := sa.(*unix.SockaddrVM); ok {
			r = vaddr{vm.CID, vm.Port}
		}
		if err := unix.SetNonblock(nfd, true); err != nil {
			unix.Close(nfd)
			continue
		}
		return &vconn{File: os.NewFile(uintptr(nfd), "vsock"), fd: nfd, local: vaddr{3, l.port}, remote: r}, nil
	}
}
func (l *vlistener) Close() error   { return unix.Close(l.fd) }
func (l *vlistener) Addr() net.Addr { return vaddr{3, l.port} }

// execToken runs a kubeconfig's exec sign-in inside the runtime root and
// keeps the token until a minute before it expires.
type execToken struct {
	cmd        string
	args, env  []string
	apiVersion string
	mu         sync.Mutex
	token      string
	until      time.Time
}

func (x *execToken) get() (string, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if x.token != "" && time.Now().Before(x.until) {
		return x.token, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, x.cmd, x.args...)
	info := fmt.Sprintf(`{"apiVersion":%q,"kind":"ExecCredential","spec":{"interactive":false}}`, x.apiVersion)
	c.Env = append(append(append([]string(nil), env...), x.env...), "KUBERNETES_EXEC_INFO="+info)
	rel, err := inRoot(c)
	if err != nil {
		return "", fmt.Errorf("%s isn't installed in this vault (%v)", x.cmd, err)
	}
	defer rel()
	out, err := c.Output()
	if err != nil {
		msg := err.Error()
		if ee, ok := err.(*exec.ExitError); ok && len(ee.Stderr) > 0 {
			msg = strings.TrimSpace(string(ee.Stderr))
		}
		return "", fmt.Errorf("%s sign-in failed: %s", x.cmd, msg)
	}
	var cred struct {
		Status struct {
			Token               string    `json:"token"`
			ExpirationTimestamp time.Time `json:"expirationTimestamp"`
		} `json:"status"`
	}
	if err := json.Unmarshal(out, &cred); err != nil || cred.Status.Token == "" {
		return "", fmt.Errorf("%s returned no token", x.cmd)
	}
	x.token = cred.Status.Token
	x.until = time.Now().Add(10 * time.Minute)
	if !cred.Status.ExpirationTimestamp.IsZero() {
		x.until = cred.Status.ExpirationTimestamp.Add(-time.Minute)
	}
	return x.token, nil
}

type bearerRT struct {
	rt  http.RoundTripper
	src *execToken
}

func (b *bearerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	tok, err := b.src.get()
	if err != nil {
		return nil, err
	}
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+tok)
	return b.rt.RoundTrip(r)
}
