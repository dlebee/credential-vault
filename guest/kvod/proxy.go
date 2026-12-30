package kvod

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The tool's channel lets kvo or kvoadm on the computer use this vault's
// sign-ins. It is a proxy as Kevaso's ADR 0016 has it: plain HTTP/1.1 on a Unix
// socket only the person's user can open, with /clusters/NAME in front of the
// API's own path. The request goes to that cluster with its access token.
//
// What passes is what kvo and tools like it use a cluster for. The paths that
// give out sign-ins are not among them: /renew signs a 30-day certificate for
// whoever is signed in, /oidc/ gives tokens, and /enroll, /join, /agent and
// /admin are for hosts and administrators. An administrator's sign-in passes
// three requests of /admin more, and no others.

var methods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true,
	http.MethodPut: true, http.MethodPatch: true, http.MethodDelete: true,
}

// streamProtocol is the one kvo upgrades to, for exec, ssh and files.
const streamProtocol = "kevaso-exec"

// disablePath is what kvoadm users disable NAME asks, with the names Kevaso
// gives people.
var disablePath = regexp.MustCompile(`^/admin/users/[a-z0-9]([-a-z0-9.@_]*[a-z0-9])?/disable$`)

// passes reports whether a path inside a cluster may be asked.
func (p Plugin) passes(method, path string) bool {
	switch path {
	case "/apis", "/auth/whoami", "/auth/can-i", "/healthz":
		return true
	}
	if strings.HasPrefix(path, "/apis/") {
		return true
	}
	if !p.Admin {
		return false
	}
	// kvoadm users list, invite and disable.
	switch method {
	case http.MethodGet:
		return path == "/admin/users"
	case http.MethodPost:
		return path == "/admin/invites" || disablePath.MatchString(path)
	}
	return false
}

// streams reports whether path is one of a silo's three streams.
func streams(path string) bool {
	parts := strings.Split(path, "/")
	n := len(parts)
	return n > 3 && parts[n-3] == "silos" && slices.Contains([]string{"exec", "ssh", "files"}, parts[n-1])
}

// plain reports whether every reader of path takes it for the same path: no
// dot steps, empty parts, backslashes or control characters.
func plain(path string) bool {
	if strings.ContainsFunc(path, func(r rune) bool { return r < ' ' || r == '\\' || r == 0x7f }) {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, p := range parts {
		if p == "." || p == ".." || p == "" && i != len(parts)-1 {
			return false
		}
	}
	return true
}

// What the vault says for itself, in the terms of a proxied context.
const (
	proxyOff         = "ProxyOff"
	proxySignedOut   = "ProxySignedOut"
	proxyRefused     = "ProxyRefused"
	proxyUnknown     = "ProxyUnknownCluster"
	proxyUnreachable = "ProxyUnreachable"
)

// answerHeader marks an answer as the proxy's own. It is taken off whatever
// comes from a cluster, so a cluster cannot speak for the vault.
const answerHeader = "Kevaso-Proxy-Answer"

var refusalCodes = map[string]int{
	proxyOff: http.StatusForbidden, proxySignedOut: http.StatusUnauthorized, proxyRefused: http.StatusForbidden,
	proxyUnknown: http.StatusNotFound, proxyUnreachable: http.StatusBadGateway,
}

// refuse answers in the shape of Kevaso's API. kvo shows the message.
func refuse(w http.ResponseWriter, reason, msg string) {
	code := refusalCodes[reason]
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set(answerHeader, reason)
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "reason": reason, "message": "credential-vault: " + msg})
}

// ServeHTTP answers the computer.
func (d *daemon) ServeHTTP(w http.ResponseWriter, r *http.Request) { d.answer(w, r, false) }

// answer answers the computer, or the vault's own shell. The two differ in the
// switch only.
func (d *daemon) answer(w http.ResponseWriter, r *http.Request, shell bool) {
	if !methods[r.Method] {
		refuse(w, proxyRefused, "this method is not used by "+d.Tool)
		return
	}
	rest, ok := strings.CutPrefix(r.URL.Path, "/clusters/")
	name, path, _ := strings.Cut(rest, "/")
	path = "/" + path
	if !ok || r.URL.RawPath != "" || !plain(r.URL.Path) || !d.passes(r.Method, path) {
		why := "Administration and certificates are not for this sign-in"
		if d.Admin {
			why = "Certificates, backups, keys and new machines do not go through it"
		}
		refuse(w, proxyRefused, "the vault does not pass on "+r.Method+" "+path+". "+why)
		return
	}
	upgrade := r.Header.Get("Upgrade")
	if upgrade != "" && (upgrade != streamProtocol || !streams(path)) {
		refuse(w, proxyRefused, "the vault does not pass on this kind of connection")
		return
	}
	// Known before the switch and the cluster are looked at, so that turning
	// either off ends this request too.
	ctx, end := d.track(r.Context(), name, shell)
	defer end()
	off := func() {
		refuse(w, proxyOff, d.Tool+" is switched off for vault "+d.vault+": switch it on in the vault's "+d.Tab+" tab")
	}
	if !shell && !d.mac.isOn(ctx) {
		off()
		return
	}
	c := d.cluster(name)
	if c == nil {
		refuse(w, proxyUnknown, "vault "+d.vault+" is not signed in to a cluster named "+name)
		return
	}
	if d.Admin && !shell && !d.mac.covers(name, c.fingerprint()) {
		off()
		return
	}
	s, err := d.access(ctx, c, "")
	switch {
	case errors.Is(err, errEnded):
		refuse(w, proxySignedOut, d.endedText(name))
		return
	case err != nil:
		refuse(w, proxyUnreachable, name+" could not be reached from vault "+d.vault)
		return
	}
	found := newSecrets(s.Access, s.Refresh)
	latest := func() secrets {
		now, _ := c.get()
		return append(newSecrets(now.Access, now.Refresh), found...)
	}
	proxy := &httputil.ReverseProxy{
		Transport:     c.up,
		FlushInterval: -1,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL.Scheme, p.Out.URL.Host, p.Out.URL.Path, p.Out.Host = "https", "cluster", path, ""
			for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Kevaso-Local"} {
				p.Out.Header.Del(h)
			}
			p.Out.Header.Set("Authorization", "Bearer "+s.Access)
			// The transport asks for gzip and undoes it, so the answer can
			// be searched.
			p.Out.Header.Del("Accept-Encoding")
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del(answerHeader)
			if resp.StatusCode == http.StatusUnauthorized {
				// The sign-in was ended at the cluster, or the token just
				// ran out. Renewing it tells.
				if _, err := d.access(ctx, c, s.Access); errors.Is(err, errEnded) {
					return errEnded
				}
				return refusal("the cluster refused the sign-in for a moment: try again")
			}
			if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.StatusCode != http.StatusNotModified {
				return refusal("the cluster sent a redirect, which " + d.Tool + " has no use for")
			}
			resp.Header.Del("Set-Cookie")
			if found.inHeader(resp.Header) {
				return errEcho
			}
			if resp.StatusCode != http.StatusSwitchingProtocols {
				if enc := resp.Header.Get("Content-Encoding"); enc != "" && enc != "identity" {
					return refusal("the cluster's answer is compressed in a way the vault cannot read")
				}
				resp.Body = &scan{src: resp.Body, secrets: latest, resp: resp}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			var why refusal
			switch {
			case errors.Is(err, errEnded):
				refuse(w, proxySignedOut, d.endedText(name))
				return
			case errors.As(err, &why):
				refuse(w, proxyUnreachable, string(why))
				return
			}
			refuse(w, proxyUnreachable, name+" could not be reached from vault "+d.vault)
		},
		ErrorLog: quiet,
	}
	proxy.ServeHTTP(earlyWriter{w, found}, r.WithContext(ctx))
}

func (d *daemon) endedText(name string) string {
	return "the sign-in to " + name + " has ended. Sign in again with a new invite code, in vault " + d.vault + "'s " + d.Tab + " tab"
}

// live is a request that is being answered.
type live struct {
	cluster string
	shell   bool // of the vault's own shell
	cancel  context.CancelFunc
}

// track makes a request one that cut can end: a watch or a shell can be open
// for hours.
func (d *daemon) track(ctx context.Context, cluster string, shell bool) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	l := &live{cluster, shell, cancel}
	d.mu.Lock()
	d.lives[l] = struct{}{}
	d.mu.Unlock()
	return ctx, func() {
		cancel()
		d.mu.Lock()
		delete(d.lives, l)
		d.mu.Unlock()
	}
}

// cut ends the requests to cluster, or all of them for "".
func (d *daemon) cut(cluster string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for l := range d.lives {
		if cluster == "" || l.cluster == cluster {
			l.cancel()
		}
	}
}

// cutSwitched ends the computer's requests that the switch is not on for.
func (d *daemon) cutSwitched() {
	on := d.mac.isOn(context.Background()) // it was just set: this does not wait
	d.mu.Lock()
	defer d.mu.Unlock()
	for l := range d.lives {
		c := d.clusters[l.cluster]
		if !l.shell && (!on || d.Admin && (c == nil || !d.mac.covers(l.cluster, c.fingerprint()))) {
			l.cancel()
		}
	}
}

// serveTool serves the tool's channel until ctx ends.
func (d *daemon) serveTool(ctx context.Context, ln net.Listener) error {
	return d.serveProxy(ctx, ln, d)
}

// serveShell serves the tool in the vault's own shell.
func (d *daemon) serveShell(ctx context.Context, ln net.Listener) error {
	_ = os.Chmod(d.shell, 0o600)
	d.tellShell()
	return d.serveProxy(ctx, ln, shellHandler{d})
}

func (d *daemon) serveProxy(ctx context.Context, ln net.Listener, h http.Handler) error {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 30 * time.Second, ErrorLog: quiet}
	stop := context.AfterFunc(ctx, func() { d.cut(""); _ = srv.Close() })
	defer stop()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
		return err
	}
	return nil
}
