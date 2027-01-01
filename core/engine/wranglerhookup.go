package engine

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/spec/protocol"
)

// Wrangler's "Use on this Mac" hookup: two environment settings make every
// wrangler (npx, npm run, a global one) send its API calls to an address of the
// app's on this computer, with a placeholder where the token would be. The app
// passes each request on to the Wrangler channel of one vault, and that vault
// puts its own sign-in in (plugins/wrangler/cli/apiproxy.go).
//
// Each vault has its own switch. Of the vaults that are on, the first open one
// in the person's order gets the request, so terminals that are open already
// follow when it locks or the order changes. With none open, wrangler is told
// so; the person's own wrangler login is used again once no switch is on.
//
// The app's address reads nothing and adds nothing: it has the placeholder go
// by, never a token. The vault's daemon decides, as it did when the settings
// named its channel: it takes the placeholder only while its own switch is on.
//
// <root>/wrangler has the placeholder and the port. Both are new when the
// first vault is switched on, and go with the last. Where the settings
// themselves go is wranglerhookup_unix.go and wranglerhookup_windows.go.
//
// An earlier version had the switch on for one vault, in <root>/wrangler/vault,
// with no MAC and with the vault's own placeholder and channel in the settings.
// It is carried over when that vault's plugin shows that its vault has the
// placeholder the settings have: only the person's approval put it there.

const (
	wranglerBaseEnv  = "CLOUDFLARE_API_BASE_URL"
	wranglerTokenEnv = "CLOUDFLARE_API_TOKEN"
)

// wranglerPlaceholder is what the placeholder looks like. Nothing else gets
// into the person's environment.
var wranglerPlaceholder = regexp.MustCompile(`^cv-vault-[0-9a-f]{64}$`)

func (e *Engine) wranglerDir() string { return filepath.Join(e.root, "wrangler") }

// wranglerFile reads a small file of the app's in <root>/wrangler, or "".
func (e *Engine) wranglerFile(name string) string {
	raw, err := os.ReadFile(filepath.Join(e.wranglerDir(), name))
	if err != nil || len(raw) > 4<<10 {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// wranglerLegacy is the vault an earlier version had the switch on for, or "".
func (e *Engine) wranglerLegacy() string { return e.wranglerFile("vault") }

// wranglerHold is the placeholder the settings have now, or "".
func (e *Engine) wranglerHold() string {
	hold := e.wranglerFile("placeholder")
	if hold == "" && e.wranglerLegacy() != "" {
		hold = e.wranglerSetHold() // an earlier version's
	}
	if !wranglerPlaceholder.MatchString(hold) {
		return ""
	}
	return hold
}

// wranglerPort is the vault's Wrangler channel. A channel keeps its port for
// as long as the vault has the plugin.
func (e *Engine) wranglerPort(vault string) (int, error) {
	raw, err := os.ReadFile(filepath.Join(e.root, "channels", vault, "wrangler", "api", "port"))
	if err != nil {
		return 0, errors.New("the vault has no address for wrangler yet: unlock it and try again")
	}
	port, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 16)
	if err != nil || port == 0 {
		return 0, errors.New("the vault's address for wrangler could not be read")
	}
	return int(port), nil
}

// wranglerRouter is the app's address for wrangler.
type wranglerRouter struct {
	mu   sync.Mutex
	srv  *http.Server
	port int
}

// wranglerListen opens the app's address when the settings name it, and when
// it is not open yet.
func (e *Engine) wranglerListen() error {
	if e.wranglerFile("port") == "" {
		return nil
	}
	_, err := e.wranglerServe()
	return err
}

// wranglerServe opens the app's address and returns its port: the one from
// before, or a free one when there is none or another program has it. It stays
// open until the app quits, so a terminal with old settings gets an answer.
func (e *Engine) wranglerServe() (int, error) {
	r := &e.router
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.srv != nil {
		return r.port, hookupWrite(filepath.Join(e.wranglerDir(), "port"), []byte(strconv.Itoa(r.port)+"\n"))
	}
	e.mu.Lock()
	closed := e.closed
	e.mu.Unlock()
	if closed {
		return 0, errors.New("the app is closing")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+cmp.Or(e.wranglerFile("port"), "0"))
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := hookupWrite(filepath.Join(e.wranglerDir(), "port"), []byte(strconv.Itoa(port)+"\n")); err != nil {
		ln.Close()
		return 0, err
	}
	r.port = port
	r.srv = &http.Server{Handler: e.wranglerRoutes(), ReadHeaderTimeout: 30 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
	go func(srv *http.Server) { _ = srv.Serve(ln) }(r.srv)
	return port, nil
}

func (e *Engine) wranglerClose() {
	e.router.mu.Lock()
	defer e.router.mu.Unlock()
	if e.router.srv != nil {
		_ = e.router.srv.Close()
		e.router.srv = nil
	}
}

// wranglerVaults are the vaults a request may go to, the one to use first.
func (e *Engine) wranglerVaults() []string {
	on := e.switchVaults(wranglerPlugin)
	if was := e.wranglerLegacy(); was != "" && !slices.Contains(on, was) {
		on = append(on, was) // its own daemon says whether it takes the placeholder
	}
	return e.preferred(on)
}

// wranglerRoutes passes a request on to a vault as it is.
func (e *Engine) wranglerRoutes() http.Handler {
	type target struct{}
	// A connection of its own for each request: what wrangler uses next may be
	// another vault.
	to := &http.Transport{DisableCompression: true, DisableKeepAlives: true}
	proxy := &httputil.ReverseProxy{
		Transport:     to,
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme = "http"
			r.Out.URL.Host, _ = r.In.Context().Value(target{}).(string)
			r.Out.URL.RawQuery = r.In.URL.RawQuery
			r.Out.Host = r.In.Host // the vault checks it
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			wranglerError(w, http.StatusBadGateway, "the vault did not answer. Unlock it in Credential Vault, then try again")
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A web page that got its own name to lead here is not wrangler.
		if host, _, err := net.SplitHostPort(r.Host); err != nil || (host != "127.0.0.1" && host != "localhost") {
			wranglerError(w, http.StatusForbidden, "this address is only for wrangler on this computer")
			return
		}
		vaults := e.wranglerVaults()
		switch {
		case len(vaults) == 0 && !e.canCheck():
			wranglerError(w, http.StatusServiceUnavailable, "no vault is open. Unlock one in Credential Vault, then try again")
			return
		case len(vaults) == 0:
			wranglerError(w, http.StatusForbidden, "wrangler in Terminal is switched off. Open a new terminal, or switch it on in a vault's Wrangler tab")
			return
		case !e.isOpen(vaults[0]):
			wranglerError(w, http.StatusServiceUnavailable, "vault "+vaults[0]+" is locked. Unlock it in Credential Vault, then try again")
			return
		}
		port, err := e.wranglerPort(vaults[0])
		if err != nil {
			wranglerError(w, http.StatusBadGateway, "vault "+vaults[0]+": "+err.Error())
			return
		}
		proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), target{}, "127.0.0.1:"+strconv.Itoa(port))))
	})
}

// wranglerError answers in the form of Cloudflare's API, which wrangler shows.
func wranglerError(w http.ResponseWriter, status int, text string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": false, "messages": []string{}, "result": nil,
		"errors": []map[string]any{{"code": 10000, "message": "Credential Vault: " + text}},
	})
}

// wranglerSettings puts the app's address and placeholder in the person's
// settings, both new when there are none.
func (e *Engine) wranglerSettings(ctx context.Context, home, hold string) error {
	if hold == "" {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		hold = "cv-vault-" + hex.EncodeToString(b)
	}
	if err := hookupWrite(filepath.Join(e.wranglerDir(), "placeholder"), []byte(hold+"\n")); err != nil {
		return err
	}
	port, err := e.wranglerServe()
	if err != nil {
		return err
	}
	return e.wranglerOn(ctx, home, "http://127.0.0.1:"+strconv.Itoa(port)+"/client/v4", hold)
}

// wranglerMove carries an earlier version's switch over when it was on for
// this vault. held is the placeholder the vault has. On Windows only the
// service writes in the data folder, so the file itself is enough there.
func (e *Engine) wranglerMove(ctx context.Context, vault, home, held string) error {
	if e.wranglerLegacy() != vault {
		return nil
	}
	hold := e.wranglerHold()
	if hold == "" && runtime.GOOS == "windows" && wranglerPlaceholder.MatchString(held) {
		hold = held
	}
	if hold == "" || (hold != held && runtime.GOOS != "windows") {
		// The vault signed out, or the file is not the app's.
		if err := hookupRemove(filepath.Join(e.wranglerDir(), "vault")); err != nil || len(e.switchVaults(wranglerPlugin)) > 0 {
			return err
		}
		return e.wranglerClear(ctx, home)
	}
	if err := e.switchSet(wranglerPlugin, vault, true); err != nil {
		return err
	}
	if err := e.wranglerSettings(ctx, home, hold); err != nil {
		return errors.Join(err, e.switchSet(wranglerPlugin, vault, false)) // tried again next time
	}
	return hookupRemove(filepath.Join(e.wranglerDir(), "vault"))
}

func (e *Engine) wranglerMacHookup(ctx context.Context, vault, plugin, home string, p macHookupParams, req protocol.Request, approve func() error) (json.RawMessage, error) {
	fail := func(err error) (json.RawMessage, error) {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	e.toolMu.Lock()
	defer e.toolMu.Unlock()
	if p.Follow {
		if err := e.wranglerMove(ctx, vault, home, p.Token); err != nil {
			return fail(err)
		}
	}
	isOn := func() bool { return e.switchOn(wranglerPlugin, vault) || e.wranglerLegacy() == vault }
	switch p.Op {
	case "get":
	case "on":
		if isOn() {
			break
		}
		if !p.Follow {
			return fail(errors.New("update the Wrangler plugin in this vault first, then switch it on"))
		}
		if _, err := e.wranglerPort(vault); err != nil {
			return fail(err)
		}
		e.toolMu.Unlock()
		err := approve()
		e.toolMu.Lock()
		if err != nil {
			return fail(err)
		}
		// The record first: whatever is set afterwards can then be undone.
		if err := e.switchSet(wranglerPlugin, vault, true); err != nil {
			return fail(err)
		}
		if err := e.wranglerSettings(ctx, home, e.wranglerHold()); err != nil {
			err = errors.Join(err, e.switchSet(wranglerPlugin, vault, false))
			if len(e.wranglerVaults()) == 0 {
				err = errors.Join(err, os.RemoveAll(e.wranglerDir()))
			}
			return fail(err)
		}
		e.auditHookup(vault, plugin, p.Op, wranglerHookupFile)
	case "off":
		if err := e.wranglerDrop(ctx, vault, home); err != nil {
			return fail(err)
		}
	default:
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "op must be get, on or off")
	}
	out := map[string]any{"state": "off", "perVault": true, "file": wranglerHookupFile}
	if isOn() {
		out["state"] = "on"
		if p.Follow {
			out["placeholder"] = e.wranglerHold()
		}
	}
	return marshalResp(req.ID, out, 0, "")
}

// wranglerDrop turns the vault's switch off. The settings go with the last
// one. The caller holds toolMu.
func (e *Engine) wranglerDrop(ctx context.Context, vault, home string) error {
	was := e.wranglerLegacy() == vault
	if !was && !slices.Contains(e.switchRecords(wranglerPlugin), vault) {
		return nil
	}
	rest := slices.DeleteFunc(e.wranglerVaults(), func(v string) bool { return v == vault })
	if len(rest) == 0 {
		// The settings first: a switch that cannot take them out stays on.
		if err := e.wranglerClear(ctx, home); err != nil {
			return err
		}
	}
	if err := e.switchSet(wranglerPlugin, vault, false); err != nil {
		return err
	}
	if was && len(rest) > 0 {
		if err := hookupRemove(filepath.Join(e.wranglerDir(), "vault")); err != nil {
			return err
		}
	}
	e.auditHookup(vault, wranglerPlugin, "off", wranglerHookupFile)
	return nil
}

// wranglerClear takes the settings out.
func (e *Engine) wranglerClear(ctx context.Context, home string) error {
	if err := e.wranglerOff(ctx, home); err != nil {
		return err
	}
	return os.RemoveAll(e.wranglerDir())
}

// wranglerHookupDrop turns the switch off because Wrangler or the vault itself
// is being removed.
func (e *Engine) wranglerHookupDrop(ctx context.Context, vault string) error {
	e.toolMu.Lock()
	defer e.toolMu.Unlock()
	if e.wranglerLegacy() != vault && !slices.Contains(e.switchRecords(wranglerPlugin), vault) {
		return nil
	}
	home, err := e.hookupHome()
	if err != nil {
		return err
	}
	return e.wranglerDrop(ctx, vault, home)
}
