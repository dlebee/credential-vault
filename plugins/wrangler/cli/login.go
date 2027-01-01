package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// The sign-in is wrangler's own, `wrangler login --device`: a code the person
// approves on Cloudflare's page (OAuth device flow, RFC 8628). Cloudflare
// lists it as Wrangler. The client id and the scopes are wrangler 4.177.0's.
const (
	apiBase   = "https://api.cloudflare.com/client/v4"
	authHost  = "dash.cloudflare.com"
	deviceURL = "https://" + authHost + "/oauth2/device/auth"
	tokenURL  = "https://" + authHost + "/oauth2/token"
	revokeURL = "https://" + authHost + "/oauth2/revoke"
	clientID  = "54d11594-84e4-41aa-b438-e81b8fa78ee7"

	// checkFor is how long a checked sign-in is taken as still good.
	// Refresh asks again.
	checkFor = 5 * time.Minute
	// renewBefore is how long before its end an access token is renewed.
	renewBefore = 2 * time.Minute
	// codeLimit is the longest a code is waited for, as in wrangler.
	codeLimit = 5 * time.Minute
	maxReply  = 1 << 20
)

const scopes = "account:read user:read workers:write workers_kv:write workers_routes:write workers_scripts:write " +
	"workers_tail:read d1:write pages:write zone:read ssl_certs:write ai:write ai-search:write ai-search:run " +
	"agent-memory:write queues:write pipelines:write secrets_store:write artifacts:write flagship:write " +
	"containers:write cloudchamber:write connectivity:admin email_routing:write email_sending:write browser:write " +
	"challenge-widgets.write billing:write k2.read k2.write offline_access"

var (
	errRejected    = errors.New("Cloudflare refused this sign-in")
	errEnded       = errors.New("Cloudflare ended this sign-in. Sign in again")
	errUnreachable = errors.New("Cloudflare could not be reached from this vault")
	errDisk        = errors.New("the vault's disk could not be read")
)

// login is what the vault keeps. Each renewal replaces both tokens.
type login struct {
	Access  string    `json:"access"`
	Refresh string    `json:"refresh"`
	Expires time.Time `json:"expires"`
}

// account is who the sign-in turned out to be.
type account struct {
	Email string
	Names []string
}

func (d *daemon) loginFile() string { return filepath.Join(d.dataDir, "login") }

// readLogin is the vault's sign-in, or nil. The caller holds loginMu.
func (d *daemon) readLogin() (*login, error) {
	raw, err := os.ReadFile(d.loginFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var l login
	if err != nil || json.Unmarshal(raw, &l) != nil {
		return nil, errDisk
	}
	return &l, nil
}

func (d *daemon) saveLogin(l login) error {
	raw, err := json.Marshal(l)
	if err == nil {
		err = writeFile(d.loginFile(), raw)
	}
	if err != nil {
		return errors.New("the sign-in could not be saved in the vault")
	}
	return nil
}

// accessToken is a token that works now, or "" when signed out. It renews the
// one the vault has when that ends soon, or when it is the refused one.
func (d *daemon) accessToken(ctx context.Context, refused string) (string, error) {
	d.loginMu.Lock()
	defer d.loginMu.Unlock()
	l, err := d.readLogin()
	if err != nil || l == nil {
		return "", err
	}
	if time.Until(l.Expires) > renewBefore && l.Access != refused {
		return l.Access, nil
	}
	// Cloudflare takes a refresh token once. A caller that goes away must
	// not lose the answer with the next one.
	next, code, err := d.askToken(context.WithoutCancel(ctx), url.Values{
		"grant_type": {"refresh_token"}, "refresh_token": {l.Refresh}, "client_id": {clientID}})
	if err != nil {
		return "", err
	}
	if code == "invalid_grant" {
		_ = os.Remove(d.loginFile())
		d.mu.Lock()
		d.known, d.signIn = nil, signInState{Error: errEnded.Error()}
		d.mu.Unlock()
		return "", errEnded
	}
	if code != "" {
		return "", errRejected
	}
	if next.Refresh == "" {
		next.Refresh = l.Refresh
	}
	if err := d.saveLogin(next); err != nil {
		return "", err
	}
	return next.Access, nil
}

// askToken posts to Cloudflare's token address. code is the OAuth error it
// answered, if any. Nothing of the reply gets into an error.
func (d *daemon) askToken(ctx context.Context, form url.Values) (l login, code string, err error) {
	var out struct {
		Access    string  `json:"access_token"`
		Refresh   string  `json:"refresh_token"`
		ExpiresIn float64 `json:"expires_in"`
		Error     string  `json:"error"`
	}
	if err := d.post(ctx, tokenURL, form, &out); err != nil {
		return login{}, "", err
	}
	if out.Error != "" {
		return login{}, out.Error, nil
	}
	if out.Access == "" || out.ExpiresIn <= 0 || strings.ContainsAny(out.Access, " \r\n") {
		return login{}, "", errUnreachable
	}
	return login{out.Access, out.Refresh, time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)}, "", nil
}

func (d *daemon) post(ctx context.Context, to string, form url.Values, into any) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, strings.NewReader(form.Encode()))
	if err != nil {
		return errUnreachable
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "credential-vault")
	resp, err := (&http.Client{Transport: d.upstream}).Do(req)
	if err != nil {
		return errUnreachable
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		return errUnreachable
	}
	if into == nil {
		return nil
	}
	if json.NewDecoder(io.LimitReader(resp.Body, maxReply)).Decode(into) != nil {
		return errUnreachable
	}
	return nil
}

// signInState is the sign-in under way, or how the last one failed. It has
// the code the person approves, never the one that gets the token.
type signInState struct {
	Code        string `json:"code,omitempty"`
	URL         string `json:"url,omitempty"`
	ExpiresAt   string `json:"expiresAt,omitempty"`
	NextCheckAt string `json:"nextCheckAt,omitempty"`
	Every       int    `json:"every,omitempty"`
	Error       string `json:"error,omitempty"`
}

// startSignIn gets a code from Cloudflare and waits for its approval in the
// background. ctx is the daemon's. A sign-in under way goes on.
func (d *daemon) startSignIn(ctx context.Context) {
	d.signInMu.Lock()
	defer d.signInMu.Unlock()
	d.mu.Lock()
	waiting := d.signIn.Code != ""
	d.mu.Unlock()
	if waiting {
		return
	}
	set := func(s signInState) {
		d.mu.Lock()
		d.signIn = s
		d.mu.Unlock()
	}
	var out struct {
		DeviceCode string  `json:"device_code"`
		UserCode   string  `json:"user_code"`
		URI        string  `json:"verification_uri"`
		Complete   string  `json:"verification_uri_complete"`
		ExpiresIn  float64 `json:"expires_in"`
		Interval   float64 `json:"interval"`
	}
	if err := d.post(ctx, deviceURL, url.Values{"client_id": {clientID}, "scope": {scopes}}, &out); err != nil {
		set(signInState{Error: err.Error()})
		return
	}
	page := out.Complete
	if page == "" {
		page = out.URI
	}
	u, err := url.Parse(page)
	if out.DeviceCode == "" || out.UserCode == "" || err != nil || u.Scheme != "https" || u.Host != authHost || u.User != nil {
		set(signInState{Error: "Cloudflare gave no code to sign in with. Try again"})
		return
	}
	every := time.Duration(max(out.Interval, 1)) * time.Second
	limit := codeLimit
	if out.ExpiresIn > 0 {
		limit = min(limit, time.Duration(out.ExpiresIn)*time.Second)
	}
	now := time.Now()
	ctx, d.stopSignIn = context.WithCancel(ctx)
	set(signInState{Code: out.UserCode, URL: page, ExpiresAt: stamp(now.Add(limit)),
		NextCheckAt: stamp(now.Add(every)), Every: int(every / time.Second)})
	go d.waitForApproval(ctx, out.DeviceCode, every, now.Add(limit))
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func (d *daemon) waitForApproval(ctx context.Context, device string, every time.Duration, until time.Time) {
	// end shows how it went, unless the person cancelled it meanwhile.
	end := func(msg string) {
		d.mu.Lock()
		if ctx.Err() != nil {
			d.mu.Unlock()
			return
		}
		d.signIn = signInState{Error: msg}
		d.mu.Unlock()
		d.notify("signInDone", d.status(ctx, false))
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {device}, "client_id": {clientID}}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
		if time.Now().After(until) {
			end("The code expired. Sign in again.")
			return
		}
		l, code, err := d.askToken(ctx, form)
		if err == nil && code == "" {
			d.loginMu.Lock()
			if ctx.Err() != nil {
				d.loginMu.Unlock()
				return
			}
			err = d.saveLogin(l)
			d.loginMu.Unlock()
			msg := ""
			if err != nil {
				msg = err.Error()
			}
			d.mu.Lock()
			d.known = nil
			d.mu.Unlock()
			end(msg)
			return
		}
		switch code {
		case "", "authorization_pending": // "": Cloudflare was away, ask again
		case "slow_down":
			every += 5 * time.Second
		case "access_denied":
			end("The sign-in was refused on Cloudflare's page.")
			return
		case "expired_token":
			end("The code expired. Sign in again.")
			return
		default:
			end("Cloudflare did not finish the sign-in. Sign in again.")
			return
		}
		d.mu.Lock()
		if ctx.Err() == nil {
			d.signIn.NextCheckAt, d.signIn.Every = stamp(time.Now().Add(every)), int(every/time.Second)
		}
		d.mu.Unlock()
	}
}

func (d *daemon) cancelSignIn() {
	d.signInMu.Lock()
	defer d.signInMu.Unlock()
	d.mu.Lock()
	if d.stopSignIn != nil {
		d.stopSignIn()
	}
	d.signIn = signInState{}
	d.mu.Unlock()
}

// signOut takes the sign-in off the vault's disk, then ends it at Cloudflare
// as `wrangler logout` does. Cloudflare being away does not stop it. The
// placeholder ends with the sign-in it stood for.
func (d *daemon) signOut(ctx context.Context) error {
	d.cancelSignIn()
	d.loginMu.Lock()
	defer d.loginMu.Unlock()
	l, _ := d.readLogin()
	if err := os.Remove(d.loginFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	d.mu.Lock()
	d.known = nil
	d.mu.Unlock()
	ended := d.endPlaceholder()
	if l != nil {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_ = d.post(ctx, revokeURL, url.Values{"client_id": {clientID}, "token_type_hint": {"refresh_token"}, "token": {l.Refresh}}, nil)
	}
	return ended
}

// check asks Cloudflare who the sign-in is and which accounts it reaches.
func (d *daemon) check(ctx context.Context, tok string) (account, error) {
	var list []struct {
		Name string `json:"name"`
	}
	err := d.get(ctx, tok, "/accounts?per_page=50", &list)
	if errors.Is(err, errRejected) {
		if tok, err = d.accessToken(ctx, tok); err != nil {
			return account{}, err
		}
		err = d.get(ctx, tok, "/accounts?per_page=50", &list)
	}
	if err != nil {
		return account{}, err
	}
	var user struct {
		Email string `json:"email"`
	}
	_ = d.get(ctx, tok, "/user", &user) // the tab does without it
	out := account{Email: user.Email, Names: []string{}}
	for _, a := range list {
		out.Names = append(out.Names, a.Name)
	}
	return out, nil
}

// get reads one of Cloudflare's answers. errRejected is Cloudflare saying no;
// anything else that goes wrong is errUnreachable. Neither holds the reply.
func (d *daemon) get(ctx context.Context, tok, path string, into any) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBase+path, nil)
	if err != nil {
		return errUnreachable
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := (&http.Client{Transport: d.upstream}).Do(req)
	if err != nil {
		return errUnreachable
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		return errUnreachable
	}
	var body struct {
		Success bool            `json:"success"`
		Result  json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxReply)).Decode(&body); err != nil {
		return errUnreachable
	}
	if resp.StatusCode != http.StatusOK || !body.Success {
		return errRejected
	}
	if err := json.Unmarshal(body.Result, into); err != nil {
		return errUnreachable
	}
	return nil
}

// The placeholder is what wrangler gets instead of a token, so only a program
// that can read the person's settings can use the channel's sign-in. The app
// makes it when the first vault is switched on, and gives it to each vault that
// is on (takePlaceholder); an app before 0.19 has the vault make one each time
// (newPlaceholder). Switching off and signing out end it here: a copy of an
// earlier one is worth nothing. As long as the switch stays on it is kept, so
// open terminals go on working after a lock.

func (d *daemon) placeholderFile() string { return filepath.Join(d.dataDir, "placeholder") }

// newPlaceholder replaces the placeholder. It is on the disk before the app
// hands it out.
func (d *daemon) newPlaceholder() (string, error) {
	d.holdMu.Lock()
	defer d.holdMu.Unlock()
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	hold := placeholderMark + hex.EncodeToString(b)
	if err := writeFile(d.placeholderFile(), []byte(hold)); err != nil {
		return "", errDisk
	}
	d.hold = hold
	return hold, nil
}

var placeholderForm = regexp.MustCompile(`^` + placeholderMark + `[0-9a-f]{64}$`)

// takePlaceholder takes the one the app gives.
func (d *daemon) takePlaceholder(hold string) error {
	if !placeholderForm.MatchString(hold) {
		return errors.New("a placeholder in another form")
	}
	if now, err := d.placeholder(); err == nil && now == hold {
		return nil
	}
	d.holdMu.Lock()
	defer d.holdMu.Unlock()
	if err := writeFile(d.placeholderFile(), []byte(hold)); err != nil {
		return errDisk
	}
	d.hold = hold
	return nil
}

// placeholder is the one that works now, or "" when there is none.
func (d *daemon) placeholder() (string, error) {
	d.holdMu.Lock()
	defer d.holdMu.Unlock()
	if d.hold != "" {
		return d.hold, nil
	}
	raw, err := os.ReadFile(d.placeholderFile())
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", errDisk
	}
	d.hold = string(raw)
	return d.hold, nil
}

// endPlaceholder leaves the vault without one.
func (d *daemon) endPlaceholder() error {
	d.holdMu.Lock()
	defer d.holdMu.Unlock()
	if err := os.Remove(d.placeholderFile()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	d.hold = ""
	return nil
}

func writeFile(path string, body []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
