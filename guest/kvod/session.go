package kvod

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

// The sign-in is kvo login's own (authorization code with PKCE). The page kvo
// opens in a browser asks for the invite code and nothing else, so the daemon
// posts the code itself. The redirect address is one kvo could have, and
// nothing listens there: the answer is read, not followed.
const (
	clientID     = "kvo"
	redirectURI  = "http://127.0.0.1:1/callback"
	renewBefore  = time.Minute
	checkFor     = 5 * time.Minute
	maxReply     = 1 << 20
	adminGroup   = "kevaso:cluster-admins"
	invitePrefix = "kvi_"
)

var (
	errEnded       = errors.New("the sign-in has ended")
	errUnreachable = errors.New("the cluster could not be reached from this vault")
	errCode        = errors.New("the cluster did not take the invite code: it is mistyped, used or too old. Ask your administrator for a new one")
	errAdmin       = errors.New("this invite is for a cluster administrator. The plugin takes only plain users: ask for an invite without the administrator role, and keep using kvoadm for administration")
	errNotAdmin    = errors.New("this invite is for a plain user. Kevaso Admin takes only cluster administrators: make an invite with kvoadm users invite NAME --group " + adminGroup + ", or use the Kevaso plugin")
	errBusy        = errors.New("one moment: the plugin is still busy with the last step")
	errDisk        = errors.New("the sign-in could not be saved in the vault")
)

func random(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// post sends a form to the cluster and returns the answer's status, Location
// and body.
func post(ctx context.Context, up *upstream, path string, form url.Values) (int, string, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, "", nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := up.client().Do(req)
	if err != nil {
		return 0, "", nil, errUnreachable
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	if err != nil {
		return 0, "", nil, errUnreachable
	}
	return resp.StatusCode, resp.Header.Get("Location"), raw, nil
}

// tokens asks for a new pair of tokens and puts them in s.
func tokens(ctx context.Context, up *upstream, form url.Values, s *saved) error {
	form.Set("client_id", clientID)
	code, _, raw, err := post(ctx, up, "/oidc/token", form)
	if err != nil {
		return err
	}
	var out struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		Seconds int    `json:"expires_in"`
		Error   string `json:"error"`
		Why     string `json:"error_description"`
	}
	bad := json.Unmarshal(raw, &out) != nil
	if code == http.StatusBadRequest && out.Error == "invalid_grant" && !strings.Contains(out.Why, "raced") {
		return errEnded
	}
	if code != http.StatusOK || bad || !tokenText(out.Access) || !tokenText(out.Refresh) {
		return errUnreachable
	}
	s.Access, s.Refresh, s.Expires = out.Access, out.Refresh, time.Now().Add(time.Duration(out.Seconds)*time.Second)
	return nil
}

// signIn turns an invite code into a sign-in.
func signIn(ctx context.Context, up *upstream, invite string, s *saved) error {
	verifier, state := random(32), random(16)
	sum := sha256.Sum256([]byte(verifier))
	code, location, _, err := post(ctx, up, "/oidc/login", url.Values{
		"client_id": {clientID}, "response_type": {"code"}, "redirect_uri": {redirectURI}, "scope": {"openid offline_access groups"},
		"state": {state}, "nonce": {random(16)}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "code_challenge_method": {"S256"},
		"invite": {invite}})
	if err != nil {
		return err
	}
	if code == http.StatusUnauthorized {
		return errCode
	}
	to, err := url.Parse(location)
	if code != http.StatusFound || err != nil || !strings.HasPrefix(location, redirectURI+"?") || to.Query().Get("state") != state || to.Query().Get("code") == "" {
		return errors.New("the cluster's answer to the sign-in was not understood")
	}
	err = tokens(ctx, up, url.Values{"grant_type": {"authorization_code"}, "code": {to.Query().Get("code")}, "redirect_uri": {redirectURI}, "code_verifier": {verifier}}, s)
	if errors.Is(err, errEnded) {
		return errCode
	}
	return err
}

// call is a GET of the daemon's own with the sign-in s.
func call(ctx context.Context, up *upstream, s saved, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.Access)
	resp, err := up.client().Do(req)
	if err != nil {
		return errUnreachable
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		return errEnded
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, maxReply)).Decode(out) != nil {
		return errUnreachable
	}
	return nil
}

// adminRights are what makes a sign-in an administrator's: bringing people or
// hosts into the cluster, and giving out rights in all of it.
var adminRights = []string{"invites", "jointokens", "clusterrolebindings"}

// whoAmI reads who the sign-in is, and whether it is an administrator. The
// Kevaso plugin, which refuses them, counts anyone with one of adminRights.
// Kevaso Admin counts only cluster administrators: nobody else may invite.
func (p Plugin) whoAmI(ctx context.Context, up *upstream, s *saved) error {
	rights := adminRights
	if p.Admin {
		rights = adminRights[:1]
	}
	var me struct {
		Name   string   `json:"name"`
		Groups []string `json:"groups"`
	}
	if err := call(ctx, up, *s, "/auth/whoami", &me); err != nil {
		return err
	}
	admin := slices.Contains(me.Groups, adminGroup)
	for _, resource := range rights {
		var can struct {
			Allowed bool `json:"allowed"`
		}
		if err := call(ctx, up, *s, "/auth/can-i?verb=create&resource="+resource, &can); err != nil {
			return err
		}
		admin = admin || can.Allowed
	}
	s.User, s.Admin = me.Name, admin
	return nil
}

// revoke ends the sign-in at the cluster.
func revoke(ctx context.Context, up *upstream, refresh string) error {
	if refresh == "" {
		return nil
	}
	code, _, _, err := post(ctx, up, "/oidc/revoke", url.Values{"client_id": {clientID}, "token": {refresh}})
	if err == nil && code != http.StatusOK {
		err = errUnreachable
	}
	return err
}

// access is a sign-in that is good for a while yet, renewed when needed. stale
// is an access token the cluster refused.
func (d *daemon) access(ctx context.Context, c *cluster, stale string) (saved, error) {
	good := func(s saved) bool {
		return s.Access != "" && s.Access != stale && time.Until(s.Expires) > renewBefore
	}
	if s, _ := c.get(); good(s) {
		return s, nil
	}
	// A renewal ends the token before it, so it goes on when whoever asked
	// has gone away, and when the daemon is told to stop.
	d.renewing.Add(1)
	defer d.renewing.Done()
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	s, _ := c.get()
	switch {
	case c.gone || s.Refresh == "":
		return s, errEnded
	case good(s):
		return s, nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	err := tokens(ctx, c.up, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {s.Refresh}}, &s)
	if errors.Is(err, errEnded) {
		s.Access, s.Refresh, s.Expires = "", "", time.Time{}
	} else if err != nil {
		return s, err
	}
	if c.save(s) != nil {
		// The disk is full or broken. The new tokens still work until the
		// vault locks.
		c.mu.Lock()
		c.s = s
		c.mu.Unlock()
		c.setFault(errDisk.Error())
	}
	return s, err
}

// check asks the cluster who the sign-in is.
func (d *daemon) check(ctx context.Context, c *cluster) {
	s, err := d.access(ctx, c, "")
	if err == nil {
		if err = d.whoAmI(ctx, c.up, &s); errors.Is(err, errEnded) {
			if s, err = d.access(ctx, c, s.Access); err == nil {
				err = d.whoAmI(ctx, c.up, &s)
			}
		}
	}
	if now, _ := c.get(); errors.Is(err, errEnded) && now.Refresh == "" {
		c.setFault("") // the tab says that it ended
		return
	}
	if err != nil {
		c.setFault(err.Error())
		return
	}
	c.setFault("")
	// Only who it is: the tokens may be newer than s by now.
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	if now, _ := c.get(); !c.gone && (now.User != s.User || now.Admin != s.Admin) {
		now.User, now.Admin = s.User, s.Admin
		if c.save(now) != nil {
			c.setFault(errDisk.Error())
		}
	}
}

// signOut ends the sign-in at the cluster and forgets the cluster. What the
// vault has goes in any case: told says whether the cluster knows.
func (d *daemon) signOut(ctx context.Context, name string) (told bool, err error) {
	d.mu.Lock()
	c := d.clusters[name]
	delete(d.clusters, name)
	d.mu.Unlock()
	if c == nil {
		return true, nil
	}
	d.cut(name)
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	c.gone = true
	s, _ := c.get()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	told = revoke(ctx, c.up, s.Refresh) == nil
	if err := os.Remove(c.file); err != nil && !errors.Is(err, os.ErrNotExist) {
		// Still in the vault, so it stays in the tab too.
		c.gone = false
		d.mu.Lock()
		d.clusters[name] = c
		d.mu.Unlock()
		return told, errors.New("the sign-in could not be removed from the vault")
	}
	c.up.close()
	return told, nil
}
