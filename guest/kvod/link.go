package kvod

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// "Sign in with Kevaso Admin": with both plugins in a vault, Kevaso Admin can
// make the invite the Kevaso plugin signs in with. The person approves it in
// the app (core/engine/kevasolink.go). The app then grants that one invite to
// Kevaso Admin's daemon, by an ID, and gives the ID to Kevaso's daemon, which
// asks for the invite over the vault's integration socket. So the code stays
// in the vault, and nobody gets one the app did not grant.

const (
	callInvite     = "v1/invite"      // {id}: {code}
	callInviteDone = "v1/invite-done" // {id, ok}: {left}
	linkNamespace  = "cv/kevaso/"
	adminPlugin    = "kevaso-admin"

	// inviteTTL is how long the cluster takes the code: a sign-in follows at
	// once, and has 90 seconds.
	inviteTTL = "2m"
	// grantFor is how long an approved invite waits to be asked for.
	grantFor  = 2 * time.Minute
	maxGrants = 8
)

// roleAdmin is Kevaso's own role for all of a cluster. The Kevaso plugin takes
// an administrator only this way: chosen in its tab, and named in the approval.
const roleAdmin = "cluster-admin"

// linkRoles are the roles an invite can give, in every namespace.
var linkRoles = []string{"viewer", "editor", roleAdmin}

// linkUserRE is a user's name in such an invite. Kevaso takes more, but the
// name is also part of the role binding's.
var linkUserRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,38}[a-z0-9])?$`)

// grant is one invite the person approved.
type grant struct {
	cluster, user, role, ca string
	until                   time.Time

	mu      sync.Mutex
	asked   bool
	existed bool   // the user was there before
	bound   bool   // the role binding is this grant's
	invited bool   // the cluster was asked for an invite
	left    string // what could not be undone, once it failed
}

func (g *grant) binding() string { return g.user + "-clusterrole-" + g.role } // as kvoadm names it

// allow takes a grant from the app.
func (d *daemon) allow(id, cluster, user, role, ca string) error {
	if !d.Admin || id == "" || !linkUserRE.MatchString(user) || !slices.Contains(linkRoles, role) || ca == "" {
		return errors.New("this invite cannot be made")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, g := range d.grants {
		if time.Now().After(g.until.Add(grantFor)) { // its sign-in is over too
			delete(d.grants, k)
		}
	}
	if d.grants[id] != nil || len(d.grants) >= maxGrants {
		return errors.New("one moment: Kevaso Admin is still busy with the last invites")
	}
	if d.grants == nil {
		d.grants = map[string]*grant{}
	}
	d.grants[id] = &grant{cluster: cluster, user: user, role: role, ca: ca, until: time.Now().Add(grantFor)}
	return nil
}

func (d *daemon) grant(id string) *grant {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.grants[id]
}

// invite makes the invite of a grant, once.
func (d *daemon) invite(ctx context.Context, id string) (code string, err error) {
	g := d.grant(id)
	if g == nil {
		return "", errors.New("nobody approved this invite")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.asked || time.Now().After(g.until) {
		return "", errors.New("this invite was asked for already, or too late")
	}
	g.asked = true
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	c := d.cluster(g.cluster)
	if c == nil || c.fingerprint() != g.ca {
		return "", errors.New("Kevaso Admin is not signed in to " + g.cluster + " any more")
	}
	s, err := d.access(ctx, c, "")
	if err != nil {
		return "", err
	}
	if code, err = makeInvite(ctx, c.up, s, g); err != nil {
		d.undo(g)
	}
	return code, err
}

type binding struct {
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	RoleRef  ref   `json:"roleRef"`
	Subjects []ref `json:"subjects"`
}

type ref struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// makeInvite binds the role and makes the invite, as kvoadm users invite NAME
// --cluster-role ROLE does. An invite switches a disabled user on again and
// leaves an existing user's groups and rights as they are, so only a name with
// nothing beyond the role that was approved is taken.
func makeInvite(ctx context.Context, up *upstream, s saved, g *grant) (string, error) {
	if s.User == g.user {
		return "", errors.New(g.user + " is Kevaso Admin's own user, an administrator: choose another name")
	}
	var users struct {
		Items []struct {
			Name     string   `json:"name"`
			Groups   []string `json:"groups"`
			Disabled bool     `json:"disabled"`
		} `json:"items"`
	}
	if err := call(ctx, up, s, "/admin/users", &users); err != nil {
		return "", err
	}
	for _, u := range users.Items {
		if u.Name != g.user {
			continue
		}
		g.existed = true
		if u.Disabled {
			return "", errors.New(g.user + " is a disabled user in " + g.cluster + ", and an invite would let them in again: choose another name")
		}
		if len(u.Groups) > 0 {
			return "", errors.New(g.user + " is in a group in " + g.cluster + " and would have its rights too: choose another name")
		}
	}
	want, there := ref{"ClusterRole", g.role}, false
	for _, kind := range []string{"clusterrolebindings", "rolebindings"} {
		var list struct {
			Items []binding `json:"items"`
		}
		if err := call(ctx, up, s, "/apis/kevaso/v1/"+kind, &list); err != nil {
			return "", err
		}
		for _, b := range list.Items {
			if kind == "clusterrolebindings" && b.Metadata.Name == g.binding() && (b.RoleRef != want || !slices.Contains(b.Subjects, ref{"User", g.user})) {
				return "", errors.New(g.cluster + " has another cluster role binding named " + g.binding() + ": choose another name")
			}
			if !slices.Contains(b.Subjects, ref{"User", g.user}) {
				continue
			}
			if kind != "clusterrolebindings" || b.RoleRef != want {
				return "", errors.New(g.user + " has other rights in " + g.cluster + " already: choose another name")
			}
			there = true
		}
	}
	// The approval says what the role can do: only Kevaso's own of that name.
	var role struct {
		Metadata struct {
			Labels map[string]string `json:"labels"`
		} `json:"metadata"`
	}
	if err := call(ctx, up, s, "/apis/kevaso/v1/clusterroles/"+g.role, &role); err != nil || role.Metadata.Labels["kevaso.com/builtin"] != "true" {
		return "", errors.New(g.cluster + " does not have Kevaso's own role " + g.role)
	}
	if !there {
		status, err := send(ctx, up, s, http.MethodPost, "/apis/kevaso/v1/clusterrolebindings", map[string]any{
			"apiVersion": "kevaso/v1", "kind": "ClusterRoleBinding", "metadata": map[string]string{"name": g.binding()},
			"roleRef": want, "subjects": []ref{{"User", g.user}}}, nil)
		// Without an answer it can be there all the same.
		g.bound = err != nil || status/100 == 2
		if err != nil {
			return "", err
		}
		if !g.bound {
			return "", fmt.Errorf("%s did not take the role %s for %s (%d)", g.cluster, g.role, g.user, status)
		}
	}
	var out struct {
		User string `json:"user"`
		Code string `json:"code"`
		CA   string `json:"caFingerprint"`
	}
	g.invited = true
	status, err := send(ctx, up, s, http.MethodPost, "/admin/invites", map[string]string{"user": g.user, "ttl": inviteTTL}, &out)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		g.invited = false
		return "", fmt.Errorf("%s did not make the invite (%d)", g.cluster, status)
	}
	if out.User != g.user || out.CA != g.ca || !strings.HasPrefix(out.Code, invitePrefix) || len(out.Code) > maxInvite {
		return "", errors.New("the invite " + g.cluster + " made is not the one that was asked for")
	}
	return out.Code, nil
}

// settle ends a grant whose sign-in is over. When that failed it takes the
// role away again, and says what is left in the cluster.
func (d *daemon) settle(id string, ok bool) (left string) {
	g := d.grant(id)
	if g == nil {
		return ""
	}
	g.mu.Lock() // waits for an invite that is being made
	defer g.mu.Unlock()
	g.asked = true
	if !ok {
		d.undo(g)
	}
	d.mu.Lock()
	delete(d.grants, id)
	d.mu.Unlock()
	return g.left
}

// undo takes back what a grant made. The caller holds g.mu.
func (d *daemon) undo(g *grant) {
	if g.left != "" {
		return
	}
	var left []string
	if g.bound {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		gone := false
		if c := d.cluster(g.cluster); c != nil {
			if s, err := d.access(ctx, c, ""); err == nil {
				status, err := send(ctx, c.up, s, http.MethodDelete, "/apis/kevaso/v1/clusterrolebindings/"+g.binding(), nil, nil)
				gone = err == nil && (status/100 == 2 || status == http.StatusNotFound)
			}
		}
		if gone {
			g.bound = false
		} else {
			left = append(left, "the cluster role binding "+g.binding()+", which you can delete with kvoadm kvo delete clusterrolebinding "+g.binding())
		}
	}
	if g.invited {
		if !g.existed {
			left = append(left, "the user "+g.user+", without a sign-in")
		}
		left = append(left, "the invite, if it was not used: nobody has seen it, and it ends by itself in 2 minutes")
	}
	if len(left) > 0 {
		g.left = "Left in " + g.cluster + ": " + strings.Join(left, "; ") + "."
	}
}

// send is a request of the daemon's own that changes something. An answer
// other than 2xx is its status, and its text goes nowhere.
func send(ctx context.Context, up *upstream, s saved, method, path string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+s.Access)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := up.client().Do(req)
	if err != nil {
		return 0, errUnreachable
	}
	defer resp.Body.Close()
	if out != nil && resp.StatusCode/100 == 2 && json.NewDecoder(io.LimitReader(resp.Body, maxReply)).Decode(out) != nil {
		return 0, errUnreachable
	}
	return resp.StatusCode, nil
}

// signInWith is the Kevaso plugin's side: it signs in to t as user with the
// invite the app granted as id.
func (d *daemon) signInWith(ctx context.Context, id string, t target, user string) error {
	if d.Admin || d.integration == "" || id == "" || user == "" || !nameRE.MatchString(t.Name) || len(t.Servers) == 0 || len(t.Servers) > maxServers || t.fingerprint == "" || !slices.Contains(linkRoles, t.role) {
		return errors.New("this sign-in cannot be made")
	}
	if d.cluster(t.Name) != nil {
		return errors.New("Kevaso is signed in to " + t.Name + " already: sign out of it first")
	}
	t.user = user
	if err := d.room(t.Name); err != nil {
		return err
	}
	if !d.start(ctx, "signInDone", func() {
		asked := false
		err := d.signInTo(ctx, t, func(ctx context.Context) (string, error) {
			asked = true
			var got struct {
				Code string `json:"code"`
			}
			err := d.askPlugin(ctx, adminPlugin, "Kevaso Admin", callInvite, map[string]any{"id": id}, &got)
			return got.Code, err
		})
		var end struct {
			Left string `json:"left"`
		}
		told := d.askPlugin(context.WithoutCancel(ctx), adminPlugin, "Kevaso Admin", callInviteDone, map[string]any{"id": id, "ok": err == nil}, &end)
		switch {
		case err == nil:
		case end.Left != "":
			err = errors.New(sentence(err) + " " + end.Left)
		case asked && told != nil:
			err = errors.New(sentence(err) + " Kevaso Admin did not say what is left in " + t.Name + ": look for the user " + user + " and their role with kvoadm.")
		}
		d.mu.Lock()
		d.fault, d.linked = "", id
		if err != nil {
			d.fault = err.Error()
		}
		d.mu.Unlock()
	}) {
		return errBusy
	}
	return nil
}

func sentence(err error) string { return strings.TrimSuffix(err.Error(), ".") + "." }

// askPlugin calls the daemon of another plugin, to, through the vault's
// supervisor, which lets only this plugin make these calls. No error has the
// code of an invite: the answer with it is not an error.
func (d *daemon) askPlugin(ctx context.Context, to, title, call string, params map[string]any, out any) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	away := errors.New(title + " did not answer in this vault")
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", d.integration)
	if err != nil {
		return away
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	raw, err := json.Marshal(map[string]any{"id": 1, "to": to, "call": call, "params": params})
	if err != nil {
		return err
	}
	if _, err := c.Write(append(raw, '\n')); err != nil {
		return away
	}
	line, err := bufio.NewReader(io.LimitReader(c, maxControlLine)).ReadBytes('\n')
	if err != nil {
		return away
	}
	var resp struct {
		Result json.RawMessage `json:"result"`
		Error  *rpcError       `json:"error"`
	}
	if json.Unmarshal(line, &resp) != nil {
		return away
	}
	if resp.Error != nil {
		// The supervisor puts the plugin's ID in front of what it said.
		if why, ok := strings.CutPrefix(resp.Error.Message, to+": "); ok {
			return errors.New(why)
		}
		return away
	}
	if json.Unmarshal(resp.Result, out) != nil {
		return away
	}
	return nil
}
