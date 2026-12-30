package engine

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// "Sign in with Kevaso Admin", in the Kevaso plugin's tab. With both official
// plugins in a vault, Kevaso Admin can make the invite that Kevaso signs in
// with. The person approves it once; the app writes that text from values it
// checked itself. Only then does it grant Kevaso Admin's daemon that one invite
// and tell Kevaso's daemon to use it (guest/kvod/link.go). The code goes from
// daemon to daemon inside the vault: the app never has it.

// kevasoRoles are the roles offered, and what they are in the approval.
var kevasoRoles = map[string]string{
	"viewer":        "can look at what runs there, in every namespace",
	"editor":        "can also change what runs there and open shells in it, in every namespace",
	kevasoRoleAdmin: "can do anything there",
}

// kevasoRoleAdmin is Kevaso's own role for all of a cluster.
const kevasoRoleAdmin = "cluster-admin"

var (
	kevasoUserRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,38}[a-z0-9])?$`)
	kevasoCARE   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// kevasoAppCall reports whether only the app itself may call method of a Kevaso
// plugin's daemon: after an approval, or, for a call of an integration, the
// vault's supervisor.
func kevasoAppCall(plugin, method string) bool {
	return (plugin == kevasoPlugin || plugin == kevasoAdminPlugin) &&
		(slices.Contains([]string{macSwitchCall, "grantInvite", "dropInvite", "signInWith", "signInOverSSH", "addressesOpen", "signInUndone"}, method) || strings.HasPrefix(method, "cv/"))
}

// kevasoCluster is one a Kevaso plugin is signed in to.
type kevasoCluster struct {
	Name, User, CA string
	Servers        []string
	Admin, Ended   bool
	Machine        *kevasoMachine // Kevaso Admin: the control plane it signed in through
}

// kevasoStatus is what a Kevaso plugin's daemon says.
type kevasoStatus struct {
	Clusters []kevasoCluster
	Busy     bool
	Error    string // of the last sign-in
	Link     string // the last sign-in the app started that is over
}

// kevasoLinkStarted is a sign-in with Kevaso Admin the daemons are at.
type kevasoLinkStarted struct {
	id     string
	added  []string // addresses it made Kevaso's too
	fields map[string]string
}

// kevasoLinkClusters are the clusters Kevaso Admin can invite to. Without the
// official plugin there are none.
func (e *Engine) kevasoLinkClusters(ctx context.Context, vault string, sess *session) ([]kevasoCluster, error) {
	if !e.officialRun(e.plugin(vault, kevasoAdminPlugin)) {
		return nil, nil
	}
	var st kevasoStatus
	if err := kevasoCall(ctx, sess, kevasoAdminPlugin, "status", nil, &st); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(st.Clusters, func(c kevasoCluster) bool {
		return !c.Admin || c.Ended || len(c.Servers) == 0 || !kevasoClusterRE.MatchString(c.Name) || !kevasoCARE.MatchString(c.CA)
	}), nil
}

// kevasoCall is a call of the app's own to a Kevaso plugin's daemon.
func kevasoCall(ctx context.Context, sess *session, plugin, method string, params, out any) error {
	return appCall(ctx, sess, plugin, kevasoDaemon, method, params, out)
}

// kevasoIdle is a plugin's status when it is not busy, or after 5 seconds.
// Busy is mostly a look at the clusters that this very question began.
func (e *Engine) kevasoIdle(ctx context.Context, sess *session, plugin string, st *kevasoStatus) error {
	for end := time.Now().Add(5 * time.Second); ; {
		*st = kevasoStatus{}
		if err := kevasoCall(ctx, sess, plugin, "status", nil, st); err != nil {
			return err
		}
		if !st.Busy || time.Now().After(end) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// appCall is a call of the app's own to a plugin's daemon.
func appCall(ctx context.Context, sess *session, plugin, daemon, method string, params, out any) error {
	call, err := protocol.NewRequest(protocol.NumberID(1), method, params)
	if err != nil {
		return err
	}
	resp, err := sess.control.Call(ctx, plugin, daemon, call)
	if err != nil {
		return err
	}
	if resp.Error != nil {
		return errors.New(resp.Error.Message)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(resp.Result, out)
}

// hostKevasoAdmin answers the Kevaso tab: get lists the clusters it can offer,
// signIn asks the person and starts the sign-in.
func (e *Engine) hostKevasoAdmin(ctx context.Context, vault string, run *pluginRun, req protocol.Request) (json.RawMessage, error) {
	var p struct {
		Op      string `json:"op"`
		Cluster string `json:"cluster"`
		User    string `json:"user"`
		Role    string `json:"role"`
	}
	if json.Unmarshal(req.Params, &p) != nil || p.Op != "get" && p.Op != "signIn" {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "invalid kevasoAdmin params")
	}
	fail := func(err error) (json.RawMessage, error) {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, strings.ReplaceAll(err.Error(), "\n", ". "))
	}
	sess := e.session(vault)
	if sess == nil {
		return fail(errors.New("vault is locked"))
	}
	if p.Op == "get" {
		list, err := e.kevasoLinkClusters(ctx, vault, sess)
		if err != nil {
			return fail(err)
		}
		names := []string{}
		for _, c := range list {
			names = append(names, c.Name)
		}
		// tag ends the user name the tab proposes: a cluster keeps the name of
		// every user it ever had.
		return marshalResp(req.ID, map[string]any{"clusters": names, "tag": strings.ToLower(rand.Text()[:4])}, 0, "")
	}
	servers, err := e.kevasoLink(ctx, vault, sess, run, p.Cluster, p.User, p.Role)
	if err != nil {
		return fail(err)
	}
	return marshalResp(req.ID, map[string]any{"servers": servers}, 0, "")
}

func (e *Engine) kevasoLink(ctx context.Context, vault string, sess *session, run *pluginRun, cluster, user, role string) ([]string, error) {
	can := kevasoRoles[role]
	if can == "" {
		return nil, errors.New("the role must be viewer, editor or cluster-admin")
	}
	if !kevasoUserRE.MatchString(user) {
		return nil, errors.New("a user name here has at most 40 lowercase letters, digits and dashes")
	}
	find := func() (kevasoCluster, error) {
		list, err := e.kevasoLinkClusters(ctx, vault, sess)
		if err != nil {
			return kevasoCluster{}, err
		}
		i := slices.IndexFunc(list, func(c kevasoCluster) bool { return c.Name == cluster })
		if i < 0 {
			return kevasoCluster{}, errors.New("Kevaso Admin is not signed in to that cluster in this vault")
		}
		return list[i], nil
	}
	admin := e.plugin(vault, kevasoAdminPlugin)
	to, err := find()
	if err != nil {
		return nil, err
	}
	var mine kevasoStatus
	if err := e.kevasoIdle(ctx, sess, kevasoPlugin, &mine); err != nil {
		return nil, err
	}
	if slices.ContainsFunc(mine.Clusters, func(c kevasoCluster) bool { return c.Name == cluster }) {
		return nil, errors.New("Kevaso is signed in to " + cluster + " already: sign out of it first")
	}
	if mine.Busy {
		return nil, errors.New("Kevaso is still busy: try again in a moment")
	}
	if to.User == user {
		return nil, errors.New(user + " is Kevaso Admin's own user, an administrator: choose another name")
	}
	reason := fmt.Sprintf("Let the Kevaso Admin plugin invite user %s to cluster %s as %s, which %s, and the Kevaso plugin sign in as %s in vault %s.", user, cluster, role, can, user, vault)
	if role == kevasoRoleAdmin {
		e.kevasoMu.Lock()
		_, on := e.kevasoClusters(vault)
		e.kevasoMu.Unlock()
		if on {
			reason += " kvo in Terminal is on, so any program can too."
		}
	}
	if utf8.RuneCountInString(reason) > biometric.MaxReasonLen {
		return nil, errors.New("these names are too long to show in the approval")
	}
	if err := e.approveUse(ctx, vault, reason); err != nil {
		return nil, err
	}
	// The person took their time: it must still be the same vault, plugins and
	// cluster.
	if e.session(vault) != sess {
		return nil, errors.New("vault is locked")
	}
	now, err := find()
	if err != nil {
		return nil, err
	}
	if e.plugin(vault, kevasoPlugin) != run || e.plugin(vault, kevasoAdminPlugin) != admin || now.CA != to.CA || !slices.Equal(now.Servers, to.Servers) {
		return nil, errors.New("the cluster or a plugin changed meanwhile: try again")
	}
	added, err := e.rules.ShareAddresses(vault, kevasoAdminPlugin, kevasoPlugin, kevasoDaemon, to.Servers, "Sign in to Kevaso cluster "+cluster+" with Kevaso Admin")
	if err != nil {
		return nil, err
	}
	id := rand.Text()
	started := &kevasoLinkStarted{id: id, added: added, fields: map[string]string{"cluster": cluster, "user": user, "role": role, "from": kevasoAdminPlugin}}
	run.link.Store(started)
	if len(added) > 0 {
		e.bump(vault)
	}
	e.auditKevasoLink(vault, "started", started.fields)
	if err = kevasoCall(ctx, sess, kevasoAdminPlugin, "grantInvite", map[string]any{"id": id, "name": cluster, "user": user, "role": role, "ca": to.CA}, nil); err == nil {
		if err = kevasoCall(ctx, sess, kevasoPlugin, "signInWith", map[string]any{"id": id, "name": cluster, "servers": to.Servers, "ca": to.CA, "user": user, "role": role}, nil); err != nil {
			err = errors.Join(err, kevasoCall(ctx, sess, kevasoAdminPlugin, "dropInvite", map[string]any{"id": id}, nil))
		}
	}
	if err != nil {
		if run.link.CompareAndSwap(started, nil) { // its end is not told yet
			e.auditKevasoLink(vault, "failed", started.fields)
			err = errors.Join(err, e.kevasoUnshare(vault, added))
		}
		return nil, err
	}
	return to.Servers, nil
}

// kevasoLinkDone is for the end of a sign-in, as Kevaso's daemon tells it. A
// sign-in with Kevaso Admin is written down, and when it failed the addresses
// it was given are taken back. When the vault locks first nothing is told: the
// activity then has only the start, and the addresses stay Kevaso's.
func (e *Engine) kevasoLinkDone(vault string, run *pluginRun, params json.RawMessage) {
	var st kevasoStatus
	started := run.link.Load()
	if started == nil || json.Unmarshal(params, &st) != nil || st.Link != started.id || !run.link.CompareAndSwap(started, nil) {
		return
	}
	if st.Error == "" {
		e.auditKevasoLink(vault, "done", started.fields)
		return
	}
	e.auditKevasoLink(vault, "failed", started.fields)
	left := slices.DeleteFunc(started.added, func(host string) bool {
		return slices.ContainsFunc(st.Clusters, func(c kevasoCluster) bool { return slices.Contains(c.Servers, host) })
	})
	if err := e.kevasoUnshare(vault, left); err != nil {
		e.appendLog(LogLine{Vault: vault, Plugin: kevasoPlugin, Level: "error", Message: "the address of a sign-in that failed: " + err.Error()})
	}
}

// kevasoUnshare takes addresses away from Kevaso again. Kevaso Admin keeps
// them.
func (e *Engine) kevasoUnshare(vault string, hosts []string) error {
	if len(hosts) == 0 {
		return nil
	}
	dropped, err := e.rules.DropAsked(vault, kevasoPlugin, hosts)
	if len(dropped) > 0 {
		e.bump(vault)
		_ = e.egress.Recheck(vault)
	}
	return err
}

// kevasoAdminsNote is what the approval of kvo in Terminal adds when a sign-in
// is an administrator's.
func (e *Engine) kevasoAdminsNote(ctx context.Context, vault string) (string, error) {
	sess := e.session(vault)
	if sess == nil { // the daemon cannot be told of the switch either
		return "", nil
	}
	var st kevasoStatus
	if err := kevasoCall(ctx, sess, kevasoPlugin, "status", nil, &st); err != nil {
		return "", err
	}
	n := 0
	for _, c := range st.Clusters {
		if c.Admin {
			n++
		}
	}
	if n == 0 {
		return "", nil
	}
	return fmt.Sprintf(" As administrator in %d of them, it can do anything there.", n), nil
}

func (e *Engine) auditKevasoLink(vault, what string, fields map[string]string) {
	if log, err := e.logFor(vault); err == nil {
		_, _ = log.Append(audit.Entry{Vault: vault, Plugin: kevasoPlugin, Kind: "kevaso.link." + what, Fields: fields})
	}
}
