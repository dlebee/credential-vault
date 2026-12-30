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

// kevasoRoles are the roles offered, in every namespace, and what they are in
// the approval.
var kevasoRoles = map[string]string{
	"viewer": "can look at what runs there",
	"editor": "can also change what runs there and open shells in it",
}

var (
	kevasoUserRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,38}[a-z0-9])?$`)
	kevasoCARE   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// kevasoAppCall reports whether only the app itself may call method of a Kevaso
// plugin's daemon: after an approval, or, for a call of an integration, the
// vault's supervisor.
func kevasoAppCall(plugin, method string) bool {
	return (plugin == kevasoPlugin || plugin == kevasoAdminPlugin) &&
		(slices.Contains([]string{macSwitchCall, "grantInvite", "dropInvite", "signInWith"}, method) || strings.HasPrefix(method, "cv/"))
}

// kevasoAdminCluster is one Kevaso Admin is signed in to.
type kevasoAdminCluster struct {
	Name, User, CA string
	Servers        []string
	Admin, Ended   bool
}

// kevasoLinkClusters are the clusters Kevaso Admin can invite to. Without the
// official plugin there are none.
func (e *Engine) kevasoLinkClusters(ctx context.Context, vault string, sess *session) ([]kevasoAdminCluster, error) {
	if !e.officialRun(e.plugin(vault, kevasoAdminPlugin)) {
		return nil, nil
	}
	var st struct{ Clusters []kevasoAdminCluster }
	if err := kevasoCall(ctx, sess, kevasoAdminPlugin, "status", nil, &st); err != nil {
		return nil, err
	}
	return slices.DeleteFunc(st.Clusters, func(c kevasoAdminCluster) bool {
		return !c.Admin || c.Ended || len(c.Servers) == 0 || !kevasoClusterRE.MatchString(c.Name) || !kevasoCARE.MatchString(c.CA)
	}), nil
}

// kevasoCall is a call of the app's own to a Kevaso plugin's daemon.
func kevasoCall(ctx context.Context, sess *session, plugin, method string, params, out any) error {
	call, err := protocol.NewRequest(protocol.NumberID(1), method, params)
	if err != nil {
		return err
	}
	resp, err := sess.control.Call(ctx, plugin, kevasoDaemon, call)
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
		return marshalResp(req.ID, map[string]any{"clusters": names}, 0, "")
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
		return nil, errors.New("the role must be viewer or editor")
	}
	if !kevasoUserRE.MatchString(user) {
		return nil, errors.New("a user name here has at most 40 lowercase letters, digits and dashes")
	}
	find := func() (kevasoAdminCluster, error) {
		list, err := e.kevasoLinkClusters(ctx, vault, sess)
		if err != nil {
			return kevasoAdminCluster{}, err
		}
		i := slices.IndexFunc(list, func(c kevasoAdminCluster) bool { return c.Name == cluster })
		if i < 0 {
			return kevasoAdminCluster{}, errors.New("Kevaso Admin is not signed in to that cluster in this vault")
		}
		return list[i], nil
	}
	admin := e.plugin(vault, kevasoAdminPlugin)
	to, err := find()
	if err != nil {
		return nil, err
	}
	if to.User == user {
		return nil, errors.New(user + " is Kevaso Admin's own user, an administrator: choose another name")
	}
	reason := fmt.Sprintf("Let the Kevaso Admin plugin invite user %s to cluster %s as %s, which %s, in every namespace, and the Kevaso plugin sign in as %s in vault %s.", user, cluster, role, can, user, vault)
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
	if err = kevasoCall(ctx, sess, kevasoAdminPlugin, "grantInvite", map[string]any{"id": id, "name": cluster, "user": user, "role": role, "ca": to.CA}, nil); err == nil {
		if err = kevasoCall(ctx, sess, kevasoPlugin, "signInWith", map[string]any{"id": id, "name": cluster, "servers": to.Servers, "ca": to.CA, "user": user}, nil); err != nil {
			err = errors.Join(err, kevasoCall(ctx, sess, kevasoAdminPlugin, "dropInvite", map[string]any{"id": id}, nil))
		}
	}
	if err != nil {
		if len(added) > 0 {
			_, dropErr := e.rules.DropAsked(vault, kevasoPlugin, added)
			err = errors.Join(err, dropErr)
		}
		return nil, err
	}
	if len(added) > 0 {
		e.bump(vault)
	}
	if log, err := e.logFor(vault); err == nil {
		_, _ = log.Append(audit.Entry{Vault: vault, Plugin: kevasoPlugin, Kind: "kevaso.invite", Fields: map[string]string{"cluster": cluster, "user": user, "role": role, "from": kevasoAdminPlugin}})
	}
	return to.Servers, nil
}
