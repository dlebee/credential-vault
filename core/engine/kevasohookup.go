package engine

import (
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/dlebee/credential-vault/core/device"
	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// Kevaso's "Use on this Mac" hookup: every cluster the vault is signed in to
// becomes a proxied context of kvo, named <vault>/<cluster>. Such a context
// has no credential, only the socket of the vault's kvo channel (Kevaso ADR
// 0016). The vault puts the sign-in in (plugins/kevaso/kvod/proxy.go).
//
// The contexts are in a file of the app's own, one per vault and plugin, in
// the folder where kvo looks for those of other programs: ~/.kevaso/config.d. The
// person's config is not touched. While the switch is on the contexts follow
// the vault's clusters, which the approval says.
//
// The switch is on when the app's record, <root>/kevaso/<vault>.json, says so
// and carries a MAC made with the state key: a record another program wrote
// reads as off, and so does one of an earlier vault of that name, and every
// record before an unlock has put the key in memory. The app itself tells the daemon, which serves nothing while it is
// off; plugin.wasm cannot (hostDaemon).

const (
	kevasoPlugin    = "kevaso"
	kevasoDaemon    = "kvod"
	kevasoRecordMAC = "kvo in Terminal"
)

// kevasoClusterRE is a cluster's name in the vault. The plugin sends it, so it
// is checked here: it becomes a context's name.
var kevasoClusterRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,61}[a-z0-9])?$`)

const kevasoMaxClusters = 32

type kevasoRecord struct {
	Clusters []string `json:"clusters"`
	MAC      string   `json:"mac,omitempty"`
}

func (e *Engine) kevasoRecordPath(vault string) string {
	return filepath.Join(e.root, "kevaso", vault+".json")
}

func (e *Engine) kevasoMAC(vault string, clusters []string) (string, error) {
	if e.keys == nil {
		return "", nil
	}
	instance, err := e.vaults.Instance(vault)
	if err != nil {
		return "", err
	}
	return e.keys.Sum(kevasoRecordMAC, statemac.Fields(append([]string{kevasoRecordMAC, vault, instance}, clusters...)...))
}

// kevasoClusters are the clusters the switch is on with, or false when it is
// off. The caller holds kevasoMu.
func (e *Engine) kevasoClusters(vault string) ([]string, bool) {
	if e.kevasoOffs[vault] {
		return nil, false
	}
	raw, err := os.ReadFile(e.kevasoRecordPath(vault))
	var rec kevasoRecord
	if err != nil || len(raw) > 16<<10 || json.Unmarshal(raw, &rec) != nil {
		return nil, false
	}
	mac, err := e.kevasoMAC(vault, rec.Clusters)
	if err != nil || !hmac.Equal([]byte(mac), []byte(rec.MAC)) {
		return nil, false
	}
	return rec.Clusters, true
}

func (e *Engine) setKevasoClusters(vault string, clusters []string) error {
	mac, err := e.kevasoMAC(vault, clusters)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(kevasoRecord{Clusters: clusters, MAC: mac})
	if err != nil {
		return err
	}
	return hookupWrite(e.kevasoRecordPath(vault), raw)
}

// kevasoFile is the file with kvo's contexts for this plugin in vault.
func kevasoFile(home, vault string) string {
	return filepath.Join(home, ".kevaso", "config.d", "credential-vault-"+vault+"-"+kevasoPlugin+".yaml")
}

// kevasoContexts writes the vault's file.
func (e *Engine) kevasoContexts(vault, home string, clusters []string) error {
	type proxy struct {
		Socket  string `yaml:"socket"`
		Cluster string `yaml:"cluster"`
	}
	type context struct {
		Proxy proxy `yaml:"proxy"`
	}
	all := map[string]context{}
	for _, c := range clusters {
		all[vault+"/"+c] = context{proxy{filepath.Join(e.root, "sockets", vault, kevasoPlugin, "kvo.sock"), c}}
	}
	body, err := yaml.Marshal(map[string]any{"contexts": all})
	if err != nil {
		return err
	}
	body = append([]byte("# Written by Credential Vault. Switch it off in vault "+vault+"'s Kevaso tab.\n"), body...)
	return e.inHome(func() error { return hookupWrite(kevasoFile(home, vault), body) })
}

// kevasoTell gives the vault's daemon the state of the switch.
func (e *Engine) kevasoTell(ctx context.Context, vault string, on bool) error {
	now, err := e.tellSwitch(ctx, vault, kevasoPlugin, kevasoDaemon, switchWord{On: on})
	if err == nil && now != on {
		err = errors.New("the vault did not take the switch")
	}
	return err
}

func (e *Engine) kevasoMacHookup(vault, home string, p macHookupParams, req protocol.Request, approve func(reason string) error, tell func(on bool) error) (json.RawMessage, error) {
	fail := func(err error) (json.RawMessage, error) {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	if len(p.Clusters) > kevasoMaxClusters || slices.ContainsFunc(p.Clusters, func(c string) bool { return !kevasoClusterRE.MatchString(c) }) {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "invalid macHookup params")
	}
	e.kevasoMu.Lock()
	defer e.kevasoMu.Unlock()
	file := tildePath(kevasoFile(home, vault), home)
	clusters, on := e.kevasoClusters(vault)
	switch p.Op {
	case "get":
	case "on":
		if len(p.Clusters) == 0 {
			return fail(errors.New("sign in to a cluster first"))
		}
		if !on {
			if err := approve(fmt.Sprintf("Let kvo on "+device.This+" use the Kevaso clusters of vault %s, also ones you sign in to later: the app adds them in %s.", vault, file)); err != nil {
				return fail(err)
			}
			delete(e.kevasoOffs, vault)
			e.auditHookup(vault, kevasoPlugin, "on", file)
		}
		clusters, on = p.Clusters, true
	case "sync":
		// The vault was signed in to a cluster, or out of one.
		if on {
			clusters = p.Clusters
		}
	case "off":
		// The daemon first: whatever fails after that, kvo is off.
		err := errors.Join(tell(false), e.kevasoOff(vault, home))
		if err != nil {
			return fail(err)
		}
		clusters, on = nil, false
	default:
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "op must be get, on, sync or off")
	}
	state, names := "off", []string{}
	if on {
		slices.Sort(clusters)
		if err := errors.Join(e.setKevasoClusters(vault, clusters), e.kevasoContexts(vault, home, clusters)); err != nil {
			return fail(err)
		}
		state = "on"
		for _, c := range clusters {
			names = append(names, vault+"/"+c)
		}
	}
	if err := tell(on); err != nil {
		return fail(err)
	}
	return marshalResp(req.ID, map[string]any{"state": state, "file": file, "contexts": names}, 0, "")
}

// kevasoOff removes the record and then the contexts. When the record cannot
// be removed it is emptied, and the switch stays off until it is approved
// again in any case. The caller holds kevasoMu.
func (e *Engine) kevasoOff(vault, home string) error {
	if e.kevasoOffs == nil {
		e.kevasoOffs = map[string]bool{}
	}
	e.kevasoOffs[vault] = true
	record := e.kevasoRecordPath(vault)
	_, err := os.Lstat(record)
	there := err == nil
	gone := hookupRemove(record)
	if gone != nil && os.Truncate(record, 0) != nil {
		_ = os.Chmod(record, 0o600)
		if os.Truncate(record, 0) != nil {
			gone = fmt.Errorf("%w. kvo is off until the app starts again: remove that file to keep it off", gone)
		}
	}
	err = errors.Join(gone,
		e.inHome(func() error { return hookupRemove(kevasoFile(home, vault)) }))
	if there && err == nil {
		e.auditHookup(vault, kevasoPlugin, "off", tildePath(kevasoFile(home, vault), home))
	}
	return err
}

// kevasoHookupDrop turns the switch off because Kevaso or the vault itself is
// being removed.
func (e *Engine) kevasoHookupDrop(vault string) error {
	home, err := e.hookupHome()
	if err != nil {
		return err
	}
	e.kevasoMu.Lock()
	defer e.kevasoMu.Unlock()
	return e.kevasoOff(vault, home)
}

// kevasoVaults are the vaults with a record of the switch.
func (e *Engine) kevasoVaults() []string {
	found, _ := filepath.Glob(filepath.Join(e.root, "kevaso", "*.json"))
	var out []string
	for _, f := range found {
		out = append(out, strings.TrimSuffix(filepath.Base(f), ".json"))
	}
	return out
}
