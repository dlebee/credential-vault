package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/dlebee/credential-vault/core/device"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// Kevaso Admin's switch, "Use this sign-in for kvoadm in Terminal". kvoadm
// works from a cluster's folder, the one with cluster.yaml. For a folder that
// is named in ~/.kevaso/clusters.d it sends its requests to a proxy instead of
// signing in itself: here the socket of the vault's kvoadm channel, and the
// vault puts the sign-in in (guest/kvod/proxy.go). The app writes one file
// there per vault. It has the folder, the CA's fingerprint and the socket, and
// nothing secret. The person's own files are not touched. A cluster that kvoadm
// has no folder for gets one from the app (kevasoAdminNew).
//
// An administrator's sign-in can do anything in its cluster, so this switch
// differs from Kevaso's (kevasohookup.go):
//
//   - It is on for one cluster and one folder at a time, and the approval names
//     both. The CA in the folder must be the one the vault signed in to.
//   - It ends with every lock, however the vault locks, and with the app. What
//     was approved since the vault opened is in the app's memory only
//     (kevasoAdminOn), so no file can add to it. <root>/kevaso-admin/<vault>.json
//     says only that kvoadm's file is to be removed after a crash.
//   - Without a new approval it can only shrink: a sign-out takes its cluster
//     away, and the daemon, which starts with the switch off, is told again
//     what is left (kevasoAdminRetell).

const (
	kevasoAdminPlugin = "kevaso-admin"
	// kevasoAdminMaxYAML is the largest cluster.yaml kvoadm reads.
	kevasoAdminMaxYAML = 1 << 20
)

// kevasoAdminUse is one cluster the switch is on for.
type kevasoAdminUse struct {
	Cluster string // its name in the vault
	Dir     string // the cluster's folder
	Name    string // its name in the folder's cluster.yaml
	CA      string // the fingerprint of its CA
}

// kevasoAdminVault is what the switch needs of the open vault.
type kevasoAdminVault struct {
	approve func(reason string) error
	cas     func() (map[string]string, error) // the clusters signed in to, and their CAs
	about   func(cluster string) (servers []string, cert string, err error)
	tell    func(w switchWord) (bool, error)
	open    func() bool // it has not locked since the request came
}

func (e *Engine) kevasoAdminRecordPath(vault string) string {
	return filepath.Join(e.root, "kevaso-admin", vault+".json")
}

// kevasoAdminFile is the file that sends kvoadm to vault.
func kevasoAdminFile(home, vault string) string {
	return filepath.Join(home, ".kevaso", "clusters.d", "credential-vault-"+vault+".yaml")
}

type kvoadmProxy struct {
	Socket  string `yaml:"socket"`
	Cluster string `yaml:"cluster"`
}

type kvoadmCluster struct {
	Dir   string      `yaml:"dir"`
	CA    string      `yaml:"ca"`
	Proxy kvoadmProxy `yaml:"proxy"`
}

type kvoadmClusters struct {
	Clusters map[string]kvoadmCluster `yaml:"clusters"`
}

// kevasoAdminOurs reports whether the file at path is there, and whether it is
// this app's: another one, with vaults elsewhere, can have a vault of the same
// name.
func (e *Engine) kevasoAdminOurs(path string) (there, ours bool) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, false
	}
	var f kvoadmClusters
	if err != nil || yaml.Unmarshal(raw, &f) != nil {
		return true, false
	}
	for _, c := range f.Clusters {
		if !strings.HasPrefix(c.Proxy.Socket, filepath.Join(e.root, "sockets")+string(filepath.Separator)) {
			return true, false
		}
	}
	return true, len(f.Clusters) > 0
}

// kevasoAdminWrite writes the vault's file.
func (e *Engine) kevasoAdminWrite(vault, home string, uses []kevasoAdminUse) error {
	all := kvoadmClusters{Clusters: map[string]kvoadmCluster{}}
	for _, u := range uses {
		all.Clusters[u.Name] = kvoadmCluster{u.Dir, u.CA, kvoadmProxy{filepath.Join(e.root, "sockets", vault, kevasoAdminPlugin, "kvoadm.sock"), u.Cluster}}
	}
	body, err := yaml.Marshal(all)
	if err != nil {
		return err
	}
	body = append([]byte("# Written by Credential Vault, which removes it when vault "+vault+" locks.\n"), body...)
	path := kevasoAdminFile(home, vault)
	return e.inHome(func() error {
		if there, ours := e.kevasoAdminOurs(path); there && !ours {
			return fmt.Errorf("%s is not this app's: remove it first", tildePath(path, home))
		}
		return hookupWrite(path, body)
	})
}

// kevasoAdminFolder reads what kvoadm goes by in a cluster's folder: the
// cluster's name and its CA.
func (e *Engine) kevasoAdminFolder(folder, home string) (u kevasoAdminUse, err error) {
	folder = strings.TrimSpace(folder)
	if folder == "~" || strings.HasPrefix(folder, "~") && os.IsPathSeparator(folder[1]) {
		folder = filepath.Join(home, folder[1:])
	}
	// The approval shows it, so it must read as what it is.
	if !filepath.IsAbs(folder) || strings.ContainsFunc(folder, func(r rune) bool { return r == '"' || r == utf8.RuneError || !unicode.IsPrint(r) }) {
		return u, errors.New("give the cluster folder's full path, such as ~/.kevaso/clusters/home")
	}
	u.Dir = filepath.Clean(folder)
	file := filepath.Join(u.Dir, "cluster.yaml")
	var raw []byte
	err = e.inHome(func() error {
		fi, err := os.Stat(file)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > kevasoAdminMaxYAML {
			return errors.New("not a cluster's folder")
		}
		f, err := os.Open(file)
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		raw, err = io.ReadAll(io.LimitReader(f, kevasoAdminMaxYAML))
		return err
	})
	if err != nil {
		return u, fmt.Errorf("no cluster.yaml that can be read in %s: choose the folder kvoadm uses for the cluster", tildePath(u.Dir, home))
	}
	var c struct {
		Cluster string `yaml:"cluster"`
		CA      string `yaml:"ca"`
	}
	if yaml.Unmarshal(raw, &c) != nil || !kevasoClusterRE.MatchString(c.Cluster) {
		return u, fmt.Errorf("the cluster.yaml in %s has no cluster name", tildePath(u.Dir, home))
	}
	u.Name = c.Cluster
	for rest := []byte(c.CA); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		sum := fmt.Sprintf("sha256:%x", sha256.Sum256(block.Bytes))
		if block.Type != "CERTIFICATE" || u.CA != "" && u.CA != sum {
			u.CA = ""
			break
		}
		u.CA = sum
	}
	if u.CA == "" {
		return u, fmt.Errorf("the cluster.yaml in %s has no CA to compare with the vault's", tildePath(u.Dir, home))
	}
	return u, nil
}

// kevasoAdminNew is what goes in the cluster's folder, when folder is where
// kvoadm looks for the cluster and has nothing in it: nobody needs to have set
// kvoadm up on this computer first. It has what the vault signed in to, nothing
// secret, and stays when the switch goes off. nil is for a folder that is the
// person's, or a plugin that does not say enough.
func (e *Engine) kevasoAdminNew(folder, home, cluster, ca string, v kevasoAdminVault) (u kevasoAdminUse, body []byte, err error) {
	dir := filepath.Join(home, ".kevaso", "clusters", cluster)
	if folder = strings.TrimSpace(folder); folder != "~/.kevaso/clusters/"+cluster && filepath.Clean(folder) != dir || ca == "" {
		return u, nil, nil
	}
	empty := true
	if err := e.inHome(func() error {
		for _, name := range []string{"cluster.yaml", "local.yaml"} {
			if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
				empty = false
			}
		}
		return nil
	}); err != nil || !empty {
		return u, nil, err
	}
	servers, cert, err := v.about(cluster)
	if err != nil || len(servers) == 0 {
		return u, nil, err
	}
	for i, s := range servers {
		at, err := url.Parse("https://" + s)
		if err != nil || at.Host != s || at.Port() == "" {
			return u, nil, fmt.Errorf("cluster %s has an address that cannot be used", cluster)
		}
		servers[i] = at.String()
	}
	block, rest := pem.Decode([]byte(cert))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 || fmt.Sprintf("sha256:%x", sha256.Sum256(block.Bytes)) != ca {
		return u, nil, nil
	}
	body, err = yaml.Marshal(struct {
		Cluster string `yaml:"cluster"`
		Server  string `yaml:"server"`
		CA      string `yaml:"ca"`
	}{cluster, strings.Join(servers, ","), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}))})
	return kevasoAdminUse{Dir: dir, Name: cluster, CA: ca}, body, err
}

// kevasoAdminTaken reports why u cannot be switched on: kvoadm refuses a folder
// with two proxies, and one file cannot have a cluster's name twice. The caller
// holds kevasoAdminMu.
func (e *Engine) kevasoAdminTaken(vault, home string, u kevasoAdminUse) error {
	for v := range e.kevasoAdminOn {
		for _, old := range e.kevasoAdminOn[v] {
			if v == vault && old.Cluster == u.Cluster {
				continue
			}
			same := false
			_ = e.inHome(func() error {
				a, errA := os.Stat(old.Dir)
				b, errB := os.Stat(u.Dir)
				same = errA == nil && errB == nil && os.SameFile(a, b)
				return nil
			})
			if same || v == vault && old.Name == u.Name {
				return fmt.Errorf("kvoadm already uses cluster %s of vault %s for %s: switch that off first", old.Cluster, v, tildePath(old.Dir, home))
			}
		}
	}
	return nil
}

func (e *Engine) kevasoAdminMacHookup(vault, home string, p macHookupParams, req protocol.Request, v kevasoAdminVault) (json.RawMessage, error) {
	fail := func(err error) (json.RawMessage, error) {
		// An answer's text is one line, and joined errors are on several.
		return marshalResp(req.ID, nil, protocol.CodeInternalError, strings.ReplaceAll(err.Error(), "\n", ". "))
	}
	if p.Op != "get" && p.Op != "on" && p.Op != "off" {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "op must be get, on or off")
	}
	if p.Op != "get" && !kevasoClusterRE.MatchString(p.Cluster) || len(p.Dir) > 1<<10 {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "invalid macHookup params")
	}
	file := tildePath(kevasoAdminFile(home, vault), home)
	cas, err := v.cas()
	if err != nil && p.Op != "off" {
		return fail(err)
	}

	var add *kevasoAdminUse
	var made []byte // the cluster.yaml of a new folder
	if p.Op == "on" {
		u, body, err := e.kevasoAdminNew(p.Dir, home, p.Cluster, cas[p.Cluster], v)
		if err == nil && body == nil {
			u, err = e.kevasoAdminFolder(p.Dir, home)
		}
		if err != nil {
			return fail(err)
		}
		made = body
		u.Cluster = p.Cluster
		switch cas[p.Cluster] {
		case "":
			return fail(errors.New("sign in to the cluster first"))
		case u.CA:
		default:
			return fail(fmt.Errorf("%s is another cluster's folder: its CA is not the one of %s in this vault", tildePath(u.Dir, home), p.Cluster))
		}
		e.kevasoAdminMu.Lock()
		on := slices.Contains(e.kevasoAdminOn[vault], u)
		err = e.kevasoAdminTaken(vault, home, u)
		e.kevasoAdminMu.Unlock()
		if err != nil {
			return fail(err)
		}
		if !on {
			reason := fmt.Sprintf("Let kvoadm on "+device.This+" administer cluster %s through vault %s until the vault locks, for the folder \"%s\". Any program you run can then do the same. The app adds it in %s.", p.Cluster, vault, tildePath(u.Dir, home), file)
			if utf8.RuneCountInString(reason) > biometric.MaxReasonLen {
				return fail(errors.New("the folder's path is too long to show in the approval"))
			}
			// Not under kevasoAdminMu: a lock must not wait for the person.
			if err := v.approve(reason); err != nil {
				return fail(err)
			}
			add = &u
		}
	}

	e.kevasoAdminMu.Lock()
	defer e.kevasoAdminMu.Unlock()
	if !v.open() {
		return fail(errors.New("vault is locked"))
	}
	if add != nil {
		// The person took their time: the sign-in can be another one by now.
		if cas, err = v.cas(); err == nil && cas[add.Cluster] != add.CA {
			err = errors.New("sign in to the cluster first")
		}
		if err != nil {
			return fail(err)
		}
	}
	// A sign-out, or another cluster under the same name, ends it.
	uses := slices.DeleteFunc(slices.Clone(e.kevasoAdminOn[vault]), func(u kevasoAdminUse) bool {
		return cas != nil && cas[u.Cluster] != u.CA || p.Op == "off" && u.Cluster == p.Cluster || add != nil && u.Cluster == add.Cluster
	})
	if add != nil {
		if err := e.kevasoAdminTaken(vault, home, *add); err != nil {
			return fail(err)
		}
		uses = append(uses, *add)
	}
	if made != nil {
		// As the vault signed in, and where nothing was: not over a folder that
		// appeared while the person looked at the approval.
		if err := e.inHome(func() error {
			file := filepath.Join(add.Dir, "cluster.yaml")
			if _, err := os.Lstat(file); !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%s was made meanwhile: try again", tildePath(add.Dir, home))
			}
			return hookupWrite(file, made)
		}); err != nil {
			return fail(err)
		}
	}
	if err := e.kevasoAdminChange(vault, home, uses, v.tell); err != nil {
		return fail(err)
	}
	if add != nil {
		e.auditHookup(vault, kevasoAdminPlugin, "on", tildePath(add.Dir, home))
	}
	on := map[string]string{}
	for _, u := range uses {
		on[u.Cluster] = tildePath(u.Dir, home)
	}
	return marshalResp(req.ID, map[string]any{"file": file, "on": on}, 0, "")
}

// kevasoAdminChange is kevasoAdminSet that leaves nothing half on, and writes
// down what went off. The caller holds kevasoAdminMu.
func (e *Engine) kevasoAdminChange(vault, home string, uses []kevasoAdminUse, tell func(switchWord) (bool, error)) error {
	before := e.kevasoAdminOn[vault]
	err := e.kevasoAdminSet(vault, home, uses, tell)
	if err != nil && len(uses) > 0 {
		err = errors.Join(err, e.kevasoAdminSet(vault, home, nil, tell))
	}
	for _, u := range before {
		if !slices.Contains(e.kevasoAdminOn[vault], u) {
			e.auditHookup(vault, kevasoAdminPlugin, "off", tildePath(u.Dir, home))
		}
	}
	return err
}

// kevasoAdminSignedOut switches off for the cluster name, or for all of them
// when it is empty: the vault's daemon was asked to sign out. Signed in again,
// the cluster needs a new approval.
func (e *Engine) kevasoAdminSignedOut(vault, name string, tell func(switchWord) (bool, error)) {
	e.kevasoAdminMu.Lock()
	defer e.kevasoAdminMu.Unlock()
	uses := slices.DeleteFunc(slices.Clone(e.kevasoAdminOn[vault]), func(u kevasoAdminUse) bool { return name == "" || u.Cluster == name })
	if len(uses) == len(e.kevasoAdminOn[vault]) {
		return
	}
	home, err := e.hookupHome()
	if err != nil {
		delete(e.kevasoAdminOn, vault)
		_ = e.kevasoAdminSay(vault, nil, tell)
	} else {
		err = e.kevasoAdminChange(vault, home, uses, tell)
	}
	if err != nil {
		e.appendLog(LogLine{Vault: vault, Plugin: kevasoAdminPlugin, Level: "error", Message: "kvoadm's settings after a sign-out: " + err.Error()})
	}
}

// kevasoAdminRetell tells the daemon again what is on, when something is: a
// daemon starts with the switch off, also one that stopped in an open vault. It
// says off again too, until the daemon has taken it.
func (e *Engine) kevasoAdminRetell(vault string, tell func(switchWord) (bool, error)) {
	e.kevasoAdminMu.Lock()
	defer e.kevasoAdminMu.Unlock()
	if uses := e.kevasoAdminOn[vault]; len(uses) > 0 || e.kevasoUntold[vault] {
		_ = e.kevasoAdminSay(vault, uses, tell)
	}
}

// kevasoAdminSay tells the daemon what is on, and keeps whether it took it. The
// caller holds kevasoAdminMu.
func (e *Engine) kevasoAdminSay(vault string, uses []kevasoAdminUse, tell func(switchWord) (bool, error)) error {
	word := kevasoAdminWord(uses)
	now, err := tell(word)
	if err == nil && now != word.On {
		err = errors.New("the vault did not take the switch")
	}
	if err == nil {
		delete(e.kevasoUntold, vault)
		return nil
	}
	if e.kevasoUntold == nil {
		e.kevasoUntold = map[string]bool{}
	}
	e.kevasoUntold[vault] = true
	return err
}

func kevasoAdminWord(uses []kevasoAdminUse) switchWord {
	if len(uses) == 0 {
		return switchWord{}
	}
	word := switchWord{On: true, Clusters: map[string]string{}}
	for _, u := range uses {
		word.Clusters[u.Cluster] = u.CA
	}
	return word
}

// kevasoAdminTell is how the app tells the daemon of an open vault.
func (e *Engine) kevasoAdminTell(ctx context.Context, vault string) func(switchWord) (bool, error) {
	return func(w switchWord) (bool, error) { return e.tellSwitch(ctx, vault, kevasoAdminPlugin, kevasoDaemon, w) }
}

// kevasoAdminSet makes uses what the switch is on for. What goes off goes off
// in the daemon first, and what goes on goes on there last. The caller holds
// kevasoAdminMu.
func (e *Engine) kevasoAdminSet(vault, home string, uses []kevasoAdminUse, tell func(switchWord) (bool, error)) error {
	if len(uses) == 0 {
		err := e.kevasoAdminSay(vault, nil, tell)
		return errors.Join(err, e.kevasoAdminOff(vault, home))
	}
	if e.kevasoAdminOn == nil {
		e.kevasoAdminOn = map[string][]kevasoAdminUse{}
	}
	e.kevasoAdminOn[vault] = uses
	if err := errors.Join(hookupWrite(e.kevasoAdminRecordPath(vault), []byte("{}\n")), e.kevasoAdminWrite(vault, home, uses)); err != nil {
		return err
	}
	return e.kevasoAdminSay(vault, uses, tell)
}

// kevasoAdminOff switches off in the app: from here on the switch needs a new
// approval, whatever becomes of the files. The caller holds kevasoAdminMu.
func (e *Engine) kevasoAdminOff(vault, home string) error {
	delete(e.kevasoAdminOn, vault)
	path := kevasoAdminFile(home, vault)
	return errors.Join(hookupRemove(e.kevasoAdminRecordPath(vault)), e.inHome(func() error {
		if _, ours := e.kevasoAdminOurs(path); !ours {
			return nil
		}
		return hookupRemove(path)
	}))
}

// kevasoAdminHookupDrop turns the switch off because the vault locked, or
// because Kevaso Admin or the vault itself is being removed.
func (e *Engine) kevasoAdminHookupDrop(vault string) error {
	e.kevasoAdminMu.Lock()
	defer e.kevasoAdminMu.Unlock()
	uses := e.kevasoAdminOn[vault]
	delete(e.kevasoAdminOn, vault)
	delete(e.kevasoUntold, vault) // its daemon ends
	home, err := e.hookupHome()
	if err != nil {
		return err
	}
	if err := e.kevasoAdminOff(vault, home); err != nil {
		return err
	}
	for _, u := range uses {
		e.auditHookup(vault, kevasoAdminPlugin, "off", tildePath(u.Dir, home))
	}
	return nil
}

// kevasoAdminLocked is kevasoAdminHookupDrop for a lock, which goes on whatever
// happens here.
func (e *Engine) kevasoAdminLocked(vault string) {
	if err := e.kevasoAdminHookupDrop(vault); err != nil {
		e.appendLog(LogLine{Vault: vault, Plugin: kevasoAdminPlugin, Level: "error", Message: "kvoadm's settings could not be removed: " + err.Error()})
	}
}

// kevasoAdminVaults are the vaults with a record of the switch, or with a file
// that sends kvoadm to them.
func (e *Engine) kevasoAdminVaults() []string {
	records, _ := filepath.Glob(filepath.Join(e.root, "kevaso-admin", "*.json"))
	var out []string
	for _, f := range records {
		out = append(out, strings.TrimSuffix(filepath.Base(f), ".json"))
	}
	home, err := e.hookupHome()
	if err != nil {
		return out
	}
	_ = e.inHome(func() error {
		files, _ := os.ReadDir(filepath.Dir(kevasoAdminFile(home, "")))
		for _, f := range files {
			name, ok := strings.CutPrefix(strings.TrimSuffix(f.Name(), ".yaml"), "credential-vault-")
			if _, ours := e.kevasoAdminOurs(kevasoAdminFile(home, name)); ok && ours && !slices.Contains(out, name) {
				out = append(out, name)
			}
		}
		return nil
	})
	return out
}

// kevasoAdminSignIn is a cluster that the vault's daemon is signed in to.
type kevasoAdminSignIn struct {
	Name, CA, Cert string
	Servers        []string
}

// kevasoAdminSignIns asks the vault's daemon which clusters it is signed in to.
func (e *Engine) kevasoAdminSignIns(ctx context.Context, sess *session) ([]kevasoAdminSignIn, error) {
	call, err := protocol.NewRequest(protocol.NumberID(1), "status", nil)
	if err != nil {
		return nil, err
	}
	resp, err := sess.control.Call(ctx, kevasoAdminPlugin, kevasoDaemon, call)
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, errors.New(resp.Error.Message)
	}
	var st struct{ Clusters []kevasoAdminSignIn }
	err = json.Unmarshal(resp.Result, &st)
	return st.Clusters, err
}

// kevasoAdminCAs are the CAs of the clusters the vault is signed in to.
func (e *Engine) kevasoAdminCAs(ctx context.Context, sess *session) (map[string]string, error) {
	all, err := e.kevasoAdminSignIns(ctx, sess)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, c := range all {
		out[c.Name] = c.CA
	}
	return out, nil
}
