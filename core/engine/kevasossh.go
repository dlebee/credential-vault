package engine

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/egress"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// "Sign in over SSH", in the Kevaso Admin tab: the only way this plugin signs
// in. The person gives a control plane's SSH address and chooses a key of the
// SSH plugin in the same vault. The app looks up the server's key, without any
// credential, and asks for one approval, whose text it writes itself. Then it
// grants the SSH plugin's daemon one signature for exactly that login
// (plugins/ssh/agent/grant.go), opens the way there for one connection, and has
// Kevaso Admin's daemon log in (guest/kvod/ssh.go). The private key never leaves
// the one daemon, and the sign-in never leaves the other.

const (
	kevasoSSHForm    = "kevaso-admin-ssh"
	kevasoSSHAddress = "kevaso-admin-ssh-address"
	kevasoSSHKey     = "kevaso-admin-ssh-key"
	kevasoSSHName    = "kevaso-admin-ssh-name"

	// kevasoSSHFor is longer than all steps of a sign-in may take together:
	// minutes more than the daemon's SSHSignInAtMost.
	kevasoSSHFor  = 12 * time.Minute
	kevasoSSHLook = 15 * time.Second
	kevasoSSHUndo = 20 * time.Second
	kevasoAPIPort = "6443"
)

// kevasoSSHKexes are those the daemon logs in with (guest/kvod/ssh.go), so a
// server that has none of them is found out before the approval.
var kevasoSSHKexes = []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519, ssh.KeyExchangeECDHP256, ssh.KeyExchangeECDHP384, ssh.KeyExchangeECDHP521}

// kevasoSSHHostKeys are the kinds of server keys to look for. A stock sshd has
// one of each. The first is what kvoadm asks for.
var kevasoSSHHostKeys = [][]string{{ssh.KeyAlgoED25519}, {ssh.KeyAlgoECDSA256}, {ssh.KeyAlgoECDSA384}, {ssh.KeyAlgoECDSA521}, {ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}}

var kevasoSSHUserRE = regexp.MustCompile(`^[a-z_][-a-z0-9_.]{0,31}$`)

// sshAppCall reports whether only the app itself may call method of the SSH
// plugin's daemon: after an approval, or, for a call of an integration, the
// vault's supervisor.
func sshAppCall(plugin, method string) bool {
	return plugin == sshPlugin && (slices.Contains([]string{macSwitchCall, "grantLogin", "dropLogin"}, method) || strings.HasPrefix(method, "cv/"))
}

// typedKey is for the event of the person's that a call into plugin.wasm is
// about.
type typedKey struct{}

// kevasoMachine is the control plane a sign-in was made through.
type kevasoMachine struct{ Address, HostKey string }

// kevasoSSHStarted is a sign-in over SSH that is under way.
type kevasoSSHStarted struct {
	id, host string
	api      string   // the API's address that the approval named
	before   []string // the addresses of the clusters there were
	fields   map[string]string

	told atomic.Bool // the daemon said that it is done

	mu      sync.Mutex
	asked   bool
	cluster string   // its name, and
	servers []string // its addresses that the person approved
	ways    []func() // to close
	over    bool
}

// open opens a way out of the vault until the sign-in is over.
func (s *kevasoSSHStarted) open(e *Engine, vault string, ps egress.Passage) error {
	ps.ID = egress.Identity{Vault: vault, Plugin: kevasoAdminPlugin, Daemon: kevasoDaemon}
	ps.For = kevasoSSHFor
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.over {
		return errors.New("the sign-in is over")
	}
	end, err := e.egress.Open(ps)
	if err == nil {
		s.ways = append(s.ways, end)
	}
	return err
}

// until has end called when the sign-in is over.
func (s *kevasoSSHStarted) until(end func()) {
	s.mu.Lock()
	over := s.over
	if !over {
		s.ways = append(s.ways, end)
	}
	s.mu.Unlock()
	if over {
		end()
	}
}

func (s *kevasoSSHStarted) close() {
	s.mu.Lock()
	ways := s.ways
	s.ways, s.over = nil, true
	s.mu.Unlock()
	for _, end := range ways {
		end()
	}
}

// sshKey is one the SSH plugin has: its public half.
type sshKey struct {
	Name, Fingerprint string
	blob              []byte
}

// kevasoSSHKeys are the keys of the official SSH plugin in this vault.
func (e *Engine) kevasoSSHKeys(ctx context.Context, vault string, sess *session) ([]sshKey, error) {
	if !e.officialRun(e.plugin(vault, sshPlugin)) {
		return nil, nil
	}
	var st struct {
		Keys []struct{ Name, Public string }
	}
	if err := appCall(ctx, sess, sshPlugin, sshDaemon, "status", nil, &st); err != nil {
		return nil, err
	}
	var keys []sshKey
	for _, k := range st.Keys {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(k.Public))
		if err != nil || !kevasoSSHKeyRE.MatchString(k.Name) {
			continue
		}
		keys = append(keys, sshKey{k.Name, ssh.FingerprintSHA256(pub), pub.Marshal()})
	}
	return keys, nil
}

// kevasoSSHKeyRE is a key's name in the SSH plugin.
var kevasoSSHKeyRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9._]{0,30}[a-z0-9])?$`)

// hostKevasoSSH answers the Kevaso Admin tab: get lists the SSH plugin's keys,
// signIn asks the person and starts the sign-in.
func (e *Engine) hostKevasoSSH(ctx context.Context, vault string, run *pluginRun, req protocol.Request) (json.RawMessage, error) {
	var p struct {
		Op      string `json:"op"`
		Address string `json:"address"`
		Key     string `json:"key"`
		Name    string `json:"name"`
	}
	if json.Unmarshal(req.Params, &p) != nil || p.Op != "get" && p.Op != "signIn" {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "invalid kevasoSSH params")
	}
	fail := func(err error) (json.RawMessage, error) {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, strings.ReplaceAll(err.Error(), "\n", ". "))
	}
	sess := e.session(vault)
	if sess == nil {
		return fail(errors.New("vault is locked"))
	}
	if p.Op == "get" {
		keys, err := e.kevasoSSHKeys(ctx, vault, sess)
		if err != nil {
			return fail(err)
		}
		list := []map[string]string{}
		for _, k := range keys {
			list = append(list, map[string]string{"name": k.Name, "fingerprint": k.Fingerprint})
		}
		return marshalResp(req.ID, map[string]any{"keys": list}, 0, "")
	}
	// The app connects only where the person has just told it to.
	ev, _ := ctx.Value(typedKey{}).(protocol.UIParams)
	typed := func(id string) string { s, _ := ev.Values[id].Text(); return s }
	if ev.Kind != protocol.UISubmit || ev.ID != kevasoSSHForm || p.Address != typed(kevasoSSHAddress) || p.Key != typed(kevasoSSHKey) || p.Name != typed(kevasoSSHName) {
		return fail(errors.New("this is not what was typed in the tab"))
	}
	if err := e.kevasoSSH(ctx, vault, sess, run, strings.TrimSpace(p.Address), p.Key, strings.TrimSpace(p.Name)); err != nil {
		return fail(err)
	}
	return marshalResp(req.ID, map[string]any{"started": true}, 0, "")
}

// kevasoSSHTarget reads [user@]address[:port].
func kevasoSSHTarget(address string) (user, host string, port int, err error) {
	user, rest, ok := strings.Cut(address, "@")
	if !ok {
		user, rest = "root", address
	}
	host, p := rest, "22"
	if h, q, err := net.SplitHostPort(rest); err == nil {
		host, p = h, q
	}
	clean, err := rules.CleanAddress(host + ":" + p)
	if err != nil || !kevasoSSHUserRE.MatchString(user) {
		return "", "", 0, errors.New("give the control plane's SSH address, such as 192.0.2.10 or root@192.0.2.10:22: an IPv4 address or a name")
	}
	host, p, _ = net.SplitHostPort(clean)
	port, err = strconv.Atoi(p)
	return user, host, port, err
}

func (e *Engine) kevasoSSH(ctx context.Context, vault string, sess *session, run *pluginRun, address, keyName, name string) error {
	user, host, port, err := kevasoSSHTarget(address)
	if err != nil {
		return err
	}
	if name != "" && !kevasoClusterRE.MatchString(name) {
		return errors.New("a cluster's name has at most 40 lowercase letters, digits, dots and dashes")
	}
	find := func() (sshKey, error) {
		keys, err := e.kevasoSSHKeys(ctx, vault, sess)
		if err != nil {
			return sshKey{}, err
		}
		i := slices.IndexFunc(keys, func(k sshKey) bool { return k.Name == keyName })
		if i < 0 {
			return sshKey{}, errors.New("the SSH plugin in this vault does not have that key")
		}
		return keys[i], nil
	}
	signer := e.plugin(vault, sshPlugin)
	key, err := find()
	if err != nil {
		return err
	}
	var mine kevasoStatus
	if err := e.kevasoIdle(ctx, sess, kevasoAdminPlugin, &mine); err != nil {
		return err
	}
	if mine.Busy || run.ssh.Load() != nil {
		return errors.New("Kevaso Admin is still busy: try again in a moment")
	}

	at := net.JoinHostPort(host, strconv.Itoa(port))
	id := egress.Identity{Vault: vault, Plugin: kevasoAdminPlugin, Daemon: kevasoDaemon}
	e.auditKevasoSSH(vault, "looked", map[string]string{"address": at})
	server, err := e.serverKey(ctx, id, host, port, slices.Concat(kevasoSSHHostKeys...))
	if err != nil {
		return err
	}
	seen := ssh.FingerprintSHA256(server)
	// The machine may have been seen by another of its keys. The one that is
	// known is then the one to approve.
	pins := e.kevasoSSHPins(host, port)
	was := func(c kevasoCluster) bool { return c.Machine != nil && c.Machine.Address == at }
	has := map[string]ssh.PublicKey{seen: server}
	if len(pins) > 0 && !slices.ContainsFunc(pins, func(p kevasoSSHPin) bool { return p.key == seen }) ||
		slices.ContainsFunc(mine.Clusters, func(c kevasoCluster) bool { return was(c) && c.Machine.HostKey != seen }) {
		for _, kind := range kevasoSSHHostKeys {
			if k, err := e.serverKey(ctx, id, host, port, kind); err == nil {
				has[ssh.FingerprintSHA256(k)] = k
			}
		}
	}
	for _, c := range mine.Clusters {
		if !was(c) {
			continue
		}
		if k := has[c.Machine.HostKey]; k != nil {
			server = k
		} else {
			return fmt.Errorf("the machine at %s has another server key (%s) than when you signed in to %s (%s): not signing in. If it was set up again, sign out of %s first", at, seen, c.Name, c.Machine.HostKey, c.Name)
		}
	}
	if len(pins) > 0 {
		i := slices.IndexFunc(pins, func(p kevasoSSHPin) bool { return has[p.key] != nil })
		if i < 0 {
			return fmt.Errorf("the machine at %s has another server key (%s) than kvoadm has for it in %s (%s): not signing in", at, seen, pins[0].folder, pins[0].key)
		}
		server = has[pins[i].key]
		if !strings.Contains(address, "@") {
			user = pins[i].user
		}
	}
	seen = ssh.FingerprintSHA256(server)
	asRoot := ""
	if user != "root" {
		asRoot = ", works there as root with sudo,"
	}

	reason := func(fingerprint string) string {
		return fmt.Sprintf("Kevaso Admin logs in once as %s@%s (server %s) with the SSH plugin's key %s%s%s and keeps an administrator's sign-in to the cluster there (port %s) in vault %s.", user, at, seen, key.Name, fingerprint, cmp.Or(asRoot, ","), kevasoAPIPort, vault)
	}
	text := reason(" (" + key.Fingerprint + ")")
	if utf8.RuneCountInString(text) > biometric.MaxReasonLen {
		// The key's name says which one it is, and the tab has shown its
		// fingerprint beside it. What is granted is the same.
		text = reason("")
	}
	if utf8.RuneCountInString(text) > biometric.MaxReasonLen {
		return errors.New("these names are too long to show in the approval")
	}
	if err := e.approveUse(ctx, vault, text); errors.Is(err, errUseNotApproved) {
		return errors.New("the login was not approved")
	} else if err != nil {
		return err
	}
	// The person took their time: it must still be the same vault, plugins and
	// key.
	if e.session(vault) != sess {
		return errors.New("vault is locked")
	}
	now, err := find()
	if err != nil {
		return err
	}
	if e.plugin(vault, kevasoAdminPlugin) != run || e.plugin(vault, sshPlugin) != signer || !bytes.Equal(now.blob, key.blob) {
		return errors.New("the key or a plugin changed meanwhile: try again")
	}

	if err := e.kevasoIdle(ctx, sess, kevasoAdminPlugin, &mine); err != nil {
		return err
	}

	s := &kevasoSSHStarted{id: rand.Text(), host: host, api: net.JoinHostPort(host, kevasoAPIPort),
		fields: map[string]string{"address": at, "user": user, "server": seen, "key": key.Name, "fingerprint": key.Fingerprint}}
	for _, c := range mine.Clusters {
		s.before = append(s.before, c.Servers...)
	}
	if !run.ssh.CompareAndSwap(nil, s) {
		return errors.New("Kevaso Admin is still busy: try again in a moment")
	}
	run.lastSSH.Store(s)
	e.auditKevasoSSH(vault, "started", s.fields)
	// Whatever becomes of the daemons, it ends: when the vault locks, and
	// after its time.
	giveUp := func() { e.kevasoSSHOver(vault, run, s, false) }
	stop := context.AfterFunc(run.asks, giveUp)
	timer := time.AfterFunc(kevasoSSHFor, giveUp)
	s.until(func() { stop(); timer.Stop() })

	err = s.open(e, vault, egress.Passage{Host: host, Port: port, Plain: true, Once: true})
	if err == nil {
		err = kevasoSSHBegin(run, s,
			func() error {
				return appCall(ctx, sess, sshPlugin, sshDaemon, "grantLogin", map[string]any{"id": s.id, "server": server.Marshal(), "user": user, "key": key.Fingerprint}, nil)
			},
			func() error {
				return kevasoCall(ctx, sess, kevasoAdminPlugin, "signInOverSSH", map[string]any{"login": map[string]any{
					"id": s.id, "host": host, "port": port, "user": user, "hostKey": server.Marshal(), "key": key.blob, "name": name}}, nil)
			},
			func() { kevasoSSHDrop(sess, s) })
	}
	if err != nil {
		giveUp()
	}
	return err
}

// kevasoSSHBegin grants the login and starts the sign-in. One that ended
// meanwhile may have had its grant dropped before it was made, so it is dropped
// again.
func kevasoSSHBegin(run *pluginRun, s *kevasoSSHStarted, grant, signIn func() error, drop func()) error {
	err := grant()
	if err == nil && run.ssh.Load() == s {
		err = signIn()
	} else if err == nil {
		err = errors.New("the sign-in is over")
	}
	if run.ssh.Load() != s {
		drop()
	}
	return err
}

func kevasoSSHDrop(sess *session, s *kevasoSSHStarted) {
	ctx, cancel := context.WithTimeout(context.Background(), kevasoSSHUndo)
	defer cancel()
	_ = appCall(ctx, sess, sshPlugin, sshDaemon, "dropLogin", map[string]any{"id": s.id}, nil)
}

// serverKey asks an SSH server for its key of one of these kinds and goes away
// again. It sends no name and no credential.
func (e *Engine) serverKey(ctx context.Context, id egress.Identity, host string, port int, kinds []string) (ssh.PublicKey, error) {
	ctx, cancel := context.WithTimeout(ctx, kevasoSSHLook)
	defer cancel()
	at := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := e.egress.Dial(ctx, id, host, port)
	if err != nil {
		return nil, fmt.Errorf("the machine at %s could not be reached: %w", at, err)
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var key ssh.PublicKey
	_, _, _, err = ssh.NewClientConn(conn, at, &ssh.ClientConfig{
		Config:            ssh.Config{KeyExchanges: kevasoSSHKexes},
		HostKeyAlgorithms: kinds,
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			key = k
			return errors.New("seen")
		},
	})
	if key == nil || err == nil {
		return nil, fmt.Errorf("the machine at %s did not answer as an SSH server that this app can use", at)
	}
	return key, nil
}

// kevasoSSHPin is a server key that kvoadm keeps for an address, and the user it
// logs in as there.
type kevasoSSHPin struct{ key, user, folder string }

// kevasoSSHPins are those in kvoadm's cluster folders for one address.
func (e *Engine) kevasoSSHPins(host string, port int) (pins []kevasoSSHPin) {
	home, err := e.hookupHome()
	if err != nil {
		return nil
	}
	_ = e.inHome(func() error {
		files, _ := filepath.Glob(filepath.Join(home, ".kevaso", "clusters", "*", "cluster.yaml"))
		for _, file := range files[:min(len(files), 64)] {
			fi, err := os.Stat(file)
			if err != nil || !fi.Mode().IsRegular() || fi.Size() > kevasoAdminMaxYAML {
				continue
			}
			raw, err := os.ReadFile(file)
			var c struct {
				Hosts map[string]struct {
					Addresses []string `yaml:"addresses"`
					HostKey   string   `yaml:"hostKey"`
				} `yaml:"hosts"`
			}
			if err != nil || yaml.Unmarshal(raw, &c) != nil {
				continue
			}
			for _, h := range c.Hosts {
				for _, a := range h.Addresses {
					if as, at, p, err := kevasoSSHTarget(a); err == nil && at == host && p == port && h.HostKey != "" {
						pins = append(pins, kevasoSSHPin{h.HostKey, as, tildePath(filepath.Dir(file), home)})
					}
				}
			}
		}
		return nil
	})
	return pins
}

// kevasoSSHAddresses is for the daemon's word on where the cluster's API is. The
// address that the first approval named is opened at once; any other needs an
// approval of its own.
func (e *Engine) kevasoSSHAddresses(vault string, run *pluginRun, params json.RawMessage) {
	var p struct {
		ID      string   `json:"id"`
		Name    string   `json:"name"`
		Servers []string `json:"servers"`
	}
	s := run.ssh.Load()
	if s == nil || json.Unmarshal(params, &p) != nil || p.ID != s.id {
		return
	}
	s.mu.Lock()
	again := s.asked
	s.asked = true
	s.mu.Unlock()
	sess := e.session(vault)
	if again || sess == nil {
		return
	}
	why := ""
	if err := e.kevasoSSHOpen(run.asks, vault, s, p.Name, p.Servers); err != nil {
		why = strings.ReplaceAll(err.Error(), "\n", ". ")
	}
	if e.session(vault) != sess || run.ssh.Load() != s {
		return
	}
	if err := kevasoCall(run.asks, sess, kevasoAdminPlugin, "addressesOpen", map[string]any{"id": s.id, "why": why}, nil); err != nil {
		e.appendLog(LogLine{Vault: vault, Plugin: kevasoAdminPlugin, Level: "error", Message: "the sign-in did not take its address: " + err.Error()})
	}
}

func (e *Engine) kevasoSSHOpen(ctx context.Context, vault string, s *kevasoSSHStarted, name string, servers []string) error {
	odd := errors.New("the machine gave an address for its cluster that cannot be used")
	if !kevasoClusterRE.MatchString(name) || len(servers) == 0 || len(servers) > 8 {
		return odd
	}
	for _, at := range servers {
		if clean, err := rules.CleanAddress(at); err != nil || clean != at {
			return odd
		}
	}
	if !slices.Equal(servers, []string{s.api}) {
		text := fmt.Sprintf("The control plane at %s says that cluster %s is at %s. Let Kevaso Admin go there and sign in as an administrator, in vault %s.", s.host, name, strings.Join(servers, ", "), vault)
		if utf8.RuneCountInString(text) > biometric.MaxReasonLen {
			return errors.New("the cluster has too many addresses to show in the approval")
		}
		if err := e.approveUse(ctx, vault, text); err != nil {
			return errors.New("the cluster's address was not approved")
		}
	}
	for _, at := range servers {
		host, p, _ := net.SplitHostPort(at)
		port, err := strconv.Atoi(p)
		if err != nil {
			return odd
		}
		if err := s.open(e, vault, egress.Passage{Host: host, Port: port}); err != nil {
			return err
		}
	}
	s.mu.Lock()
	s.cluster, s.servers = name, servers
	s.mu.Unlock()
	return nil
}

// kevasoSSHDone is for the end of a sign-in, as the daemon tells it. It returns
// how things are after it.
func (e *Engine) kevasoSSHDone(vault string, run *pluginRun, params json.RawMessage) json.RawMessage {
	var st kevasoStatus
	s := run.lastSSH.Load()
	if s == nil || json.Unmarshal(params, &st) != nil || st.Link != s.id || !s.told.CompareAndSwap(false, true) {
		return params
	}
	now, won := e.kevasoSSHOver(vault, run, s, st.Error == "")
	if !won && st.Error == "" {
		// The app gave up first, and the way is closed.
		now = e.kevasoSSHUndone(vault, s)
	}
	if now != nil {
		return now
	}
	// A cluster can have moved: its old addresses go.
	left := slices.DeleteFunc(slices.Clone(s.before), func(host string) bool {
		return slices.ContainsFunc(st.Clusters, func(c kevasoCluster) bool { return slices.Contains(c.Servers, host) })
	})
	if st.Error != "" || len(left) == 0 {
		return params
	}
	if dropped, err := e.rules.DropAsked(vault, kevasoAdminPlugin, left); err != nil {
		e.appendLog(LogLine{Vault: vault, Plugin: kevasoAdminPlugin, Level: "error", Message: "a cluster's old address: " + err.Error()})
	} else if len(dropped) > 0 {
		e.bump(vault)
		_ = e.egress.Recheck(vault)
	}
	return params
}

// kevasoSSHOver ends a sign-in, once. Only one that went well leaves something
// open: the addresses of the cluster's API that the person approved. When they
// cannot stay open, the daemon ends the sign-in it just made, and how things are
// after that is returned. It reports whether this was the call that ended it.
func (e *Engine) kevasoSSHOver(vault string, run *pluginRun, s *kevasoSSHStarted, ok bool) (now json.RawMessage, won bool) {
	if !run.ssh.CompareAndSwap(s, nil) {
		return nil, false
	}
	defer s.close()
	what := "failed"
	s.mu.Lock()
	servers := s.servers
	s.mu.Unlock()
	if ok && len(servers) > 0 {
		what = "done"
		if _, err := e.rules.AllowAddresses(vault, kevasoAdminPlugin, kevasoDaemon, servers, "Sign in as an administrator over SSH to "+s.host); err != nil {
			what = "failed"
			e.appendLog(LogLine{Vault: vault, Plugin: kevasoAdminPlugin, Level: "error", Message: "the cluster's address stays closed: " + err.Error()})
			now = e.kevasoSSHUndone(vault, s)
		}
		e.bump(vault)
	}
	e.auditKevasoSSH(vault, what, s.fields)
	if !ok {
		// Nothing more goes out, and a login that nobody signed for is not
		// granted any longer.
		s.close()
		if sess := e.session(vault); sess != nil {
			kevasoSSHDrop(sess, s)
		}
	}
	return now, true
}

// kevasoSSHUndone has the daemon end a sign-in whose way is not open, and
// returns its status after that. One that it could not end is an error for the
// tab, under "undone".
func (e *Engine) kevasoSSHUndone(vault string, s *kevasoSSHStarted) (now json.RawMessage) {
	s.mu.Lock()
	cluster := s.cluster
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), kevasoSSHUndo)
	defer cancel()
	err := errors.New("the vault is locked")
	if sess := e.session(vault); sess != nil {
		err = kevasoCall(ctx, sess, kevasoAdminPlugin, "signInUndone", map[string]any{"id": s.id, "name": cluster}, &now)
	}
	// The daemon's switch is off by now, or should be: signed in again, the
	// cluster needs a new approval.
	e.kevasoAdminSignedOut(vault, cluster, e.kevasoAdminTell(ctx, vault))
	if err != nil {
		e.appendLog(LogLine{Vault: vault, Plugin: kevasoAdminPlugin, Level: "error", Message: "the sign-in was not ended: " + err.Error()})
		now, _ = json.Marshal(map[string]string{"undone": "The way to " + cluster + " could not be kept open, and the sign-in could not be ended. Sign out of " + cluster + " here, then try again."})
	}
	return now
}

func (e *Engine) auditKevasoSSH(vault, what string, fields map[string]string) {
	if log, err := e.logFor(vault); err == nil {
		_, _ = log.Append(audit.Entry{Vault: vault, Plugin: kevasoAdminPlugin, Kind: "kevaso.ssh." + what, Fields: fields})
	}
}
