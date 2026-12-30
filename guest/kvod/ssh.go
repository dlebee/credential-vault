package kvod

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Kevaso Admin's sign-in. The person gives a control plane's SSH address and
// approves it in the app (core/engine/kevasossh.go), which grants the SSH
// plugin's daemon one signature for that login. This daemon logs in with it,
// reads the cluster's CA, and through kevasod's own admin socket makes a user
// for this vault and an invite, which it uses at once like any other. No key,
// certificate or code of it is ever kept or shown.

const (
	sshPlugin = "ssh"
	callLogin = "v1/login" // {id, server, session, signature, data}: {format, blob}

	// adminSocket is where root of a control plane administers its cluster.
	adminSocket = "/run/kevaso/admin.sock"
	// madePrefix begins the names of the users made for vaults.
	madePrefix = "credential-vault-"

	sshFor    = 45 * time.Second // to log in and look around
	addressIn = 3 * time.Minute  // for the approval of another address
	maxFacts  = 256 << 10
	maxKex    = 256 << 10
	apiPort   = "6443"
)

// factsScript says what the machine is. It is the only thing that is run there,
// and it takes no arguments.
const factsScript = `echo '== cv uid'
id -u
echo '== cv ca'
for f in /etc/kevaso/ca.crt /var/lib/kevaso/pki/ca.crt; do if [ -f "$f" ]; then cat "$f"; break; fi; done
echo
echo '== cv unit'
if [ -f /etc/systemd/system/kevasod.service ]; then cat /etc/systemd/system/kevasod.service; fi
echo
echo '== cv api'
if [ -f /etc/kevaso/api-server ]; then cat /etc/kevaso/api-server; fi
echo
echo '== cv end'
`

// kexes are those whose answer from the server binding reads.
var kexes = []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519, ssh.KeyExchangeECDHP256, ssh.KeyExchangeECDHP384, ssh.KeyExchangeECDHP521}

// sshLogin is what the person approved.
type sshLogin struct {
	ID      string `json:"id"`
	Host    string `json:"host"`
	Port    int    `json:"port"`
	User    string `json:"user"`
	HostKey []byte `json:"hostKey"` // the server's public key
	Key     []byte `json:"key"`     // the public half of the SSH plugin's
	Name    string `json:"name"`    // the cluster's, empty for its own
}

// machine is the control plane a sign-in was made through.
type machine struct {
	Address string `json:"address"` // host:port
	HostKey string `json:"hostKey"` // SHA256:…
}

// signInOverSSH is from the app only, after the approval.
func (d *daemon) signInOverSSH(ctx context.Context, l sshLogin) error {
	if !d.Admin || d.integration == "" || l.ID == "" || l.Host == "" || l.Port < 1 || l.Port > 65535 || l.User == "" || l.Name != "" && !nameRE.MatchString(l.Name) {
		return errors.New("this sign-in cannot be made")
	}
	host, err := ssh.ParsePublicKey(l.HostKey)
	if err != nil {
		return errors.New("this sign-in cannot be made")
	}
	key, err := ssh.ParsePublicKey(l.Key)
	if err != nil {
		return errors.New("this sign-in cannot be made")
	}
	if !d.start(ctx, "signInDone", func() {
		err := d.overSSH(ctx, l, host, key)
		d.mu.Lock()
		d.fault, d.linked = "", l.ID
		if err != nil {
			d.fault = err.Error()
		}
		d.mu.Unlock()
	}) {
		return errBusy
	}
	return nil
}

func (d *daemon) overSSH(ctx context.Context, l sshLogin, host, key ssh.PublicKey) error {
	look, cancel := context.WithTimeout(ctx, sshFor)
	defer cancel()
	c, err := d.logIn(look, l, host, key)
	if err != nil {
		return err
	}
	defer c.Close()
	f, err := readFacts(look, c)
	if err != nil {
		return err
	}
	t, err := f.target(l)
	if err != nil {
		return err
	}
	t.machine = &machine{net.JoinHostPort(l.Host, strconv.Itoa(l.Port)), ssh.FingerprintSHA256(host)}
	d.mu.Lock()
	full := d.clusters[t.Name] == nil && len(d.clusters) >= maxClusters
	d.mu.Unlock()
	if full {
		return fmt.Errorf("a vault holds at most %d clusters", maxClusters)
	}
	root := newLocalAdmin(c)
	defer root.close()
	existed := false
	if t.user, existed, err = d.vaultUser(look, root, t.Name); err != nil {
		return err
	}
	if err := d.askAddresses(ctx, l.ID, t); err != nil {
		return err
	}
	invited := false
	err = d.signInTo(ctx, t, func(ctx context.Context) (string, error) {
		invited = true
		return root.invite(ctx, t)
	})
	if errors.Is(err, errCode) || errors.Is(err, errNotAdmin) {
		err = errors.New(t.Name + " did not sign in the administrator that was made for this vault")
	}
	if err == nil || !invited {
		return err
	}
	// The invite, if it is still good, ends with the user.
	left := ""
	if !existed {
		if root.disable(t.user) == nil {
			left = "the user " + t.user + ", made for this and switched off again"
		} else {
			left = "the user " + t.user + ", an administrator without a sign-in: end it with kvoadm users disable " + t.user
		}
	} else {
		left = "perhaps an invite for " + t.user + ": nobody has seen it, and it ends by itself in 2 minutes"
	}
	return errors.New(sentence(err) + " Left in " + t.Name + ": " + left + ".")
}

// logIn opens the one SSH connection. The server must have the key that the
// person approved, and only the SSH plugin's daemon signs.
func (d *daemon) logIn(ctx context.Context, l sshLogin, host, key ssh.PublicKey) (*ssh.Client, error) {
	at := net.JoinHostPort(l.Host, strconv.Itoa(l.Port))
	conn, err := d.tunnel(ctx, at)
	if err != nil {
		return nil, errors.New("the machine at " + at + " could not be reached from this vault")
	}
	// The connection outlives ctx, which is only for the steps up to here.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	watched := &kexConn{Conn: conn}
	signer := &remoteSigner{key: key, sign: func(data []byte) (*ssh.Signature, error) {
		server, session, sig := watched.binding(data)
		var out struct {
			Format string `json:"format"`
			Blob   []byte `json:"blob"`
		}
		if err := d.askPlugin(ctx, sshPlugin, "the SSH plugin", callLogin, map[string]any{"id": l.ID, "server": server, "session": session, "signature": sig, "data": data}, &out); err != nil {
			return nil, err
		}
		return &ssh.Signature{Format: out.Format, Blob: out.Blob}, nil
	}}
	auth, err := ssh.NewSignerWithAlgorithms(signer, loginAlgorithms(key.Type()))
	if err != nil {
		_ = conn.Close()
		return nil, errors.New("this kind of SSH key cannot be used here")
	}
	seen, other := false, false
	cfg := &ssh.ClientConfig{
		Config:            ssh.Config{KeyExchanges: kexes},
		User:              l.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(auth)},
		HostKeyAlgorithms: serverAlgorithms(host.Type()),
		HostKeyCallback: func(_ string, _ net.Addr, got ssh.PublicKey) error {
			seen = true
			if other = !bytes.Equal(got.Marshal(), host.Marshal()); other {
				return errors.New("another server key")
			}
			return nil
		},
	}
	c, chans, reqs, err := ssh.NewClientConn(watched, at, cfg)
	if err != nil {
		_ = conn.Close()
		switch {
		case other:
			return nil, errors.New("the machine at " + at + " now has another server key than the one you approved: not signing in")
		case signer.err != nil:
			return nil, fmt.Errorf("the SSH key could not be used: %w", signer.err)
		case ctx.Err() != nil || !seen:
			return nil, errors.New("the machine at " + at + " did not answer as an SSH server with that key")
		}
		return nil, errors.New("the machine at " + at + " does not let that SSH key in as " + l.User)
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func loginAlgorithms(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512}
	}
	return []string{keyType}
}

// serverAlgorithms are those to ask a server for that has a key of this type.
func serverAlgorithms(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{keyType}
}

// tunnel connects to hostport through the vault's egress.
func (d *daemon) tunnel(ctx context.Context, hostport string) (net.Conn, error) {
	proxy, err := d.proxy(&http.Request{URL: &url.URL{Scheme: "https", Host: hostport}})
	if err != nil {
		return nil, err
	}
	var dialer net.Dialer
	if proxy == nil {
		return dialer.DialContext(ctx, "tcp", hostport)
	}
	c, err := dialer.DialContext(ctx, "tcp", proxy.Host)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: hostport}, Host: hostport, Header: http.Header{}}
	r := bufio.NewReader(c)
	if err = req.Write(c); err == nil {
		var resp *http.Response
		if resp, err = http.ReadResponse(r, req); err == nil && resp.StatusCode != http.StatusOK {
			err = errUnreachable
		}
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	return &readerConn{c, r}, nil // the server's first bytes may be in r already
}

type readerConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *readerConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// kexConn remembers the server's side of the first key exchange, which is not
// encrypted yet: its key, and its signature over the session. The SSH plugin's
// daemon checks them before it signs, as an agent does for session-bind.
type kexConn struct {
	net.Conn
	mu  sync.Mutex
	buf []byte
	end bool
}

func (c *kexConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.end {
		if c.buf = append(c.buf, b[:n]...); len(c.buf) > maxKex {
			c.end = true
		}
	}
	return n, err
}

// binding is the server's key and signature, and the session that data, what is
// to be signed for the login, is for.
func (c *kexConn) binding(data []byte) (host, session, sig []byte) {
	var head struct {
		Session []byte
		Rest    []byte `ssh:"rest"`
	}
	_ = ssh.Unmarshal(data, &head)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.end = true
	b := c.buf
	c.buf = nil
	for { // the lines before the protocol begins
		line, rest, ok := bytes.Cut(b, []byte("\n"))
		if !ok {
			return nil, head.Session, nil
		}
		b = rest
		if bytes.HasPrefix(line, []byte("SSH-")) {
			break
		}
	}
	const kexReply = 31 // SSH_MSG_KEX_ECDH_REPLY
	for len(b) > 5 {
		n, pad := binary.BigEndian.Uint32(b), uint32(b[4])
		if n < pad+2 || uint64(n)+4 > uint64(len(b)) {
			break
		}
		if payload := b[5 : 4+n-pad]; payload[0] == kexReply {
			var m struct{ Host, Ephemeral, Sig []byte }
			if ssh.Unmarshal(payload[1:], &m) != nil {
				break
			}
			return m.Host, head.Session, m.Sig
		}
		b = b[4+n:]
	}
	return nil, head.Session, nil
}

// remoteSigner signs with a key that another daemon has.
type remoteSigner struct {
	key  ssh.PublicKey
	sign func(data []byte) (*ssh.Signature, error)
	err  error
}

func (s *remoteSigner) PublicKey() ssh.PublicKey { return s.key }

func (s *remoteSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	return s.SignWithAlgorithm(r, data, s.key.Type())
}

// SignWithAlgorithm asks for the signature. The algorithm is in data.
func (s *remoteSigner) SignWithAlgorithm(_ io.Reader, data []byte, _ string) (*ssh.Signature, error) {
	sig, err := s.sign(data)
	if err != nil {
		s.err = err
	}
	return sig, err
}

// facts are what factsScript printed, by section.
type facts map[string]string

// limited keeps what is written to it, up to a limit.
type limited struct {
	bytes.Buffer
	max int
}

func (l *limited) Write(b []byte) (int, error) {
	if l.Len()+len(b) > l.max {
		return 0, errors.New("too long")
	}
	return l.Buffer.Write(b)
}

func readFacts(ctx context.Context, c *ssh.Client) (facts, error) {
	odd := errors.New("the machine's answer was not understood")
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	s, err := c.NewSession()
	if err != nil {
		return nil, odd
	}
	defer s.Close()
	out := &limited{max: maxFacts}
	s.Stdin, s.Stdout = strings.NewReader(factsScript), out
	if err := s.Run("sh"); err != nil {
		return nil, odd
	}
	return parseFacts(out.String())
}

func parseFacts(out string) (facts, error) {
	f, at := facts{}, ""
	for line := range strings.Lines(out) {
		if name, ok := strings.CutPrefix(strings.TrimRight(line, "\r\n"), "== cv "); ok {
			if _, twice := f[name]; twice {
				return nil, errors.New("the machine's answer was not understood")
			}
			at = name
			f[at] = ""
			continue
		}
		if at != "" {
			f[at] += line
		}
	}
	for _, name := range []string{"uid", "ca", "unit", "api", "end"} {
		if _, ok := f[name]; !ok {
			return nil, errors.New("the machine's answer was not understood")
		}
	}
	return f, nil
}

// target reads the cluster out of the facts. Everything in them is only what
// the machine says; the app checks the addresses again.
func (f facts) target(l sshLogin) (target, error) {
	var t target
	if strings.TrimSpace(f["uid"]) != "0" {
		return t, errors.New(l.User + " is not root on that machine: Kevaso lets only root in there. Give root@" + l.Host)
	}
	var args []string
	for line := range strings.Lines(f["unit"]) {
		if exec, ok := strings.CutPrefix(strings.TrimSpace(line), "ExecStart="); ok {
			args = strings.Fields(exec)
			break
		}
	}
	if len(args) < 2 {
		return t, errors.New("there is no Kevaso control plane on that machine")
	}
	if args[1] != "control-plane" {
		return t, errors.New("that machine is a worker of a Kevaso cluster: give a control plane's address")
	}
	if slices.Contains(args, "--state-only") {
		return t, errors.New("that machine only keeps the cluster's data and has no API: give another control plane's address")
	}
	flag := func(name string) string {
		if i := slices.Index(args, name); i >= 0 && i+1 < len(args) {
			return args[i+1]
		}
		return ""
	}
	block, _ := pem.Decode([]byte(f["ca"]))
	if block == nil {
		return t, errors.New("that machine does not have its cluster's certificate authority")
	}
	t.fingerprint = fingerprint(block.Bytes)
	if _, err := pinCA([]byte(f["ca"]), t.fingerprint); err != nil {
		return t, errors.New("that machine's certificate authority could not be read")
	}
	for _, name := range []string{l.Name, flag("--cluster"), strings.ReplaceAll(strings.ToLower(l.Host), ".", "-")} {
		if nameRE.MatchString(name) {
			t.Name = name
			break
		}
	}
	if t.Name == "" {
		return t, errors.New("that cluster's name cannot be used here: give a name with at most 40 lowercase letters, digits, dots and dashes")
	}

	// Where the API is: first where its administrators reach it, then where the
	// machine is. The address the person gave wins, since they approved it.
	add := func(list []string, server string) []string {
		if at, err := parseServer(server); server != "" && err == nil && !slices.Contains(list, at) {
			list = append(list, at)
		}
		return list
	}
	var told, own []string
	for _, s := range strings.FieldsFunc(f["api"], func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' }) {
		told = add(told, s)
	}
	for _, name := range []string{"--external-ip", "--internal-ip", "--extra-name"} {
		if ip := flag(name); ip != "" {
			own = add(own, net.JoinHostPort(ip, apiPort))
		}
	}
	given := net.JoinHostPort(strings.ToLower(l.Host), apiPort)
	switch {
	case slices.Contains(told, given), slices.Contains(own, given), len(told)+len(own) == 0:
		t.Servers = []string{given}
	case len(told) > 0:
		t.Servers = told
	default:
		t.Servers = own[:1]
	}
	if len(t.Servers) > maxServers {
		return t, fmt.Errorf("that machine names more than %d addresses for its cluster", maxServers)
	}
	return t, nil
}

// askAddresses has the app open the API's addresses for this sign-in. The app
// asks the person for any that the first approval did not name.
func (d *daemon) askAddresses(ctx context.Context, id string, t target) error {
	answer := make(chan error, 1)
	d.mu.Lock()
	d.opening, d.opened = id, answer
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		d.opening, d.opened = "", nil
		d.mu.Unlock()
	}()
	d.notify("sshAddresses", map[string]any{"id": id, "name": t.Name, "servers": t.Servers})
	select {
	case err := <-answer:
		return err
	case <-time.After(addressIn):
		return errors.New("the cluster's address was not approved in time")
	case <-ctx.Done():
		return ctx.Err()
	}
}

// addressesOpen is the app's answer. why is empty when they are open.
func (d *daemon) addressesOpen(id, why string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if id == "" || d.opening != id || d.opened == nil {
		return errors.New("no sign-in waits for this")
	}
	var err error
	if why != "" {
		err = errors.New(why)
	}
	d.opened <- err
	d.opened = nil
	return nil
}

// localAdmin speaks to kevasod's admin socket as root of the machine.
type localAdmin struct {
	hc *http.Client
	tr *http.Transport
}

func newLocalAdmin(c *ssh.Client) *localAdmin {
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return c.DialContext(ctx, "unix", adminSocket)
	}}
	return &localAdmin{&http.Client{Transport: tr, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, tr}
}

func (a *localAdmin) close() { a.tr.CloseIdleConnections() }

func (a *localAdmin) do(ctx context.Context, method, path string, in, out any) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://kevasod"+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.hc.Do(req)
	var refused *ssh.OpenChannelError
	switch {
	case errors.As(err, &refused) && refused.Reason == ssh.Prohibited:
		return errors.New("that machine's SSH server does not allow forwarding to a socket, which this sign-in needs: see AllowStreamLocalForwarding and DisableForwarding in its sshd_config")
	case err != nil:
		return errors.New("the control plane does not answer on that machine: is kevasod running?")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the control plane on that machine refused (%d)", resp.StatusCode)
	}
	if json.NewDecoder(io.LimitReader(resp.Body, maxReply)).Decode(out) != nil {
		return errors.New("the control plane's answer was not understood")
	}
	return nil
}

// vaultUser is the name to sign in as: the one made for this vault before, if
// that is still as it was made, or else a new one. Nobody else's is touched.
func (d *daemon) vaultUser(ctx context.Context, root *localAdmin, cluster string) (name string, existed bool, err error) {
	var users struct {
		Items []struct {
			Name     string   `json:"name"`
			Groups   []string `json:"groups"`
			Disabled bool     `json:"disabled"`
		} `json:"items"`
	}
	if err := root.do(ctx, http.MethodGet, "/admin/users", nil, &users); err != nil {
		return "", false, err
	}
	if c := d.cluster(cluster); c != nil {
		was, _ := c.get()
		for _, u := range users.Items {
			if was.Machine != nil && u.Name == was.User && strings.HasPrefix(u.Name, madePrefix) && !u.Disabled && slices.Equal(u.Groups, []string{adminGroup}) {
				return u.Name, true, nil
			}
		}
	}
	name = madePrefix + strings.ToLower(rand.Text()[:10])
	for _, u := range users.Items {
		if u.Name == name {
			return "", false, errors.New("that user is there already: try again")
		}
	}
	return name, false, nil
}

func (a *localAdmin) invite(ctx context.Context, t target) (string, error) {
	var out struct {
		User string `json:"user"`
		Code string `json:"code"`
		CA   string `json:"caFingerprint"`
	}
	if err := a.do(ctx, http.MethodPost, "/admin/invites", map[string]any{"user": t.user, "groups": []string{adminGroup}, "ttl": inviteTTL}, &out); err != nil {
		return "", err
	}
	if out.User != t.user || out.CA != t.fingerprint || !strings.HasPrefix(out.Code, invitePrefix) || len(out.Code) > maxInvite {
		return "", errors.New("the control plane's answer was not understood")
	}
	return out.Code, nil
}

func (a *localAdmin) disable(user string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return a.do(ctx, http.MethodPost, "/admin/users/"+user+"/disable", nil, &struct{}{})
}
