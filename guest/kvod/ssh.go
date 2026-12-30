package kvod

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Kevaso Admin's sign-in. The person gives a control plane's SSH address and
// approves it in the app (core/engine/kevasossh.go), which grants the SSH
// plugin's daemon one signature for that login. This daemon logs in with it, as
// root or as a user who may use sudo without a password, reads the cluster's
// CA, and has kevasod sign a certificate for a user of the vault's own, as
// kvoadm does. With that it makes one invite, which it uses at once like any
// other, and then ends the certificate. No key, certificate or code of it is
// ever kept or shown.

const (
	sshPlugin = "ssh"
	callLogin = "v1/login" // {id, server, session, signature, data}: {format, blob}

	// kevasodPath is where kvoadm installs kevasod, and signUser what root runs
	// for a certificate. A name of vaultUserRE follows.
	kevasodPath = "/usr/local/bin/kevasod"
	signUser    = kevasodPath + " admin sign-user --wait 20s --name "
	// withSudo goes before a command of a user who is not root. It never asks
	// for a password.
	withSudo = "env LC_ALL=C sudo -n "
	// madePrefix begins the names of the users made for vaults.
	madePrefix = "credential-vault-"

	sshFor    = 45 * time.Second // to log in and look around
	addressIn = 3 * time.Minute  // for the approval of another address
	signFor   = 45 * time.Second // to have a certificate signed or ended
	askFor    = 30 * time.Second // for one request to the control plane
	offFor    = 15 * time.Second // to disable a user

	// SSHSignInAtMost is all steps of overSSH together: log in, the approval,
	// the CA, a certificate, the users, the sign-in, a user off again, and
	// the certificate ended in two tries.
	SSHSignInAtMost = sshFor + addressIn + caFor + signFor + askFor + signInFor + offFor + 2*signFor

	maxFacts = 256 << 10
	maxKex   = 256 << 10
	apiPort  = "6443"
)

// vaultUserRE is a user made for a vault.
var vaultUserRE = regexp.MustCompile(`^` + madePrefix + `[a-z0-9]{10}$`)

// factsScript says what the machine is. It takes no arguments, and besides it
// only signUser is run there.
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
	// Who logged in, and the fingerprint of the SSH plugin's key. A sign-in
	// of an earlier version has neither.
	User string `json:"user,omitempty"`
	Key  string `json:"key,omitempty"`
}

// leave remembers what a sign-in that went well left in the cluster, for the
// tab.
func (d *daemon) leave(text string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.left = text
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
		d.leave("")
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

// signInUndone ends the last sign-in over SSH again: the app could not keep the
// way to its cluster open.
func (d *daemon) signInUndone(ctx context.Context, id, name string) error {
	c := d.cluster(name)
	d.mu.Lock()
	last := d.linked
	d.mu.Unlock()
	if !d.Admin || id == "" || id != last || c == nil {
		return errors.New("this sign-in cannot be ended")
	}
	s, _ := c.get()
	off := d.mac.drop(name)
	d.signMu.Lock()
	told, err := d.signOut(ctx, name)
	d.signMu.Unlock()
	if err = cmp.Or(err, off); err != nil {
		return err
	}
	why := "The way to " + name + " could not be kept open, so this vault signed out of it again. Try once more."
	if !told {
		why += " Left in " + name + ": the sign-in of " + s.User + ", which could not be told. It ends there by itself; kvoadm users disable " + s.User + " ends it now."
	}
	d.mu.Lock()
	d.fault = why
	d.mu.Unlock()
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
	f, err := readFacts(look, c, l)
	if err != nil {
		return err
	}
	t, err := f.target(l)
	if err != nil {
		return err
	}
	t.machine = &machine{net.JoinHostPort(l.Host, strconv.Itoa(l.Port)), ssh.FingerprintSHA256(host), l.User, ssh.FingerprintSHA256(key)}
	d.mu.Lock()
	full := d.clusters[t.Name] == nil && len(d.clusters) >= maxClusters
	d.mu.Unlock()
	if full {
		return fmt.Errorf("a vault holds at most %d clusters", maxClusters)
	}
	// Nobody has this name: it is made here, for this one sign-in.
	made := madePrefix + strings.ToLower(rand.Text()[:10])
	if err := d.askAddresses(ctx, l.ID, t); err != nil {
		return err
	}
	// Without the API there is no use for a certificate.
	if t.ca, err = fetchCA(ctx, t, d.proxy); err != nil {
		return err
	}
	root, err := d.adminFor(ctx, c, l.User, made, t)
	if err != nil {
		return err
	}
	defer func() {
		if root.end() != nil && root.end() != nil {
			d.leave("In " + t.Name + " a certificate of " + made + " could not be ended. It is good until " + root.until.UTC().Format("2006-01-02 15:04 MST") + ", but its key is gone, so nobody can use it.")
		}
	}()
	existed := false
	if t.user, existed, err = d.vaultUser(ctx, root, t.Name, made); err != nil {
		return err
	}
	invited, answered := false, false
	err = d.signInTo(ctx, t, func(ctx context.Context) (string, error) {
		code, err := root.invite(ctx, t)
		var no errRefused
		failed := errors.As(err, &no)
		invited, answered = !failed || no >= 500, !failed && !errors.Is(err, errUnreachable)
		return code, err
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
		} else if !answered {
			left = "perhaps the user " + t.user + ", an administrator without a sign-in. If kvoadm users list shows them, end them with kvoadm users disable " + t.user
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
		if l.User == rootUser {
			return nil, errors.New("the machine at " + at + " does not let that SSH key in as root. " + tryYourUser(l))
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

const rootUser = "root"

func tryYourUser(l sshLogin) string {
	return "If you normally log in there as another user, give that one, for example ubuntu@" + l.Host
}

// asRoot is a constant command as root of the machine.
func asRoot(user, command string) string {
	if user == rootUser {
		return command
	}
	return withSudo + command
}

// runThere runs one command. What it prints is only what the machine says.
func runThere(ctx context.Context, c *ssh.Client, command, stdin string) (out, errs string, err error) {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	s, err := c.NewSession()
	if err != nil {
		return "", "", err
	}
	defer s.Close()
	o, e := &limited{max: maxFacts}, &limited{max: maxFacts}
	s.Stdin, s.Stdout, s.Stderr = strings.NewReader(stdin), o, e
	err = s.Run(command)
	return o.String(), e.String(), err
}

func readFacts(ctx context.Context, c *ssh.Client, l sshLogin) (facts, error) {
	out, errs, err := runThere(ctx, c, asRoot(l.User, "sh"), factsScript)
	var exit *ssh.ExitError
	if !errors.As(err, &exit) {
		if err != nil {
			return nil, errors.New("the machine's answer was not understood")
		}
		return parseFacts(out)
	}
	switch says := strings.ToLower(errs); {
	case strings.Contains(out, "== cv "):
		return nil, errors.New("the machine's answer was not understood")
	case l.User == rootUser:
		// As cloud images do, which only say who to log in as.
		return nil, errors.New("that machine does not run commands for root. " + tryYourUser(l))
	case exit.ExitStatus() == 127:
		return nil, errors.New("there is no sudo on that machine, so " + l.User + " cannot work as root there: give root@" + l.Host)
	case strings.Contains(says, "password is required"), strings.Contains(says, "terminal is required"), strings.Contains(says, "authentication is required"):
		return nil, errors.New(l.User + " needs sudo without a password on that machine, or give root@" + l.Host)
	case strings.Contains(says, "sudoers"), strings.Contains(says, "not allowed"), strings.Contains(says, "may not run"):
		return nil, errors.New(l.User + " may not use sudo on that machine: give a user who may, or root@" + l.Host)
	}
	return nil, errors.New("sudo did not work for " + l.User + " on that machine: give root@" + l.Host)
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
		return t, errors.New(l.User + " does not become root on that machine, which Kevaso needs: give root@" + l.Host)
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

// briefAdmin is an administrator for the time of one sign-in. The key of its
// certificate is in memory here and nowhere else.
type briefAdmin struct {
	hc    *http.Client
	up    *upstream
	until time.Time
	// replace has a certificate signed that ends those before it of the same
	// name.
	replace func() error
}

// adminFor has kevasod sign a certificate for made, a name that nobody has. The
// key never crosses SSH, and only the approved cluster is asked with it.
func (d *daemon) adminFor(ctx context.Context, c *ssh.Client, user, made string, t target) (*briefAdmin, error) {
	odd := errors.New("the control plane's answer was not understood")
	if !vaultUserRE.MatchString(made) {
		return nil, odd
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(t.ca))
	sign := func(flags string) (tls.Certificate, *x509.Certificate, error) {
		var none tls.Certificate
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), signFor)
		defer cancel()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return none, nil, err
		}
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: made}}, key)
		if err != nil {
			return none, nil, err
		}
		out, _, err := runThere(ctx, c, asRoot(user, signUser+made+flags), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})))
		if err != nil {
			return none, nil, errors.New("the control plane on that machine did not take the sign-in: is kevasod running?")
		}
		lines := strings.Split(strings.TrimSpace(out), "\n")
		var got struct{ Certificate, CA string }
		if json.Unmarshal([]byte(lines[len(lines)-1]), &got) != nil {
			return none, nil, odd
		}
		block, _ := pem.Decode([]byte(got.Certificate))
		if block == nil {
			return none, nil, odd
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !key.PublicKey.Equal(cert.PublicKey) {
			return none, nil, odd
		}
		if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil || cert.Subject.CommonName != "user:"+made {
			return none, nil, odd
		}
		return tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key, Leaf: cert}, cert, nil
	}
	cert, leaf, err := sign("")
	if err != nil {
		if errors.Is(err, odd) { // there may be one all the same
			_, _, _ = sign(" --replace")
		}
		return nil, err
	}
	cfg := func() *tls.Config { return &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}} }
	up := &upstream{servers: t.Servers, h2: transport(cfg(), d.proxy, true), h1: transport(cfg(), d.proxy, false)}
	return &briefAdmin{
		hc:    &http.Client{Transport: up, Timeout: askFor, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		up:    up,
		until: leaf.NotAfter,
		// The key of the new one is dropped here, so nobody has a certificate of
		// this name that is good.
		replace: func() error { _, _, err := sign(" --replace"); return err },
	}, nil
}

// end ends the certificate in the cluster.
func (a *briefAdmin) end() error {
	a.up.close()
	return a.replace()
}

// errRefused is an HTTP status of the cluster's. Below 500 nothing was done.
type errRefused int

func (e errRefused) Error() string {
	return fmt.Sprintf("the cluster refused the administrator made for this sign-in (%d)", int(e))
}

func (a *briefAdmin) do(ctx context.Context, method, path string, in, out any) error {
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := a.hc.Do(req)
	if err != nil {
		return errUnreachable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errRefused(resp.StatusCode)
	}
	if json.NewDecoder(io.LimitReader(resp.Body, maxReply)).Decode(out) != nil {
		return errors.New("the control plane's answer was not understood")
	}
	return nil
}

// vaultUser is the name to sign in as: the one made for this vault before, if
// that is still as it was made, or else made. Nobody else's is touched.
func (d *daemon) vaultUser(ctx context.Context, root *briefAdmin, cluster, made string) (name string, existed bool, err error) {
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
	for _, u := range users.Items {
		if u.Name == made {
			return "", false, errors.New("that user is there already: try again")
		}
	}
	return made, false, nil
}

func (a *briefAdmin) invite(ctx context.Context, t target) (string, error) {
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

func (a *briefAdmin) disable(user string) error {
	ctx, cancel := context.WithTimeout(context.Background(), offFor)
	defer cancel()
	return a.do(ctx, http.MethodPost, "/admin/users/"+user+"/disable", nil, &struct{}{})
}
