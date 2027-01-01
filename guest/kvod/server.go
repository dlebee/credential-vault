package kvod

import (
	"bufio"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	codeParseError     = -32700
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternalError  = -32603
	maxControlLine     = 1 << 20
	maxInvite          = 4 << 10
	maxClusters        = 32 // as many as the app writes contexts for
	// pendingFor is how long the invite code of a prepared sign-in is
	// waited for. The app's prompt is open for a shorter time.
	pendingFor = 15 * time.Minute
	signInFor  = 90 * time.Second // for one sign-in with an invite
)

// quiet drops what net/http would log: addresses and paths are the person's.
var quiet = log.New(io.Discard, "", 0)

type daemon struct {
	Plugin
	vault                 string
	control, tool, secret string // sockets
	integration           string // the supervisor's, for calls between plugins
	shell                 string // the socket for the vault's own shell
	home                  string // the vault's, which its shell has too
	dir                   string // the clusters' files
	proxy                 func(*http.Request) (*url.URL, error)
	mac                   *macSwitch

	renewing sync.WaitGroup // sign-ins whose answer must reach the disk
	signMu   sync.Mutex     // one sign-in or sign-out at a time
	shellMu  sync.Mutex     // held while the shell's files are written

	mu       sync.Mutex
	clusters map[string]*cluster
	lives    map[*live]struct{}
	conns    map[*controlConn]struct{}
	pending  *target // waits for its invite code
	until    time.Time
	busy     bool
	fault    string // how the last sign-in failed
	left     string // Kevaso Admin: what the last sign-in left in the cluster
	checked  time.Time
	linked   string            // the ID of the last sign-in the app started that is over
	grants   map[string]*grant // Kevaso Admin: invites the app granted
	opening  string            // Kevaso Admin: the sign-in that waits for its addresses
	opened   chan error
}

func newDaemon(p Plugin, getenv func(string) string) (*daemon, error) {
	env := func(k string) string { return strings.TrimSpace(getenv(k)) }
	d := &daemon{Plugin: p, vault: env("CV_VAULT"), control: env("CV_CONTROL_SOCKET"), tool: env("CV_CHANNEL_" + strings.ToUpper(p.Tool) + "_SOCKET"), secret: env("CV_CHANNEL_SECRET_SOCKET"), integration: env("CV_INTEGRATION_SOCKET"),
		proxy:    http.ProxyFromEnvironment, // the vault's egress
		clusters: map[string]*cluster{}, lives: map[*live]struct{}{}, conns: map[*controlConn]struct{}{}}
	data := env("CV_DATA_DIR")
	for k, v := range map[string]string{"CV_VAULT": d.vault, "CV_CONTROL_SOCKET": d.control, "CV_DATA_DIR": data} {
		if v == "" {
			return nil, errors.New(k + " is empty")
		}
	}
	d.dir = filepath.Join(data, "clusters")
	if err := os.MkdirAll(d.dir, 0o700); err != nil {
		return nil, fmt.Errorf("data dir: %w", err)
	}
	d.load()
	remember := d.control + ".switch"
	if p.Admin {
		remember = ""
	}
	d.mac = newMacSwitch(remember)
	if sock := d.control + ".shell"; len(sock) <= maxSocket {
		d.home, d.shell = env("HOME"), sock
	}
	return d, nil
}

func (d *daemon) file(name string) string { return filepath.Join(d.dir, name+".json") }

// load reads the clusters. A file that cannot be read is left alone: the
// cluster is not there until its sign-in is made again.
func (d *daemon) load() {
	files, _ := filepath.Glob(filepath.Join(d.dir, "*"))
	for _, file := range files {
		if strings.HasSuffix(file, ".tmp") {
			_ = os.Remove(file)
			continue
		}
		raw, err := os.ReadFile(file)
		var s saved
		if err != nil || json.Unmarshal(raw, &s) != nil || file != d.file(s.Name) {
			continue
		}
		if c, err := openCluster(file, s, d.proxy); err == nil {
			d.clusters[s.Name] = c
		}
	}
}

func (d *daemon) cluster(name string) *cluster {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.clusters[name]
}

func (d *daemon) all() []*cluster {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]*cluster, 0, len(d.clusters))
	for _, c := range d.clusters {
		out = append(out, c)
	}
	return out
}

// finish waits for renewals that are under way, for at most limit.
func (d *daemon) finish(limit time.Duration) {
	done := make(chan struct{})
	go func() { d.renewing.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(limit):
	}
}

// prepare reads a kvo login line and holds it until the invite code comes.
func (d *daemon) prepare(line, name string) (target, error) {
	t, err := parseLogin(line, name)
	if err != nil {
		return t, err
	}
	if err := d.room(t.Name); err != nil {
		return t, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.pending, d.until, d.fault = &t, time.Now().Add(pendingFor), ""
	return t, nil
}

// room reports whether a sign-in to the cluster name can begin.
func (d *daemon) room(name string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.busy {
		return errBusy
	}
	if d.clusters[name] == nil && len(d.clusters) >= maxClusters {
		return fmt.Errorf("a vault holds at most %d clusters", maxClusters)
	}
	return nil
}

func (d *daemon) forget() {
	d.mu.Lock()
	d.pending = nil
	d.mu.Unlock()
}

// serveSecret takes the invite code from the app's own prompt.
func (d *daemon) serveSecret(ctx context.Context, ln net.Listener) error {
	return accept(ctx, ln, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		var hdr [4]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 || n > maxInvite {
			return
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		d.mu.Lock()
		t := d.pending
		if time.Now().After(d.until) {
			t = nil
		}
		d.pending = nil
		d.mu.Unlock()
		if t == nil {
			return // not asked for
		}
		// People paste the whole line, "invite code: kvi_…".
		invite := strings.TrimSpace(string(body))
		if i := strings.Index(invite, invitePrefix); i > 0 {
			invite = invite[i:]
		}
		if !d.start(ctx, "signInDone", func() {
			err := d.signInTo(ctx, *t, func(context.Context) (string, error) { return invite, nil })
			d.mu.Lock()
			d.fault = ""
			if err != nil {
				d.fault = err.Error()
			}
			d.mu.Unlock()
		}) {
			return
		}
		_, _ = io.WriteString(c, "ok\n")
	})
}

// signInTo signs in to t with an invite code and keeps the sign-in. It asks for
// the code when the cluster is known to be the right one.
func (d *daemon) signInTo(ctx context.Context, t target, invite func(context.Context) (string, error)) error {
	d.signMu.Lock()
	defer d.signMu.Unlock()
	d.renewing.Add(1)
	defer d.renewing.Done()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), signInFor)
	defer cancel()

	ca, err := fetchCA(ctx, t, d.proxy)
	if err != nil {
		return err
	}
	old := d.cluster(t.Name)
	if old != nil {
		if was, _ := old.get(); was.CA != ca {
			return errors.New("this vault already has another cluster named " + t.Name + ". Give this one another name, or sign out of that one first")
		}
	}
	s := saved{Name: t.Name, Servers: t.Servers, CA: ca, Role: t.role, Machine: t.machine}
	c, err := openCluster(d.file(t.Name), s, d.proxy)
	if err != nil {
		return err
	}
	code, err := invite(ctx)
	if err != nil {
		return err
	}
	if err := signIn(ctx, c.up, code, &s); err != nil {
		return err
	}
	err = d.whoAmI(ctx, c.up, &s)
	switch {
	case err != nil:
	case s.Admin && !d.Admin && t.role != roleAdmin:
		err = errAdmin
	case !s.Admin && t.role == roleAdmin:
		err = errors.New("the cluster did not make " + s.User + " an administrator")
	case !s.Admin && d.Admin:
		err = errNotAdmin
	case t.user != "" && s.User != t.user:
		err = errors.New("the cluster signed in another user than " + t.user)
	}
	if err != nil {
		_ = revoke(ctx, c.up, s.Refresh)
		return err
	}
	if old != nil {
		old.tokenMu.Lock()
		defer old.tokenMu.Unlock()
		was, _ := old.get()
		s.Folder = was.Folder
	}
	if c.save(s) != nil {
		_ = revoke(ctx, c.up, s.Refresh)
		return errDisk
	}
	d.mu.Lock()
	d.clusters[t.Name] = c
	d.mu.Unlock()
	d.tellShell()
	if old != nil {
		old.gone = true
		d.cut(t.Name)
		was, _ := old.get()
		_ = revoke(ctx, old.up, was.Refresh)
		old.up.close()
	}
	return nil
}

// maxFolder is the longest path of a cluster folder that is remembered.
const maxFolder = 1 << 10

// setFolder remembers the cluster folder on the computer that kvoadm uses with
// this cluster, for the next time the switch goes on. It decides nothing.
func (d *daemon) setFolder(name, folder string) error {
	c := d.cluster(name)
	if !d.Admin || c == nil || len(folder) > maxFolder {
		return errors.New("the folder could not be saved")
	}
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	now, _ := c.get()
	if c.gone {
		return errors.New("the folder could not be saved")
	}
	now.Folder = folder
	if c.save(now) != nil {
		return errDisk
	}
	return nil
}

// checkAll asks every cluster who its sign-in is.
func (d *daemon) checkAll(ctx context.Context) {
	var wg sync.WaitGroup
	for _, c := range d.all() {
		wg.Go(func() { d.check(ctx, c) })
	}
	wg.Wait()
	d.mu.Lock()
	d.checked = time.Now()
	d.mu.Unlock()
}

// signOutAll is for a plugin that is being removed. told says whether every
// cluster knows.
func (d *daemon) signOutAll(ctx context.Context) (told bool, err error) {
	d.signMu.Lock()
	defer d.signMu.Unlock()
	var wg sync.WaitGroup
	list := d.all()
	errs, knows := make([]error, len(list)), make([]bool, len(list))
	for i, c := range list {
		s, _ := c.get()
		wg.Go(func() { knows[i], errs[i] = d.signOut(ctx, s.Name) })
	}
	wg.Wait()
	return !slices.Contains(knows, false), errors.Join(errs...)
}

// serve listens on the daemon's sockets until ctx is cancelled.
func (d *daemon) serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type service struct {
		path string
		run  func(context.Context, net.Listener) error
	}
	var wg sync.WaitGroup
	errc := make(chan error, 4)
	for _, s := range []service{{d.control, d.serveControl}, {d.tool, d.serveTool}, {d.secret, d.serveSecret}, {d.shell, d.serveShell}} {
		if s.path == "" {
			continue
		}
		_ = os.Remove(s.path)
		ln, err := net.Listen("unix", s.path)
		if err != nil {
			cancel()
			wg.Wait()
			return fmt.Errorf("listen: %w", err)
		}
		wg.Go(func() {
			stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
			defer stop()
			errc <- s.run(ctx, ln)
		})
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
		if err == nil {
			err = errors.New("server stopped")
		}
	}
	cancel()
	wg.Wait()
	return err
}

func accept(ctx context.Context, ln net.Listener, serve func(net.Conn)) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { _ = c.Close() })
			defer stop()
			serve(c)
		}()
	}
}

// start runs work in the background, one at a time, and tells the tab when it
// is done. It reports whether it started.
func (d *daemon) start(ctx context.Context, done string, work func()) bool {
	d.mu.Lock()
	if d.busy {
		d.mu.Unlock()
		return false
	}
	d.busy = true
	d.mu.Unlock()
	go func() {
		work()
		d.mu.Lock()
		d.busy = false
		d.mu.Unlock()
		d.notify(done, d.status())
	}()
	return true
}

// status is what plugin.wasm draws. It never has a token.
type status struct {
	Clusters []clusterStatus `json:"clusters"`
	Busy     bool            `json:"busy,omitempty"`
	Error    string          `json:"error,omitempty"` // of the last sign-in
	Left     string          `json:"left,omitempty"`  // what that left in the cluster
	Link     string          `json:"link,omitempty"`  // the last sign-in the app started that is over
}

type clusterStatus struct {
	Name    string   `json:"name"`
	User    string   `json:"user"`
	Servers []string `json:"servers"`
	Admin   bool     `json:"admin,omitempty"`
	Role    string   `json:"role,omitempty"`
	Ended   bool     `json:"ended,omitempty"`
	Error   string   `json:"error,omitempty"`
	// Kevaso Admin only: for the app, which compares the CA with the cluster
	// folder's, and for the tab.
	CA     string `json:"ca,omitempty"`
	Folder string `json:"folder,omitempty"`
	// Cert is the CA itself, for the cluster folder the app makes.
	Cert string `json:"cert,omitempty"`
	// Machine is for the app, which compares the server key, and for the tab.
	Machine *machine `json:"machine,omitempty"`
}

func (d *daemon) status() status {
	st := status{Clusters: []clusterStatus{}}
	for _, c := range d.all() {
		s, fault := c.get()
		cs := clusterStatus{Name: s.Name, User: s.User, Servers: s.Servers, Admin: s.Admin, Role: s.Role, Ended: s.Refresh == "", Error: fault}
		if d.Admin {
			cs.CA, cs.Folder, cs.Cert, cs.Machine = c.fingerprint(), s.Folder, s.CA, s.Machine
		}
		st.Clusters = append(st.Clusters, cs)
	}
	slices.SortFunc(st.Clusters, func(a, b clusterStatus) int { return strings.Compare(a.Name, b.Name) })
	d.mu.Lock()
	defer d.mu.Unlock()
	st.Busy, st.Error, st.Left, st.Link = d.busy, d.fault, d.left, d.linked
	return st
}

// look is status for a tab that opens: it has the clusters asked when that
// was not done for a while.
func (d *daemon) look(ctx context.Context) status {
	d.mu.Lock()
	stale := len(d.clusters) > 0 && time.Since(d.checked) > checkFor
	d.mu.Unlock()
	if stale {
		d.start(ctx, "refreshDone", func() { d.checkAll(ctx) })
	}
	return d.status()
}

type controlConn struct {
	conn net.Conn
	mu   sync.Mutex
}

func (c *controlConn) write(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err = c.conn.Write(append(b, '\n'))
	return err
}

func (d *daemon) notify(method string, params any) {
	d.mu.Lock()
	conns := make([]*controlConn, 0, len(d.conns))
	for c := range d.conns {
		conns = append(conns, c)
	}
	d.mu.Unlock()
	for _, c := range conns {
		_ = c.write(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
	}
}

func (d *daemon) serveControl(ctx context.Context, ln net.Listener) error {
	return accept(ctx, ln, func(conn net.Conn) {
		out := &controlConn{conn: conn}
		d.mu.Lock()
		d.conns[out] = struct{}{}
		d.mu.Unlock()
		defer func() {
			d.mu.Lock()
			delete(d.conns, out)
			d.mu.Unlock()
		}()
		in := bufio.NewScanner(conn)
		in.Buffer(make([]byte, 0, 64<<10), maxControlLine)
		for in.Scan() {
			req, reply := parse(in.Bytes())
			switch {
			case reply != nil:
				_ = out.write(reply)
			case len(req.ID) == 0:
			case req.Method == "macSwitch":
				// Here, so that on and off keep their order.
				_ = out.write(d.handle(ctx, req))
			default:
				// A sign-out can wait for a cluster that is away. Switching
				// off must not wait behind it.
				go func() { _ = out.write(d.handle(ctx, req)) }()
			}
		}
	})
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcRequest struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		On       *bool             `json:"on"`
		Clusters map[string]string `json:"clusters"` // Kevaso Admin: name and CA of those the switch is on for
		Line     string            `json:"line"`
		Name     string            `json:"name"`
		Folder   string            `json:"folder"`
		// The link of the two plugins (link.go).
		ID      string   `json:"id"`
		User    string   `json:"user"`
		Role    string   `json:"role"`
		CA      string   `json:"ca"`
		Servers []string `json:"servers"`
		OK      bool     `json:"ok"`
		// Kevaso Admin's sign-in (ssh.go).
		Login sshLogin `json:"login"`
		Why   string   `json:"why"`
	} `json:"params"`
}

// parse reads a request. The second result is the answer to one it cannot.
func parse(line []byte) (req rpcRequest, bad *rpcResponse) {
	if err := json.Unmarshal(line, &req); err != nil {
		return req, &rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{codeParseError, "parse error"}}
	}
	return req, nil
}

func (d *daemon) handle(ctx context.Context, req rpcRequest) *rpcResponse {
	out := &rpcResponse{JSONRPC: "2.0", ID: req.ID}
	fail := func(err error) { out.Error = &rpcError{codeInternalError, err.Error()} }
	if d.Admin && (req.Method == "prepare" || req.Method == "forget") {
		req.Method = "" // it takes no login line
	}
	switch req.Method {
	case "status":
		out.Result = d.look(ctx)
	case "refresh":
		d.start(ctx, "refreshDone", func() { d.checkAll(ctx) })
		out.Result = d.status()
	case "prepare":
		t, err := d.prepare(req.Params.Line, req.Params.Name)
		if err != nil {
			fail(err)
			break
		}
		out.Result = t
	case "forget":
		// The approval or the prompt was turned down.
		d.forget()
		out.Result = d.status()
	case "signOut":
		var off error
		if d.Admin {
			// The same cluster signed in to again is a new approval.
			off = d.mac.drop(req.Params.Name)
		}
		d.signMu.Lock()
		told, err := d.signOut(ctx, req.Params.Name)
		d.signMu.Unlock()
		if err = cmp.Or(err, off); err != nil {
			fail(err)
			break
		}
		out.Result = map[string]bool{"told": told}
	case "folder":
		if err := d.setFolder(req.Params.Name, req.Params.Folder); err != nil {
			fail(err)
			break
		}
		out.Result = d.status()
	case "macSwitch":
		if req.Params.On == nil {
			out.Error = &rpcError{codeInvalidParams, "on is required"}
			break
		}
		if d.Admin && *req.Params.On && len(req.Params.Clusters) == 0 {
			out.Error = &rpcError{codeInvalidParams, "clusters are required"}
			break
		}
		err := d.mac.set(*req.Params.On, req.Params.Clusters)
		d.cutSwitched()
		if err != nil {
			fail(err)
			break
		}
		out.Result = map[string]bool{"on": *req.Params.On}
	case "grantInvite":
		// From the app only, after the person's approval, as signInWith is.
		if err := d.allow(req.Params.ID, req.Params.Name, req.Params.User, req.Params.Role, req.Params.CA); err != nil {
			fail(err)
			break
		}
		out.Result = map[string]bool{"granted": true}
	case "dropInvite":
		d.settle(req.Params.ID, false)
		out.Result = map[string]bool{"granted": false}
	case "signInOverSSH":
		// From the app only, as addressesOpen is.
		if err := d.signInOverSSH(ctx, req.Params.Login); err != nil {
			fail(err)
			break
		}
		out.Result = d.status()
	case "addressesOpen":
		if err := d.addressesOpen(req.Params.ID, req.Params.Why); err != nil {
			fail(err)
			break
		}
		out.Result = map[string]bool{"open": req.Params.Why == ""}
	case "signInUndone":
		if err := d.signInUndone(ctx, req.Params.ID, req.Params.Name); err != nil {
			fail(err)
			break
		}
		out.Result = d.status()
	case "signInWith":
		if err := d.signInWith(ctx, req.Params.ID, target{Name: req.Params.Name, Servers: req.Params.Servers, fingerprint: req.Params.CA, role: req.Params.Role}, req.Params.User); err != nil {
			fail(err)
			break
		}
		out.Result = d.status()
	case linkNamespace + callInvite:
		code, err := d.invite(ctx, req.Params.ID)
		if err != nil {
			fail(err)
			break
		}
		out.Result = map[string]string{"code": code}
	case linkNamespace + callInviteDone:
		out.Result = map[string]string{"left": d.settle(req.Params.ID, req.Params.OK)}
	case "uninstall":
		// The plugin is being removed; the supervisor deletes its folder.
		// The switch goes with it: a plugin installed next in this open vault
		// starts switched off.
		d.forget()
		off := d.mac.end()
		d.cut("")
		told, err := d.signOutAll(ctx)
		if err = errors.Join(off, err); err != nil {
			fail(err)
			break
		}
		out.Result = map[string]bool{"signedOut": told}
	default:
		out.Error = &rpcError{codeMethodNotFound, "method not found"}
	}
	return out
}
