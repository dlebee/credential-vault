//go:build fakes

package kevaso

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

const adminSocket = "/run/kevaso/admin.sock"

// Machine is the control plane's host as SSH shows it: root logs in, a script
// reads what it is, and kevasod's admin socket can be reached through it.
type Machine struct {
	ln  net.Listener
	kev *Server

	mu sync.Mutex
	MachineState
	key    ssh.Signer
	logins []string // USER KEY-FINGERPRINT
	ran    []string
	open   map[net.Conn]struct{}
}

// MachineState is what a test can change, with Set.
type MachineState struct {
	UID  string // 0
	Unit string // of kevasod; empty is no Kevaso
	API  string // /etc/kevaso/api-server
	Raw  string // when set, everything the script prints
	// Allow says who may log in. Nil is everyone.
	Allow func(user string, key ssh.PublicKey) bool
	// NoForwarding is an sshd that forwards nothing, and Down a kevasod
	// that does not run.
	NoForwarding, Down bool
	// OnScript is called when the script runs.
	OnScript func()
}

// Unit is kevasod's unit on a control plane, with these arguments.
func Unit(args string) string {
	return "[Service]\nExecStart=/usr/local/bin/kevasod " + args + "\nRestart=always\n"
}

// StartMachine serves SSH for the machine of kev, which is at address.
func StartMachine(kev *Server, address string) (*Machine, error) {
	m := &Machine{kev: kev, open: map[net.Conn]struct{}{}, MachineState: MachineState{UID: "0", Unit: Unit("control-plane --name home1 --internal-ip " + address + " --cluster home --store etcd")}}
	m.NewHostKey()
	var err error
	if m.ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := m.ln.Accept()
			if err != nil {
				return
			}
			go m.serve(c)
		}
	}()
	return m, nil
}

// Close ends the server and its connections.
func (m *Machine) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for c := range m.open {
		_ = c.Close()
	}
	return m.ln.Close()
}

// Addr is where it listens, 127.0.0.1:PORT.
func (m *Machine) Addr() string { return m.ln.Addr().String() }

// Set changes the machine.
func (m *Machine) Set(change func(*MachineState)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	change(&m.MachineState)
}

// NewHostKey gives the machine another server key.
func (m *Machine) NewHostKey() {
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := ssh.NewSignerFromKey(private)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.key = key
}

// HostKey is the server key.
func (m *Machine) HostKey() ssh.PublicKey {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.key.PublicKey()
}

// Logins are the users who logged in, each with their key's fingerprint.
func (m *Machine) Logins() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.logins...)
}

// Ran are the commands that were run.
func (m *Machine) Ran() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.ran...)
}

// Open is how many SSH connections there are.
func (m *Machine) Open() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.open)
}

func (m *Machine) state() MachineState {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.MachineState
}

func (m *Machine) serve(c net.Conn) {
	m.mu.Lock()
	m.open[c] = struct{}{}
	key := m.key
	m.mu.Unlock()
	defer func() {
		_ = c.Close()
		m.mu.Lock()
		delete(m.open, c)
		m.mu.Unlock()
	}()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if allow := m.state().Allow; allow != nil && !allow(meta.User(), k) {
			return nil, errors.New("not here")
		}
		return &ssh.Permissions{Extensions: map[string]string{"key": ssh.FingerprintSHA256(k)}}, nil
	}}
	cfg.AddHostKey(key)
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	m.mu.Lock()
	m.logins = append(m.logins, conn.User()+" "+conn.Permissions.Extensions["key"])
	m.mu.Unlock()
	go ssh.DiscardRequests(reqs)
	for ch := range chans {
		switch ch.ChannelType() {
		case "session":
			go m.session(ch)
		case "direct-streamlocal@openssh.com":
			go m.forward(ch)
		default:
			_ = ch.Reject(ssh.UnknownChannelType, "no")
		}
	}
}

func (m *Machine) session(nc ssh.NewChannel) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer ch.Close()
	for req := range reqs {
		var cmd struct{ Command string }
		if req.Type != "exec" || ssh.Unmarshal(req.Payload, &cmd) != nil {
			_ = req.Reply(false, nil)
			continue
		}
		_ = req.Reply(true, nil)
		script, _ := io.ReadAll(ch)
		m.mu.Lock()
		m.ran = append(m.ran, cmd.Command)
		m.mu.Unlock()
		st := m.state()
		if st.OnScript != nil {
			st.OnScript()
		}
		status := uint32(0)
		switch {
		case cmd.Command != "sh" || !bytes.HasPrefix(script, []byte("echo '== cv uid'\n")):
			status = 127
		case st.Raw != "":
			_, _ = io.WriteString(ch, st.Raw)
		default:
			_, _ = fmt.Fprintf(ch, "== cv uid\n%s\n== cv ca\n%s\n== cv unit\n%s\n== cv api\n%s\n== cv end\n", st.UID, m.kev.CA(), st.Unit, st.API)
		}
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
		return
	}
}

// oneConn is a listener with one connection.
type oneConn struct {
	c    chan net.Conn
	done chan struct{}
}

func (l *oneConn) Accept() (net.Conn, error) {
	select {
	case c := <-l.c:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *oneConn) Close() error   { return nil }
func (l *oneConn) Addr() net.Addr { return &net.UnixAddr{Name: adminSocket, Net: "unix"} }

func (m *Machine) forward(nc ssh.NewChannel) {
	var to struct {
		Path, Reserved string
		Port           uint32
	}
	st := m.state()
	switch {
	case ssh.Unmarshal(nc.ExtraData(), &to) != nil || to.Path != adminSocket || st.Down:
		_ = nc.Reject(ssh.ConnectionFailed, "open failed")
		return
	case st.NoForwarding || !strings.HasPrefix(st.UID, "0"):
		_ = nc.Reject(ssh.Prohibited, "open failed")
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	// HTTP on a pipe: a channel has no deadlines.
	here, there := net.Pipe()
	l := &oneConn{c: make(chan net.Conn, 1), done: make(chan struct{})}
	l.c <- there
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.kev.mu.Lock()
		m.kev.requests = append(m.kev.requests, Request{r.Method, r.URL.RequestURI(), "local", r.Header.Clone()})
		m.kev.mu.Unlock()
		m.kev.local.ServeHTTP(w, r)
	})}
	go func() { _ = srv.Serve(l) }()
	go func() { _, _ = io.Copy(ch, here); _ = ch.Close() }()
	_, _ = io.Copy(here, ch)
	_ = here.Close()
	close(l.done)
	_ = srv.Close()
}

// State is the machine as it is now.
func (m *Machine) State() MachineState { return m.state() }
