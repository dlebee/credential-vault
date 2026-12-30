//go:build fakes

package kevaso

import (
	"bytes"
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

// What a machine runs, besides the script.
const (
	sudo     = "env LC_ALL=C sudo -n "
	signUser = "/usr/local/bin/kevasod admin sign-user --wait 20s --name "
)

var signedNameRE = regexp.MustCompile(`^credential-vault-[a-z0-9]{10}$`)

// Machine is the control plane's host as SSH shows it: root logs in, or a user
// who has sudo, a script reads what it is, and kevasod signs certificates.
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
	UID  string // of root, 0
	Sudo string // of everyone else: "" works, "password", "denied" or "missing"
	Unit string // of kevasod; empty is no Kevaso
	API  string // /etc/kevaso/api-server
	Raw  string // when set, everything the script prints
	// Allow says who may log in. Nil is everyone.
	Allow func(user string, key ssh.PublicKey) bool
	// NoRoot is a machine that lets root log in only to say who to log in as,
	// Down a kevasod that does not run, and NoReplace one that ends no
	// certificate.
	NoRoot, Down, NoReplace bool
	// When set: what kevasod prints for a certificate, the cluster that signs
	// it, the name in it, and the request it is for instead of the one given.
	Signed   string
	SignWith *Server
	SignAs   string
	SignFor  []byte
	// More are other server keys that it has, and Kex, when set, the only key
	// exchanges.
	More []ssh.Signer
	Kex  []string
	// OnScript is called when the script runs, OnReplace when a certificate
	// is about to be ended.
	OnScript, OnReplace func()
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
	st := m.state()
	for _, k := range st.More {
		cfg.AddHostKey(k)
	}
	cfg.KeyExchanges = st.Kex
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
			go m.session(ch, conn.User())
		default:
			_ = ch.Reject(ssh.UnknownChannelType, "no")
		}
	}
}

func (m *Machine) session(nc ssh.NewChannel, user string) {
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
		in, _ := io.ReadAll(ch)
		m.mu.Lock()
		m.ran = append(m.ran, user+": "+cmd.Command)
		m.mu.Unlock()
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{m.exec(ch, user, cmd.Command, in)}))
		return
	}
}

func (m *Machine) exec(ch ssh.Channel, user, command string, in []byte) uint32 {
	st := m.state()
	say := func(text string) { _, _ = io.WriteString(ch.Stderr(), text+"\n") }
	uid := st.UID
	switch as, ok := strings.CutPrefix(command, sudo); {
	case user == "root" && st.NoRoot:
		_, _ = io.WriteString(ch, "Please login as the user \"ubuntu\" rather than the user \"root\".\n")
		return 142
	case user == "root":
	case !ok:
		uid = "1000"
	case st.Sudo == "missing":
		say("env: 'sudo': No such file or directory")
		return 127
	case st.Sudo == "password":
		say("sudo: a password is required")
		return 1
	case st.Sudo == "denied":
		say("Sorry, user " + user + " may not run sudo on home1.")
		return 1
	default:
		command = as
	}
	name, isSign := strings.CutPrefix(command, signUser)
	switch {
	case command == "sh" && bytes.HasPrefix(in, []byte("echo '== cv uid'\n")):
		if st.OnScript != nil {
			st.OnScript()
		}
		if st.Raw != "" {
			_, _ = io.WriteString(ch, st.Raw)
			return 0
		}
		_, _ = fmt.Fprintf(ch, "== cv uid\n%s\n== cv ca\n%s\n== cv unit\n%s\n== cv api\n%s\n== cv end\n", uid, m.kev.CA(), st.Unit, st.API)
		return 0
	case isSign:
		name, replace := strings.CutSuffix(name, " --replace")
		if replace && st.OnReplace != nil {
			st.OnReplace()
		}
		if uid != "0" || st.Down || replace && st.NoReplace || !signedNameRE.MatchString(name) {
			say("kevasod: no")
			return 1
		}
		if st.SignFor != nil {
			in = st.SignFor
		}
		by := cmp.Or(st.SignWith, m.kev)
		cert, err := by.SignUser(cmp.Or(st.SignAs, name), in, replace)
		if err != nil {
			say(err.Error())
			return 1
		}
		if st.Signed != "" {
			_, _ = io.WriteString(ch, st.Signed)
			return 0
		}
		_ = json.NewEncoder(ch).Encode(map[string]string{"certificate": string(cert), "ca": string(m.kev.CA())})
		return 0
	}
	return 127
}

// State is the machine as it is now.
func (m *Machine) State() MachineState { return m.state() }
