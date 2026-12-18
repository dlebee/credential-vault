//go:build linux

package main

// Git plugin (proven in lab e12): SSH keys that never leave the vault.
//
//   vsock 1027  ssh-agent protocol. Keys are /root/.ssh/*.key (OpenSSH
//               private key files on the encrypted disk). The Mac may list
//               and sign; add/remove/lock/unlock are refused and there is no
//               export. Every request is audited to the host (vsock 1026).
//               Rules: SSHSIG namespaces other than "git" are refused; with
//               /root/.ssh/allowed_hosts, logins only to those host keys.
//   vsock 1028  admin, one request per connection:
//                 "keygen <name>\n" -> new ed25519 key, answers its public key
//                 "pubkeys\n"       -> one public key per line
//                 "kube-import\n<base64>\n"  -> merge a kubeconfig
//                 "install\n<json>\n<files>" -> install a plugin's tools (plugins.go)
//                 "tools\n"         -> installed plugin versions, JSON
//                 "remove\n<json>\n" -> delete a plugin's tools and sign-in
//                 "git-https\n<json>\n" -> set the git HTTPS hosts (githttp.go)
//                 "runtime-install\n<json>\n<rpms>" -> install a runtime (runtimes.go)
//                 "runtimes\n"      -> installed runtimes and who uses them, JSON
//                 "runtime-remove\n<name>\n" -> remove a runtime nothing uses

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sys/unix"
)

const (
	sshAgentPort = 1027
	gitCredPort  = 1028
)

func startGitServices() {
	if ln, err := listenVsock(sshAgentPort); err == nil {
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					agent.ServeAgent(&vaultAgent{}, c)
				}()
			}
		}()
	} else {
		say("ssh-agent: %v", err)
	}
	if ln, err := listenVsock(gitCredPort); err == nil {
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go gitCred(c)
			}
		}()
	} else {
		say("git-cred: %v", err)
	}
}

// audit sends one line to the host's command log (vsock 1026).
func audit(f string, a ...any) {
	line := "[git-audit] " + fmt.Sprintf(f, a...) + "\n"
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
	if err != nil {
		return
	}
	defer unix.Close(fd)
	if unix.Connect(fd, &unix.SockaddrVM{CID: hostCID, Port: cmdLogPort}) == nil {
		unix.Write(fd, []byte(line))
	}
}

// --- ssh-agent ----------------------------------------------------------------

var errRefused = errors.New("refused by the vault")

type vaultAgent struct {
	mu        sync.Mutex
	boundHost string // SHA256 fingerprint from session-bind@openssh.com
}

func loadSigners() ([]ssh.Signer, error) {
	files, _ := filepath.Glob("/root/.ssh/*.key")
	var out []ssh.Signer
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		s, err := ssh.ParsePrivateKey(b)
		if err != nil {
			say("ssh key %s: %v", f, err)
			continue
		}
		out = append(out, s)
	}
	return out, nil
}

func (a *vaultAgent) List() ([]*agent.Key, error) {
	ss, _ := loadSigners()
	var keys []*agent.Key
	for _, s := range ss {
		pk := s.PublicKey()
		keys = append(keys, &agent.Key{Format: pk.Type(), Blob: pk.Marshal(), Comment: "vault"})
	}
	audit("list keys=%d", len(keys))
	return keys, nil
}

func (a *vaultAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return a.SignWithFlags(key, data, 0)
}

func (a *vaultAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	fp := ssh.FingerprintSHA256(key)
	kind := describe(data)
	a.mu.Lock()
	bound := a.boundHost
	a.mu.Unlock()
	if strings.HasPrefix(kind, "sshsig ") && kind != "sshsig namespace=git" {
		audit("sign DENY key=%s %s (only namespace git)", fp, kind)
		return nil, errRefused
	}
	if strings.HasPrefix(kind, "userauth ") {
		if allowed, ok := allowedHosts(); ok {
			if bound == "" || !allowed[bound] {
				audit("sign DENY key=%s %s host=%q not in allowed_hosts", fp, kind, bound)
				return nil, errRefused
			}
		}
	}
	ss, _ := loadSigners()
	for _, s := range ss {
		if string(s.PublicKey().Marshal()) != string(key.Marshal()) {
			continue
		}
		var sig *ssh.Signature
		var err error
		if as, ok := s.(ssh.AlgorithmSigner); ok && key.Type() == ssh.KeyAlgoRSA {
			alg := ssh.KeyAlgoRSA
			if flags&agent.SignatureFlagRsaSha256 != 0 {
				alg = ssh.KeyAlgoRSASHA256
			} else if flags&agent.SignatureFlagRsaSha512 != 0 {
				alg = ssh.KeyAlgoRSASHA512
			}
			sig, err = as.SignWithAlgorithm(rand.Reader, data, alg)
		} else {
			sig, err = s.Sign(rand.Reader, data)
		}
		h := sha256.Sum256(data)
		audit("sign OK key=%s %s host=%q data_sha256=%s", fp, kind, bound, hex.EncodeToString(h[:8]))
		return sig, err
	}
	audit("sign DENY key=%s unknown key", fp)
	return nil, errors.New("no such key in the vault")
}

func (a *vaultAgent) Add(agent.AddedKey) error {
	audit("add DENY (keys are created inside the vault)")
	return errRefused
}
func (a *vaultAgent) Remove(k ssh.PublicKey) error { audit("remove DENY"); return errRefused }
func (a *vaultAgent) RemoveAll() error             { audit("remove-all DENY"); return errRefused }
func (a *vaultAgent) Lock([]byte) error            { audit("lock DENY"); return errRefused }
func (a *vaultAgent) Unlock([]byte) error          { audit("unlock DENY"); return errRefused }
func (a *vaultAgent) Signers() ([]ssh.Signer, error) {
	return nil, errRefused // never reachable over the wire; no export exists
}

func (a *vaultAgent) Extension(typ string, contents []byte) ([]byte, error) {
	if typ == "session-bind@openssh.com" {
		// string hostkey, string session id, string signature, bool forwarding
		var m struct {
			HostKey   []byte
			SessionID []byte
			Sig       []byte
			Forward   bool
		}
		if err := ssh.Unmarshal(contents, &m); err != nil {
			audit("session-bind malformed: %v", err)
			return nil, agent.ErrExtensionUnsupported
		}
		hk, err := ssh.ParsePublicKey(m.HostKey)
		if err != nil {
			return nil, agent.ErrExtensionUnsupported
		}
		var sig ssh.Signature
		if ssh.Unmarshal(m.Sig, &sig) != nil || hk.Verify(m.SessionID, &sig) != nil {
			audit("session-bind DENY bad host signature")
			return nil, errRefused
		}
		a.mu.Lock()
		a.boundHost = ssh.FingerprintSHA256(hk)
		a.mu.Unlock()
		audit("session-bind host=%s forwarded=%v", ssh.FingerprintSHA256(hk), m.Forward)
		return nil, nil
	}
	audit("extension %q unsupported", typ)
	return nil, agent.ErrExtensionUnsupported
}

func allowedHosts() (map[string]bool, bool) {
	b, err := os.ReadFile("/root/.ssh/allowed_hosts")
	if err != nil {
		return nil, false
	}
	m := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			m[strings.Fields(l)[0]] = true
		}
	}
	return m, true
}

// describe says what is being signed: an SSH login or an SSHSIG (git commit).
func describe(data []byte) string {
	if strings.HasPrefix(string(data), "SSHSIG") {
		r := data[6:]
		if len(r) >= 4 {
			n := binary.BigEndian.Uint32(r)
			if int(n) <= len(r)-4 {
				return "sshsig namespace=" + string(r[4:4+n])
			}
		}
		return "sshsig namespace=?"
	}
	var ua struct {
		Session []byte
		Type    byte
		User    string
		Service string
		Method  string
		Rest    []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(data, &ua) == nil && ua.Type == 50 {
		return fmt.Sprintf("userauth user=%s method=%s", ua.User, ua.Method)
	}
	return "unknown"
}

// --- admin ------------------------------------------------------------------

func gitCred(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	op, err := br.ReadString('\n')
	if err != nil {
		return
	}
	op = strings.TrimSpace(op)
	switch {
	case op == "kube-import":
		// One base64 line: a kubeconfig to merge into /root/.kube/config.
		line, err := br.ReadString('\n')
		if err != nil && line == "" {
			fmt.Fprint(c, "error no kubeconfig\n")
			return
		}
		data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(line))
		if err != nil {
			fmt.Fprint(c, "error bad encoding\n")
			return
		}
		fmt.Fprint(c, kubeImport(data))
	case op == "install":
		// A JSON header line, then the files (lab e14; the engine downloaded them).
		fmt.Fprint(c, installTool(br))
	case op == "runtime-install":
		fmt.Fprint(c, runtimeInstall(br))
	case op == "runtimes":
		fmt.Fprint(c, runtimesList())
	case op == "runtime-remove":
		line, _ := br.ReadString('\n')
		fmt.Fprint(c, runtimeRemove(strings.TrimSpace(line)))
	case op == "tools":
		fmt.Fprint(c, installedTools())
	case op == "remove":
		line, _ := br.ReadString('\n')
		fmt.Fprint(c, removeTool(line))
	case op == "git-https":
		// One JSON line: the vault's git HTTPS hosts (see githttp.go).
		line, _ := br.ReadString('\n')
		fmt.Fprint(c, setGitHosts(line))
	case op == "git-token-check":
		// One line: the entry's host. Says whether its token source works,
		// never the token itself.
		line, _ := br.ReadString('\n')
		host := strings.TrimSpace(line)
		hosts, err := loadGitHosts()
		h, ok := hosts[host]
		if err != nil || !ok {
			fmt.Fprint(c, "error not a git host in this vault\n")
			return
		}
		if _, err := gitToken(host, h); err != nil {
			fmt.Fprintf(c, "error %s\n", err)
			return
		}
		fmt.Fprint(c, "ok\n")
	case op == "pubkeys":
		ss, _ := loadSigners()
		for _, sg := range ss {
			fmt.Fprintf(c, "%s\n", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sg.PublicKey()))))
		}
	case strings.HasPrefix(op, "keygen "):
		name := filepath.Base(strings.TrimSpace(strings.TrimPrefix(op, "keygen ")))
		if name == "" || name == "." || strings.ContainsAny(name, "/\\ ") {
			fmt.Fprint(c, "error bad key name\n")
			return
		}
		if _, err := os.Stat("/root/.ssh/" + name + ".key"); err == nil {
			fmt.Fprint(c, "error a key with that name exists\n")
			return
		}
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Fprintf(c, "error %v\n", err)
			return
		}
		blk, err := ssh.MarshalPrivateKey(priv, "vault:"+name)
		if err != nil {
			fmt.Fprintf(c, "error %v\n", err)
			return
		}
		os.MkdirAll("/root/.ssh", 0o700)
		if err := os.WriteFile("/root/.ssh/"+name+".key", pem.EncodeToMemory(blk), 0o600); err != nil {
			fmt.Fprintf(c, "error %v\n", err)
			return
		}
		unix.Sync()
		pub, _ := ssh.NewPublicKey(priv.Public())
		audit("keygen %s %s", name, ssh.FingerprintSHA256(pub))
		fmt.Fprintf(c, "%s vault:%s\n", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), name)
	default:
		fmt.Fprint(c, "error unknown op\n")
	}
}

// kubeImport merges a kubeconfig into /root/.kube/config with kubectl (the
// new file wins on name clashes it doesn't share), keeping credentials inline.
func kubeImport(data []byte) string {
	rootMu.Lock()
	root := rootPath
	rootMu.Unlock()
	if _, err := lookInRoot(root, "kubectl", env); err != nil {
		return "error kubectl isn't in this vault: add or reinstall the Kubernetes plugin first\n"
	}
	os.MkdirAll("/root/.kube", 0o700)
	tmp := "/root/.kube/.import.yaml"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return "error " + err.Error() + "\n"
	}
	defer os.Remove(tmp)
	check := exec.Command("kubectl", "config", "view", "--kubeconfig", tmp, "-o", "jsonpath={.contexts[*].name}")
	check.Env = env
	if rel, err := inRoot(check); err == nil {
		defer rel()
	}
	if out, err := check.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) == "" {
		return "error that file isn't a kubeconfig with contexts\n"
	}
	paths := tmp
	if _, err := os.Stat("/root/.kube/config"); err == nil {
		paths = "/root/.kube/config:" + tmp
	}
	merge := exec.Command("kubectl", "config", "view", "--flatten", "--raw")
	merge.Env = append(os.Environ(), "KUBECONFIG="+paths)
	if rel, err := inRoot(merge); err == nil {
		defer rel()
	}
	out, err := merge.Output()
	if err != nil {
		return "error merging: " + err.Error() + "\n"
	}
	if err := os.WriteFile("/root/.kube/config.new", out, 0o600); err != nil {
		return "error " + err.Error() + "\n"
	}
	if err := os.Rename("/root/.kube/config.new", "/root/.kube/config"); err != nil {
		return "error " + err.Error() + "\n"
	}
	unix.Sync()
	audit("kubeconfig imported")
	return "ok\n"
}
