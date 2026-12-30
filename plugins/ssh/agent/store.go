package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/dlebee/credential-vault/core/sshhost"
)

const (
	maxKeys  = 32
	maxHosts = 128 // as many as the app writes
)

// A key's name is also the name of a file, here and on the computer.
var keyNameRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9._]{0,30}[a-z0-9])?$`)

var errDisk = errors.New("the vault's disk did not take it")

// source is where keys come from: their public halves, and signatures made
// with them. The agent knows no more than this, so keys can come from
// somewhere else than the store one day.
type source interface {
	public() []pubKey
	// sign signs data with the key whose public half is blob.
	sign(blob, data []byte, algorithm string) (*ssh.Signature, error)
}

type pubKey struct {
	name string
	key  ssh.PublicKey
}

// store has the keys and the servers they are for, on the vault's disk. The
// private half of a key never leaves it.
type store struct {
	dir string

	mu    sync.Mutex
	keys  []storedKey
	hosts []host
}

type storedKey struct {
	name string
	made bool
	sig  ssh.AlgorithmSigner
}

type host struct {
	Host string `json:"host"`
	Key  string `json:"key"`
}

// keyFile is keys/NAME.json.
type keyFile struct {
	Name    string `json:"name"`
	Made    bool   `json:"made,omitempty"` // in this vault, not brought in
	Private string `json:"private"`
}

func openStore(data string) (*store, error) {
	s := &store{dir: data}
	if err := os.MkdirAll(filepath.Join(data, "keys"), 0o700); err != nil {
		return nil, fmt.Errorf("data dir: %w", err)
	}
	files, _ := filepath.Glob(filepath.Join(data, "keys", "*"))
	for _, file := range files {
		if strings.HasSuffix(file, ".tmp") {
			_ = os.Remove(file)
			continue
		}
		raw, err := os.ReadFile(file)
		var f keyFile
		if err != nil || json.Unmarshal(raw, &f) != nil || file != s.keyPath(f.Name) {
			continue
		}
		if sig, err := ssh.ParsePrivateKey([]byte(f.Private)); err == nil {
			s.keys = append(s.keys, storedKey{f.Name, f.Made, sig.(ssh.AlgorithmSigner)})
		}
	}
	if raw, err := os.ReadFile(s.hostsPath()); err == nil {
		_ = json.Unmarshal(raw, &s.hosts)
	}
	return s, nil
}

func (s *store) keyPath(name string) string { return filepath.Join(s.dir, "keys", name+".json") }
func (s *store) hostsPath() string          { return filepath.Join(s.dir, "hosts.json") }

func writeFile(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return errDisk
	}
	_, err = f.Write(raw)
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return errDisk
	}
	return nil
}

// nameFree says why a new key cannot have this name.
func (s *store) nameFree(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.free(name)
}

func (s *store) free(name string) error {
	switch {
	case !keyNameRE.MatchString(name):
		return errors.New("give the key a short name: small letters, digits, dots and dashes, at most 32")
	case s.find(name) >= 0:
		return errors.New("this vault already has a key named " + name)
	case len(s.keys) >= maxKeys:
		return fmt.Errorf("a vault holds at most %d keys", maxKeys)
	}
	return nil
}

func (s *store) find(name string) int {
	return slices.IndexFunc(s.keys, func(k storedKey) bool { return k.name == name })
}

// add keeps a private key: one of ed25519, RSA and ECDSA.
func (s *store) add(name string, private any, made bool) error {
	block, err := ssh.MarshalPrivateKey(private, name)
	if err != nil {
		return errKind
	}
	sig, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return errKind
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.free(name); err != nil {
		return err
	}
	for _, k := range s.keys {
		if bytes.Equal(k.sig.PublicKey().Marshal(), sig.PublicKey().Marshal()) {
			return errors.New("this vault already has that key, as " + k.name)
		}
	}
	if err := writeFile(s.keyPath(name), keyFile{name, made, string(pem.EncodeToMemory(block))}); err != nil {
		return err
	}
	s.keys = append(s.keys, storedKey{name, made, sig.(ssh.AlgorithmSigner)})
	return nil
}

func (s *store) make(name string) error {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	return s.add(name, private, true)
}

// remove deletes a key for good, and the servers it was for.
func (s *store) remove(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.find(name)
	if i < 0 {
		return errors.New("this vault has no key named " + name)
	}
	hosts := slices.DeleteFunc(slices.Clone(s.hosts), func(h host) bool { return h.Key == name })
	if err := writeFile(s.hostsPath(), hosts); err != nil {
		return err
	}
	s.hosts = hosts
	if err := os.Remove(s.keyPath(name)); err != nil {
		return errDisk
	}
	s.keys = slices.Delete(s.keys, i, i+1)
	return nil
}

func (s *store) addHost(name, key string) error {
	name, err := sshhost.Clean(name)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.find(key) < 0 {
		return errors.New("choose a key for the server")
	}
	for _, h := range s.hosts {
		if strings.EqualFold(h.Host, name) {
			return errors.New(h.Host + " is here already, with key " + h.Key + ". Take it out first")
		}
	}
	if len(s.hosts) >= maxHosts {
		return fmt.Errorf("a vault holds at most %d servers", maxHosts)
	}
	hosts := append(slices.Clone(s.hosts), host{name, key})
	if err := writeFile(s.hostsPath(), hosts); err != nil {
		return err
	}
	s.hosts = hosts
	return nil
}

func (s *store) removeHost(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	hosts := slices.DeleteFunc(slices.Clone(s.hosts), func(h host) bool { return h.Host == name })
	if err := writeFile(s.hostsPath(), hosts); err != nil {
		return err
	}
	s.hosts = hosts
	return nil
}

func (s *store) public() []pubKey {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]pubKey, 0, len(s.keys))
	for _, k := range s.keys {
		out = append(out, pubKey{k.name, k.sig.PublicKey()})
	}
	return out
}

func (s *store) sign(blob, data []byte, algorithm string) (*ssh.Signature, error) {
	s.mu.Lock()
	var sig ssh.AlgorithmSigner
	for _, k := range s.keys {
		if bytes.Equal(k.sig.PublicKey().Marshal(), blob) {
			sig = k.sig
		}
	}
	s.mu.Unlock()
	if sig == nil {
		return nil, errors.New("no such key")
	}
	return sig.SignWithAlgorithm(rand.Reader, data, algorithm)
}

var (
	errKind       = errors.New("this kind of key is not taken: only Ed25519, RSA and ECDSA keys are")
	errNoKey      = errors.New("that is not a private key. Copy the whole file, from the BEGIN line to the END line, or the reference of the private key's own field")
	errPassphrase = errors.New("that passphrase does not open the key")
	errNeedPass   = errors.New("the key has a passphrase")
)

// parseKey reads a private key as it is pasted. A prompt may have turned its
// line ends into spaces or dropped them.
func parseKey(text, passphrase []byte) (any, error) {
	s := strings.TrimSpace(strings.ReplaceAll(string(text), "\r\n", "\n"))
	switch {
	case strings.HasPrefix(s, "PuTTY-User-Key-File"):
		return nil, errors.New("that is a PuTTY key. In PuTTYgen choose Conversions, Export OpenSSH key, and paste that one")
	case strings.HasPrefix(s, "ssh-"), strings.HasPrefix(s, "ecdsa-"), strings.HasPrefix(s, "sk-"), strings.Contains(s, "PUBLIC KEY"):
		return nil, errors.New("that is the public half of a key. Paste the private one, from the file without .pub")
	case strings.Contains(s, "BEGIN ENCRYPTED PRIVATE KEY"):
		return nil, errors.New("this key's format cannot be read with its passphrase. Change a copy of it with ssh-keygen -p -f FILE, then paste that")
	}
	const dash = "-----"
	p := strings.Split(s, dash)
	if len(p) != 5 || p[0] != "" || p[4] != "" || !strings.HasPrefix(p[1], "BEGIN ") || !strings.HasPrefix(p[3], "END ") {
		return nil, errNoKey
	}
	body := p[2]
	if strings.Contains(body, "Proc-Type:") {
		// The old encrypted format has header lines, which need their ends.
		if !strings.Contains(strings.TrimSpace(body), "\n") {
			return nil, errors.New("the key lost its line ends on the way. Change a copy of it with ssh-keygen -p -f FILE, then paste that")
		}
	} else {
		body = "\n" + strings.Join(strings.Fields(body), "") + "\n"
	}
	raw := []byte(dash + p[1] + dash + body + dash + p[3] + dash + "\n")
	defer clear(raw)
	var key any
	var err error
	if len(passphrase) > 0 {
		key, err = ssh.ParseRawPrivateKeyWithPassphrase(raw, passphrase)
	} else {
		key, err = ssh.ParseRawPrivateKey(raw)
	}
	var missing *ssh.PassphraseMissingError
	switch {
	case errors.As(err, &missing):
		return nil, errNeedPass
	case err != nil && len(passphrase) > 0:
		return nil, errPassphrase
	case err != nil && strings.Contains(err.Error(), "unhandled key type"):
		return nil, errKind
	case err != nil:
		return nil, errNoKey
	}
	switch k := key.(type) {
	case *ed25519.PrivateKey, ed25519.PrivateKey, *ecdsa.PrivateKey:
	case *rsa.PrivateKey:
		if k.N.BitLen() < 2048 {
			return nil, errors.New("this RSA key is too short to be safe: at least 2048 bits are needed. Make a new key here instead")
		}
	default:
		return nil, errKind
	}
	return key, nil
}
