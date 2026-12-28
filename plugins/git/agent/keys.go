package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Key is one signing key stored in the vault. Private holds the seed on
// disk and is never returned on control or the ssh channel.
type Key struct {
	// ID is the table row id.
	ID string `json:"id"`
	// Name is the label the user typed.
	Name string `json:"name"`
	// Type is the key algorithm, always ed25519.
	Type string `json:"type"`
	// Public is the authorized_keys line.
	Public string `json:"public"`
	// Fingerprint is the shortened SHA256 fingerprint.
	Fingerprint string `json:"fingerprint"`
	// Comment is the ssh public-key comment.
	Comment string `json:"comment"`
	// Made is the date the key was created.
	Made string `json:"made"`
	// Sign is true when this key signs commits.
	Sign bool `json:"sign"`
	// NeedsUse is true for a key made since the agent signs only with the
	// key in use. A key without it was made earlier; see activeLocked.
	NeedsUse bool `json:"needsUse,omitempty"`
	// Private is the hex seed. It stays in the vault.
	Private string `json:"private,omitempty"`
}

type keyStore struct {
	mu   sync.Mutex
	dir  string
	keys []Key
}

func openKeys(dir string) (*keyStore, error) {
	s := &keyStore{dir: dir}
	b, err := os.ReadFile(filepath.Join(dir, "keys.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, fmt.Errorf("read keys: %w", err)
	}
	if err := json.Unmarshal(b, &s.keys); err != nil {
		return nil, fmt.Errorf("parse keys: %w", err)
	}
	// Whether a key from before signs without being chosen is decided
	// here, once, and written down: only a key that is alone and was never
	// chosen does. It is not asked again when keys are deleted later.
	if len(s.keys) > 1 || s.chosenLocked() {
		if s.allNeedUseLocked() {
			if err := s.saveLocked(); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

func (s *keyStore) chosenLocked() bool {
	for _, k := range s.keys {
		if k.Sign {
			return true
		}
	}
	return false
}

// allNeedUseLocked marks every key as one that signs only when chosen,
// and reports whether that changed any. Every change to the keys does
// this, so a key that was never chosen cannot start to sign later.
func (s *keyStore) allNeedUseLocked() (changed bool) {
	for i := range s.keys {
		if !s.keys[i].NeedsUse {
			s.keys[i].NeedsUse, changed = true, true
		}
	}
	return changed
}

func (s *keyStore) saveLocked() error {
	b, err := json.MarshalIndent(s.keys, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, "keys.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return fmt.Errorf("write keys: %w", err)
	}
	return os.Rename(tmp, filepath.Join(s.dir, "keys.json"))
}

func (s *keyStore) list() []Key {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Key, len(s.keys))
	for i, k := range s.keys {
		k.Private = ""
		out[i] = k
	}
	return out
}

func (s *keyStore) make(name, vault string, now time.Time) (Key, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "signing"
	}
	if len(name) > 64 {
		return Key{}, fmt.Errorf("key name is too long")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Key{}, fmt.Errorf("generate key: %w", err)
	}
	blob := marshalEd25519Public(pub)
	id, err := randomID()
	if err != nil {
		return Key{}, err
	}
	k := Key{
		ID:          id,
		Name:        name,
		Type:        "ed25519",
		Public:      "ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + " " + name + "@" + vault,
		Fingerprint: fingerprint(blob),
		Comment:     name + "@" + vault,
		Made:        now.UTC().Format("2 Jan"),
		NeedsUse:    true,
		Private:     base64.StdEncoding.EncodeToString(priv),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys = append(s.keys, k)
	s.allNeedUseLocked()
	if err := s.saveLocked(); err != nil {
		return Key{}, err
	}
	k.Private = ""
	return k, nil
}

func (s *keyStore) delete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.keys[:0]
	found := false
	for _, k := range s.keys {
		if k.ID == id {
			found = true
			continue
		}
		out = append(out, k)
	}
	if !found {
		return fmt.Errorf("unknown key")
	}
	s.keys = out
	s.allNeedUseLocked()
	return s.saveLocked()
}

func (s *keyStore) use(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := false
	for _, k := range s.keys {
		if k.ID == id {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("unknown key")
	}
	for i := range s.keys {
		s.keys[i].Sign = s.keys[i].ID == id
	}
	s.allNeedUseLocked()
	return s.saveLocked()
}

func (s *keyStore) signing() (Key, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.keys {
		if k.Sign {
			k.Private = ""
			return k, true
		}
	}
	return Key{}, false
}

// activeLocked is the key the ssh channel lists and signs with: the one
// chosen with useKey, or none. A vault from before that rule whose only
// key was never chosen keeps signing with it, until a key is made, chosen
// or deleted: each of those marks every key (needsUse), for good.
func (s *keyStore) activeLocked() []Key {
	for _, k := range s.keys {
		if k.Sign {
			return []Key{k}
		}
	}
	if len(s.keys) == 1 && !s.keys[0].NeedsUse {
		return []Key{s.keys[0]}
	}
	return nil
}

// privateFor is the private half of the active key, when blob is its
// public half.
func (s *keyStore) privateFor(blob []byte) (ed25519.PrivateKey, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	want := base64.StdEncoding.EncodeToString(blob)
	for _, k := range s.activeLocked() {
		raw, err := base64.StdEncoding.DecodeString(strings.Fields(k.Public)[1])
		if err != nil {
			continue
		}
		if base64.StdEncoding.EncodeToString(raw) != want {
			continue
		}
		priv, err := base64.StdEncoding.DecodeString(k.Private)
		if err != nil || len(priv) != ed25519.PrivateKeySize {
			return nil, false
		}
		return ed25519.PrivateKey(priv), true
	}
	return nil, false
}

// identities is the active key without its private half.
func (s *keyStore) identities() []Key {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.activeLocked()
	for i := range out {
		out[i].Private = ""
	}
	return out
}

func marshalEd25519Public(pub ed25519.PublicKey) []byte {
	var b []byte
	b = appendString(b, "ssh-ed25519")
	b = appendBytes(b, pub)
	return b
}

func fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	enc := base64.RawStdEncoding.EncodeToString(sum[:])
	if len(enc) > 12 {
		return "SHA256:" + enc[:4] + "…" + enc[len(enc)-3:]
	}
	return "SHA256:" + enc
}

func randomID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("key id: %w", err)
	}
	return "key-" + hex.EncodeToString(b[:]), nil
}

func appendString(b []byte, s string) []byte {
	return appendBytes(b, []byte(s))
}

func appendBytes(b []byte, v []byte) []byte {
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(v)))
	b = append(b, n[:]...)
	return append(b, v...)
}

func parseString(b []byte) (string, []byte, bool) {
	if len(b) < 4 {
		return "", nil, false
	}
	n := binary.BigEndian.Uint32(b[:4])
	if int(n) > len(b)-4 {
		return "", nil, false
	}
	return string(b[4 : 4+n]), b[4+n:], true
}

func parseBytes(b []byte) ([]byte, []byte, bool) {
	s, rest, ok := parseString(b)
	return []byte(s), rest, ok
}
