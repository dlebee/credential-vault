package keys

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// record is what the service keeps about one credential.
type record struct {
	Kind string `json:"kind"`
	RP   string `json:"rp"`
	ID   []byte `json:"id"`
	Pub  []byte `json:"publicKey"`
	UV   bool   `json:"uv"`
	Half []byte `json:"half"`           // the service's half of every secret
	Seal []byte `json:"seal,omitempty"` // Hello: the public sealing key
}

// store keeps records, one file each, in a folder only the service can read.
type store struct{ dir string }

func (s store) path(id []byte) string {
	h := sha256.Sum256(id)
	return filepath.Join(s.dir, hex.EncodeToString(h[:16])+".json")
}

func (s store) load(id []byte) (record, error) {
	var r record
	b, err := os.ReadFile(s.path(id))
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("keys: a stored key is damaged: %w", err)
	}
	if !bytes.Equal(r.ID, id) || len(r.Half) != 32 {
		return r, errors.New("keys: a stored key is damaged")
	}
	return r, nil
}

// add stores a new credential with a fresh half.
func (s store) add(r record) (record, error) {
	r.Half = make([]byte, 32)
	if _, err := rand.Read(r.Half); err != nil {
		return r, err
	}
	return r, s.save(r)
}

func (s store) save(r record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), s.path(r.ID))
}

func (s store) all(kind string) ([]record, error) {
	es, err := os.ReadDir(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []record
	for _, e := range es {
		if filepath.Ext(e.Name()) != ".json" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.dir, e.Name()))
		var r record
		if err == nil && json.Unmarshal(b, &r) == nil && r.Kind == kind {
			out = append(out, r)
		}
	}
	return out, nil
}

// mix joins the key's secret with the service's half.
func (r record) mix(secret []byte, label string) ([]byte, error) {
	if len(secret) != 32 || len(r.Half) != 32 {
		return nil, ErrNoSecret
	}
	in := append(bytes.Clone(secret), r.Half...)
	defer clear(in)
	return hkdf.Key(sha256.New, in, r.ID, "credential-vault/windows/v1/"+label, 32)
}
