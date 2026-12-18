// Package fake is a software keystore for tests: no hardware, no prompt.
// Never used by the real app.
package fake

import (
	"crypto/ecdh"
	"crypto/rand"
	"errors"

	"github.com/dlebee/credential-vault/src/core/keystore"
)

// Store behaves like a biometric keystore. Deny makes the next prompts fail
// as if cancelled; Invalidate makes every existing key unusable, as a
// fingerprint change does.
type Store struct {
	Deny       bool
	generation byte
	Prompts    []string
}

func (s *Store) Name() string { return "fake" }

func (s *Store) Create() (*keystore.Key, error) {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &keystore.Key{Handle: append([]byte{s.generation}, k.Bytes()...), PublicKey: k.PublicKey().Bytes()}, nil
}

func (s *Store) Agree(k *keystore.Key, peer []byte, reason string) ([]byte, error) {
	s.Prompts = append(s.Prompts, reason)
	if len(k.Handle) < 2 || k.Handle[0] != s.generation {
		return nil, keystore.ErrInvalidated
	}
	if s.Deny {
		return nil, keystore.ErrDenied
	}
	priv, err := ecdh.P256().NewPrivateKey(k.Handle[1:])
	if err != nil {
		return nil, errors.New("fake: bad handle")
	}
	pub, err := ecdh.P256().NewPublicKey(peer)
	if err != nil {
		return nil, err
	}
	return priv.ECDH(pub)
}

// Invalidate simulates enrolling or removing a fingerprint.
func (s *Store) Invalidate() { s.generation++ }
