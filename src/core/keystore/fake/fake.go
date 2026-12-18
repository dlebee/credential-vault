// Package fake is a software keystore for tests: no hardware, no prompt.
// Never used by the real app.
package fake

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"sync"

	"github.com/dlebee/credential-vault/src/core/keystore"
)

// Store behaves like a biometric keystore. Deny makes the next prompts fail
// as if cancelled; Hang makes them wait until withdrawn (the user walked
// away); Invalidate makes every existing key unusable, as a fingerprint
// change does. Prompts records every reason shown, in order.
type Store struct {
	mu         sync.Mutex
	Deny       bool
	Hang       bool
	generation byte
	Prompts    []string
	waiting    chan struct{} // see Hanging
}

func (s *Store) Name() string { return "fake" }

func (s *Store) Create() (*keystore.Key, error) {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	g := s.generation
	s.mu.Unlock()
	return &keystore.Key{Handle: append([]byte{g}, k.Bytes()...), PublicKey: k.PublicKey().Bytes()}, nil
}

func (s *Store) Agree(k *keystore.Key, peer []byte, reason string) ([]byte, error) {
	return s.AgreeContext(context.Background(), k, peer, reason)
}

// prompt records reason and answers the way Deny and Hang say.
func (s *Store) prompt(ctx context.Context, reason string) error {
	s.mu.Lock()
	s.Prompts = append(s.Prompts, reason)
	deny, hang := s.Deny, s.Hang
	if hang && s.waiting != nil {
		close(s.waiting)
		s.waiting = nil
	}
	s.mu.Unlock()
	if deny {
		return keystore.ErrDenied
	}
	if hang {
		<-ctx.Done()
		return keystore.ErrCancelled
	}
	return nil
}

func (s *Store) AgreeContext(ctx context.Context, k *keystore.Key, peer []byte, reason string) ([]byte, error) {
	s.mu.Lock()
	gen := s.generation
	s.mu.Unlock()
	if len(k.Handle) < 2 || k.Handle[0] != gen {
		s.mu.Lock()
		s.Prompts = append(s.Prompts, reason)
		s.mu.Unlock()
		return nil, keystore.ErrInvalidated
	}
	if err := s.prompt(ctx, reason); err != nil {
		return nil, err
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

// Verify is the biometric-only check: a prompt, no key.
func (s *Store) Verify(ctx context.Context, reason string) error { return s.prompt(ctx, reason) }

// Last is the most recent prompt's reason ("" if none).
func (s *Store) Last() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.Prompts) == 0 {
		return ""
	}
	return s.Prompts[len(s.Prompts)-1]
}

// Count is how many prompts were shown.
func (s *Store) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.Prompts)
}

// Set changes how the next prompts are answered.
func (s *Store) Set(deny, hang bool) {
	s.mu.Lock()
	s.Deny, s.Hang = deny, hang
	s.mu.Unlock()
}

// Hanging returns a channel that is closed when the next hanging prompt is up.
func (s *Store) Hanging() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.waiting = make(chan struct{})
	return s.waiting
}

// Invalidate simulates enrolling or removing a fingerprint.
func (s *Store) Invalidate() { s.mu.Lock(); s.generation++; s.mu.Unlock() }
