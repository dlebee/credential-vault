// Package seal wraps a secret to a P-256 public key (ECIES: ephemeral ECDH,
// HKDF-SHA256, AES-256-GCM). Sealing needs only the public key and never
// prompts. Opening needs the ECDH shared secret, which for vaults only the
// Secure Enclave can produce, after Touch ID.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// Box is a sealed secret.
type Box struct {
	Ephemeral  []byte `json:"ephemeral"`  // X9.63 P-256 public key
	Nonce      []byte `json:"nonce"`      // 12 bytes
	Ciphertext []byte `json:"ciphertext"` // AES-256-GCM, tag included
}

const info = "credential-vault/seal/v1"

func deriveKey(shared, ephemeral, recipient []byte) ([]byte, error) {
	salt := append(append([]byte{}, ephemeral...), recipient...)
	return hkdf.Key(sha256.New, shared, salt, info, 32)
}

// Seal wraps secret to recipient (X9.63 P-256 public key). aad is bound to
// the box, for example the vault name, so a box can't be moved to another vault.
func Seal(recipient, secret, aad []byte) (*Box, error) {
	pub, err := ecdh.P256().NewPublicKey(recipient)
	if err != nil {
		return nil, err
	}
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := eph.ECDH(pub)
	if err != nil {
		return nil, err
	}
	ephPub := eph.PublicKey().Bytes()
	key, err := deriveKey(shared, ephPub, recipient)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return &Box{Ephemeral: ephPub, Nonce: nonce, Ciphertext: gcm.Seal(nil, nonce, secret, aad)}, nil
}

// Open unwraps b given the ECDH shared secret between the recipient's private
// key and b.Ephemeral.
func Open(b *Box, recipient, shared, aad []byte) ([]byte, error) {
	key, err := deriveKey(shared, b.Ephemeral, recipient)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	out, err := gcm.Open(nil, b.Nonce, b.Ciphertext, aad)
	if err != nil {
		return nil, errors.New("seal: cannot open box (wrong key or tampered)")
	}
	return out, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// Wipe overwrites b with zeros.
func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
