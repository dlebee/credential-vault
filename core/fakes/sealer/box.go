//go:build fakes

package sealer

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

// ECIES for the software enclave: ephemeral P-256 ECDH, HKDF-SHA256,
// AES-256-GCM. The long-term private key is used only while opening.
//
// Layout of a wrapped blob:
//
//	"CVS1" | ephemeral public (65, uncompressed) | nonce (12) | ciphertext || tag
//
// HKDF salt is ephemeral public || recipient public.
// HKDF info is "credential-vault/sealer/v1".
// Associated data is key id, a zero byte, then the label.

const (
	ephSize   = 65
	nonceSize = 12
	tagSize   = 16
	kdfLen    = 32
	kdfInfo   = "credential-vault/sealer/v1"
)

var (
	frameMagic  = []byte("CVS1")
	errRejected = errors.New("wrapped data rejected")
)

func headerSize() int { return len(frameMagic) + ephSize + nonceSize }

func aadFor(id, label string) []byte {
	b := make([]byte, 0, len(id)+1+len(label))
	b = append(b, id...)
	b = append(b, 0)
	b = append(b, label...)
	return b
}

func deriveKey(shared, ephemeral, recipient []byte) ([]byte, error) {
	salt := make([]byte, 0, len(ephemeral)+len(recipient))
	salt = append(salt, ephemeral...)
	salt = append(salt, recipient...)
	key, err := hkdf.Key(sha256.New, shared, salt, kdfInfo, kdfLen)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	return key, nil
}

func seal(pub *ecdh.PublicKey, plaintext, aad []byte) ([]byte, error) {
	if pub == nil {
		return nil, errors.New("seal: nil public key")
	}
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("seal: ephemeral key: %w", err)
	}
	shared, err := eph.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("seal: ecdh: %w", err)
	}
	defer wipe(shared)
	ephPub := eph.PublicKey().Bytes()
	if len(ephPub) != ephSize || ephPub[0] != 0x04 {
		return nil, fmt.Errorf("seal: ephemeral public key is %d bytes", len(ephPub))
	}
	recip := pub.Bytes()
	key, err := deriveKey(shared, ephPub, recip)
	if err != nil {
		return nil, fmt.Errorf("seal: %w", err)
	}
	defer wipe(key)
	ct, nonce, err := gcmSeal(key, plaintext, aad)
	if err != nil {
		return nil, err
	}
	out := make([]byte, headerSize()+len(ct))
	n := copy(out, frameMagic)
	n += copy(out[n:], ephPub)
	n += copy(out[n:], nonce)
	copy(out[n:], ct)
	return out, nil
}

func parse(wrapped []byte) (eph, nonce, ct []byte, err error) {
	if len(wrapped) < headerSize()+tagSize || !bytes.Equal(wrapped[:len(frameMagic)], frameMagic) {
		return nil, nil, nil, errRejected
	}
	off := len(frameMagic)
	eph = wrapped[off : off+ephSize]
	off += ephSize
	nonce = wrapped[off : off+nonceSize]
	off += nonceSize
	ct = wrapped[off:]
	if eph[0] != 0x04 {
		return nil, nil, nil, errRejected
	}
	if _, err := ecdh.P256().NewPublicKey(eph); err != nil {
		return nil, nil, nil, errRejected
	}
	return eph, nonce, ct, nil
}

func open(priv *ecdh.PrivateKey, eph, nonce, ct, aad []byte) ([]byte, error) {
	if priv == nil {
		return nil, errRejected
	}
	peer, err := ecdh.P256().NewPublicKey(eph)
	if err != nil {
		return nil, errRejected
	}
	shared, err := priv.ECDH(peer)
	if err != nil {
		return nil, errRejected
	}
	defer wipe(shared)
	key, err := deriveKey(shared, eph, priv.PublicKey().Bytes())
	if err != nil {
		return nil, errRejected
	}
	defer wipe(key)
	plain, err := gcmOpen(key, nonce, ct, aad)
	if err != nil {
		return nil, errRejected
	}
	return plain, nil
}

func gcmSeal(key, plaintext, aad []byte) (ct, nonce []byte, err error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, nil, err
	}
	if gcm.NonceSize() != nonceSize {
		return nil, nil, fmt.Errorf("seal: nonce size %d", gcm.NonceSize())
	}
	nonce = make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("seal: nonce: %w", err)
	}
	return gcm.Seal(nil, nonce, plaintext, aad), nonce, nil
}

func gcmOpen(key, nonce, ct, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errRejected
	}
	return gcm.Open(nil, nonce, ct, aad)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	return gcm, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
