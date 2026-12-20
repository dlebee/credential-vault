package sealer

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

// Wrap is ECDH + HKDF-SHA256 + AES-256-GCM, the same construction as
// src/core/seal. The blob is:
//
//	"cvseal1\n" || ephemeral X9.63 (65) || nonce (12) || ciphertext+tag
const (
	wrapMagic    = "cvseal1\n"
	wrapPubLen   = 65
	wrapNonceLen = 12
	wrapInfo     = "credential-vault/sealer/v1"
	wrapMinBlob  = len(wrapMagic) + wrapPubLen + wrapNonceLen + 16
)

func sealTo(recipient, plaintext, aad []byte) ([]byte, error) {
	pub, err := ecdh.P256().NewPublicKey(recipient)
	if err != nil {
		return nil, fmt.Errorf("sealer: wrap: public key: %w", err)
	}
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("sealer: wrap: ephemeral: %w", err)
	}
	shared, err := eph.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("sealer: wrap: ecdh: %w", err)
	}
	defer wipe(shared)
	ephPub := eph.PublicKey().Bytes()
	key, err := deriveWrapKey(shared, ephPub, recipient)
	if err != nil {
		return nil, err
	}
	defer wipe(key)
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("sealer: wrap: nonce: %w", err)
	}
	ct := gcm.Seal(nil, nonce, plaintext, aad)
	out := make([]byte, 0, len(wrapMagic)+len(ephPub)+len(nonce)+len(ct))
	out = append(out, wrapMagic...)
	out = append(out, ephPub...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

func openWith(shared, recipient, blob, aad []byte) ([]byte, error) {
	eph, nonce, ct, err := splitBlob(blob)
	if err != nil {
		return nil, err
	}
	key, err := deriveWrapKey(shared, eph, recipient)
	if err != nil {
		return nil, err
	}
	defer wipe(key)
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("sealer: unwrap: cannot open blob")
	}
	return plain, nil
}

func splitBlob(blob []byte) (eph, nonce, ct []byte, err error) {
	if len(blob) < wrapMinBlob {
		return nil, nil, nil, errors.New("sealer: unwrap: blob too short")
	}
	if string(blob[:len(wrapMagic)]) != wrapMagic {
		return nil, nil, nil, errors.New("sealer: unwrap: unknown blob")
	}
	rest := blob[len(wrapMagic):]
	eph = rest[:wrapPubLen]
	nonce = rest[wrapPubLen : wrapPubLen+wrapNonceLen]
	ct = rest[wrapPubLen+wrapNonceLen:]
	return eph, nonce, ct, nil
}

func deriveWrapKey(shared, ephemeral, recipient []byte) ([]byte, error) {
	salt := append(append([]byte{}, ephemeral...), recipient...)
	key, err := hkdf.Key(sha256.New, shared, salt, wrapInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("sealer: hkdf: %w", err)
	}
	return key, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("sealer: aes: %w", err)
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, fmt.Errorf("sealer: gcm: %w", err)
	}
	return gcm, nil
}
