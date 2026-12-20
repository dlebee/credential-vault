package vaults

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
)

const (
	keyLen   = 32
	nonceLen = 12
	magicLen = 4
)

// magic marks a disk-key or recovery seal made by this package.
// The layout is magic || nonce || ciphertext-and-tag.
var magic = []byte("CVK1")

func diskAAD(name string) []byte {
	return []byte("credential-vault/v1/disk-key/" + name)
}

func sealAES(key, plain, aad []byte) ([]byte, error) {
	if len(key) != keyLen {
		return nil, fmt.Errorf("vaults: seal: key is %d bytes", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("vaults: seal: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("vaults: seal: %w", err)
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("vaults: seal: nonce: %w", err)
	}
	ct := gcm.Seal(nil, nonce, plain, aad)
	out := make([]byte, 0, magicLen+nonceLen+len(ct))
	out = append(out, magic...)
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

func openAES(key, blob, aad []byte) ([]byte, error) {
	if len(key) != keyLen {
		return nil, fmt.Errorf("vaults: open: key is %d bytes", len(key))
	}
	if len(blob) < magicLen+nonceLen+16 || !bytes.Equal(blob[:magicLen], magic) {
		return nil, fmt.Errorf("vaults: open: %w", ErrSealed)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("vaults: open: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("vaults: open: %w", err)
	}
	nonce := blob[magicLen : magicLen+nonceLen]
	ct := blob[magicLen+nonceLen:]
	plain, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("vaults: open: %w", ErrSealed)
	}
	return plain, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func randomKey() ([]byte, error) {
	k := make([]byte, keyLen)
	if _, err := rand.Read(k); err != nil {
		wipe(k)
		return nil, fmt.Errorf("vaults: random key: %w", err)
	}
	return k, nil
}
