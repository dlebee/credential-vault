package vaults

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
)

// The recovery code opens the recovery master (RM): the 32-byte key that
// identity.json's recovery record wraps. Before per-vault rules, RM was also
// the master key Touch ID unwrapped. Now only the code reaches it.
//
// From RM comes an X25519 key pair. Each vault keeps a recovery copy of its
// disk key encrypted to the public half, so creating a vault needs neither
// the code nor any secret, and the code alone opens every vault.
//
// Copy layout: ephemeral X25519 public (32) | CVK1 AES-GCM seal, with the
// key HKDF-SHA256(shared, salt = ephemeral public, info below) and the
// associated data "credential-vault/v2/recovery-copy/<vault>".

const (
	recoveryKeyInfo  = "credential-vault/v2/recovery-key"
	recoveryCopyInfo = "credential-vault/v2/recovery-copy"
)

func recoveryCopyAAD(name string) []byte {
	return []byte("credential-vault/v2/recovery-copy/" + name)
}

// recoveryPrivate derives the recovery key pair from RM.
func recoveryPrivate(rm []byte) (*ecdh.PrivateKey, error) {
	if len(rm) != keyLen {
		return nil, fmt.Errorf("vaults: recovery master is %d bytes", len(rm))
	}
	seed, err := hkdf.Key(sha256.New, rm, nil, recoveryKeyInfo, keyLen)
	if err != nil {
		return nil, fmt.Errorf("vaults: recovery key: %w", err)
	}
	defer wipe(seed)
	return ecdh.X25519().NewPrivateKey(seed)
}

// recoveryPublic returns the public half stored in identity.json.
func recoveryPublic(rm []byte) ([]byte, error) {
	p, err := recoveryPrivate(rm)
	if err != nil {
		return nil, err
	}
	return p.PublicKey().Bytes(), nil
}

// recoveryEpoch names a recovery key pair: a vault's copy says which code
// opens it while a code change is half done.
func recoveryEpoch(pub []byte) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:8])
}

func sealRecoveryCopy(pub, disk []byte, name string) ([]byte, error) {
	rp, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("vaults: recovery public key: %w", err)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("vaults: recovery copy: %w", err)
	}
	shared, err := eph.ECDH(rp)
	if err != nil {
		return nil, fmt.Errorf("vaults: recovery copy: %w", err)
	}
	defer wipe(shared)
	ephPub := eph.PublicKey().Bytes()
	k, err := hkdf.Key(sha256.New, shared, ephPub, recoveryCopyInfo, keyLen)
	if err != nil {
		return nil, err
	}
	defer wipe(k)
	ct, err := sealAES(k, disk, recoveryCopyAAD(name))
	if err != nil {
		return nil, err
	}
	return append(ephPub, ct...), nil
}

func openRecoveryCopy(priv *ecdh.PrivateKey, blob []byte, name string) ([]byte, error) {
	if len(blob) < 32 {
		return nil, fmt.Errorf("vaults: recovery copy of %s is damaged: %w", name, ErrSealed)
	}
	ep, err := ecdh.X25519().NewPublicKey(blob[:32])
	if err != nil {
		return nil, fmt.Errorf("vaults: recovery copy of %s: %w", name, ErrSealed)
	}
	shared, err := priv.ECDH(ep)
	if err != nil {
		return nil, fmt.Errorf("vaults: recovery copy of %s: %w", name, ErrSealed)
	}
	defer wipe(shared)
	k, err := hkdf.Key(sha256.New, shared, blob[:32], recoveryCopyInfo, keyLen)
	if err != nil {
		return nil, err
	}
	defer wipe(k)
	disk, err := openAES(k, blob[32:], recoveryCopyAAD(name))
	if err != nil {
		return nil, err
	}
	if len(disk) != keyLen {
		wipe(disk)
		return nil, errors.New("vaults: recovery copy holds a key of the wrong size")
	}
	return disk, nil
}
