// Package sealbox seals a token in the throwaway login box so that only
// the vault opens it.
//
// The vault's agent makes a one-use X25519 key pair and gives the public
// key to the box. The box makes its own ephemeral key pair, derives
// key = HKDF-SHA256(shared, salt = boxPub || vaultPub, info = Info), and
// seals the token with AES-256-GCM (random nonce, AAD = Info + "|" +
// label). The Mac only relays the sealed message.
package sealbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
)

// Info binds the derived key and the AAD to this use.
const Info = "cv login box token v1"

// MaxToken is the longest token a box may seal.
// It fits, sealed, in the agent's 4 KiB request line.
const MaxToken = 2 << 10

// Sealed is the message the box sends, one JSON line.
type Sealed struct {
	V     int    `json:"v"`
	Label string `json:"label"`
	Box   string `json:"box"`
	Nonce string `json:"nonce"`
	CT    string `json:"ct,omitempty"`
	// Cancel is set when the person cancels in the box: nothing is sealed.
	Cancel bool `json:"cancel,omitempty"`
}

// NewKey makes a vault key pair. The public key is base64 (standard).
func NewKey() (*ecdh.PrivateKey, string, error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	return k, base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

func deriveAEAD(shared, boxPub, vaultPub []byte) (cipher.AEAD, error) {
	salt := make([]byte, 0, len(boxPub)+len(vaultPub))
	salt = append(append(salt, boxPub...), vaultPub...)
	key, err := hkdf.Key(sha256.New, shared, salt, Info, 32)
	if err != nil {
		return nil, err
	}
	defer wipe(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal seals token to the vault public key vaultPub (32 bytes).
func Seal(vaultPub []byte, label string, token []byte) (Sealed, error) {
	if len(token) == 0 || len(token) > MaxToken {
		return Sealed{}, fmt.Errorf("sealbox: the token must be 1 to %d bytes", MaxToken)
	}
	vp, err := ecdh.X25519().NewPublicKey(vaultPub)
	if err != nil {
		return Sealed{}, fmt.Errorf("sealbox: vault key: %w", err)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return Sealed{}, err
	}
	shared, err := eph.ECDH(vp)
	if err != nil {
		return Sealed{}, err
	}
	defer wipe(shared)
	aead, err := deriveAEAD(shared, eph.PublicKey().Bytes(), vaultPub)
	if err != nil {
		return Sealed{}, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Sealed{}, err
	}
	b := base64.StdEncoding
	return Sealed{
		V:     1,
		Label: label,
		Box:   b.EncodeToString(eph.PublicKey().Bytes()),
		Nonce: b.EncodeToString(nonce),
		CT:    b.EncodeToString(aead.Seal(nil, nonce, token, []byte(Info+"|"+label))),
	}, nil
}

// ErrOpen means the message did not open with this key and label.
var ErrOpen = errors.New("sealbox: the token did not open")

// Open opens m with the vault key priv. label must be the label the box
// was given. The caller wipes the returned bytes.
func Open(priv *ecdh.PrivateKey, label string, m Sealed) ([]byte, error) {
	if m.V != 1 || m.Cancel || m.Label != label {
		return nil, ErrOpen
	}
	b := base64.StdEncoding.Strict()
	boxPub, err1 := b.DecodeString(m.Box)
	nonce, err2 := b.DecodeString(m.Nonce)
	ct, err3 := b.DecodeString(m.CT)
	if err1 != nil || err2 != nil || err3 != nil || len(ct) > MaxToken+64 {
		return nil, ErrOpen
	}
	bp, err := ecdh.X25519().NewPublicKey(boxPub)
	if err != nil {
		return nil, ErrOpen
	}
	shared, err := priv.ECDH(bp)
	if err != nil {
		return nil, ErrOpen
	}
	defer wipe(shared)
	aead, err := deriveAEAD(shared, boxPub, priv.PublicKey().Bytes())
	if err != nil || len(nonce) != aead.NonceSize() {
		return nil, ErrOpen
	}
	out, err := aead.Open(nil, nonce, ct, []byte(Info+"|"+label))
	if err != nil {
		return nil, ErrOpen
	}
	return out, nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
