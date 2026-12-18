// Package recovery implements vault recovery codes: a generated 160-bit code,
// stretched with Argon2id, that seals a second copy of a vault's disk key.
// It is the one way into a vault that skips Touch ID, for after a fingerprint
// change or a broken sensor. Codes are shown once, never stored, and replaced
// on every use. Proven in lab experiment e09.
package recovery

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Crockford base32: no I, L, O or U, so codes are easy to read and type.
const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// Box is a disk key sealed with a recovery code.
type Box struct {
	Salt       []byte `json:"salt"`
	Time       uint32 `json:"argon2Time"`
	MemoryKiB  uint32 `json:"argon2MemoryKiB"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// Default Argon2id cost: about half a second on Apple Silicon (e09).
const (
	defaultTime      = 3
	defaultMemoryKiB = 256 * 1024
)

// ErrWrongCode means the code didn't open the box.
var ErrWrongCode = errors.New("that recovery code doesn't open this vault")

// NewCode returns a fresh 160-bit code as 8 groups of 4 characters.
func NewCode() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	var sb strings.Builder
	acc, bits, n := 0, 0, 0
	for _, x := range b {
		acc = acc<<8 | int(x)
		bits += 8
		for bits >= 5 {
			bits -= 5
			if n > 0 && n%4 == 0 {
				sb.WriteByte('-')
			}
			sb.WriteByte(alphabet[(acc>>bits)&31])
			n++
		}
	}
	return sb.String(), nil
}

// Normalize accepts any case, spaces and dashes, and read-alike letters.
func Normalize(code string) string {
	r := strings.NewReplacer("-", "", " ", "", "\t", "", "I", "1", "L", "1", "O", "0")
	return r.Replace(strings.ToUpper(strings.TrimSpace(code)))
}

// Valid reports whether code has the right length and alphabet.
func Valid(code string) bool {
	c := Normalize(code)
	if len(c) != 32 {
		return false
	}
	for _, ch := range c {
		if !strings.ContainsRune(alphabet, ch) {
			return false
		}
	}
	return true
}

func gcmFor(code string, salt []byte, t, m uint32) (cipher.AEAD, error) {
	k := argon2.IDKey([]byte(Normalize(code)), salt, t, m, 1, 32)
	blk, err := aes.NewCipher(k)
	for i := range k {
		k[i] = 0
	}
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// Seal seals secret with code. aad binds the box to its vault.
func Seal(code string, secret, aad []byte) (*Box, error) {
	if !Valid(code) {
		return nil, errors.New("recovery: malformed code")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	g, err := gcmFor(code, salt, defaultTime, defaultMemoryKiB)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return &Box{Salt: salt, Time: defaultTime, MemoryKiB: defaultMemoryKiB, Nonce: nonce,
		Ciphertext: g.Seal(nil, nonce, secret, aad)}, nil
}

// Open recovers the secret from b with code.
func Open(b *Box, code string, aad []byte) ([]byte, error) {
	if !Valid(code) {
		return nil, ErrWrongCode
	}
	g, err := gcmFor(code, b.Salt, b.Time, b.MemoryKiB)
	if err != nil {
		return nil, err
	}
	out, err := g.Open(nil, b.Nonce, b.Ciphertext, aad)
	if err != nil {
		return nil, ErrWrongCode
	}
	return out, nil
}
