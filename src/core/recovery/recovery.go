// Package recovery implements the recovery phrase: 12 words (BIP-0039 list,
// with its checksum) made once for the whole installation. The phrase
// deterministically gives a P-256 key pair (Argon2id, then HKDF). Only the
// public key is stored; every vault seals a copy of its disk key to it, so
// creating a vault never needs the phrase. Typing the phrase into cv recover
// opens every vault without Touch ID and gives each a new Touch ID key.
// Proven in lab experiments e09 and e10.
package recovery

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

//go:embed english.txt
var wordFile string

var (
	words = strings.Fields(wordFile)
	index = func() map[string]int {
		m := make(map[string]int, len(words))
		for i, w := range words {
			m[w] = i
		}
		return m
	}()
)

// Argon2id cost: about half a second on Apple Silicon (e09, e10).
const (
	kdfTime      = 3
	kdfMemoryKiB = 256 * 1024
	kdfSalt      = "credential-vault/recovery/v1"
)

// NewPhrase returns 12 words: 128 random bits plus a 4-bit checksum.
func NewPhrase() (string, error) {
	ent := make([]byte, 16)
	if _, err := rand.Read(ent); err != nil {
		return "", err
	}
	h := sha256.Sum256(ent)
	bits := append(ent, h[0])
	out := make([]string, 12)
	for i := range out {
		v := 0
		for j := 0; j < 11; j++ {
			b := i*11 + j
			v = v<<1 | int(bits[b/8]>>(7-b%8)&1)
		}
		out[i] = words[v]
	}
	return strings.Join(out, " "), nil
}

// Words splits a phrase into its normalized words.
func Words(phrase string) []string { return strings.Fields(strings.ToLower(phrase)) }

// Check returns the phrase's entropy, or an error naming the problem
// (wrong count, unknown word, or a typo caught by the checksum).
func Check(phrase string) ([]byte, error) {
	ws := Words(phrase)
	if len(ws) != 12 {
		return nil, fmt.Errorf("a recovery phrase has 12 words, this has %d", len(ws))
	}
	bits := make([]byte, 17)
	for i, w := range ws {
		v, ok := index[w]
		if !ok {
			return nil, fmt.Errorf("word %d (%q) is not a recovery word; check the spelling", i+1, w)
		}
		for j := 0; j < 11; j++ {
			if v>>(10-j)&1 == 1 {
				b := i*11 + j
				bits[b/8] |= 1 << (7 - b%8)
			}
		}
	}
	h := sha256.Sum256(bits[:16])
	if h[0]>>4 != bits[16]>>4 {
		return nil, errors.New("one of the words is wrong or out of order (checksum mismatch)")
	}
	return bits[:16], nil
}

// Derive turns a phrase into its recovery key pair.
func Derive(phrase string) (*ecdh.PrivateKey, error) {
	ent, err := Check(phrase)
	if err != nil {
		return nil, err
	}
	seed := argon2.IDKey(ent, []byte(kdfSalt), kdfTime, kdfMemoryKiB, 1, 32)
	defer wipe(seed)
	for i := byte(0); i < 32; i++ {
		k, err := hkdf.Key(sha256.New, seed, []byte{i}, "credential-vault/recovery/p256", 32)
		if err != nil {
			return nil, err
		}
		priv, err := ecdh.P256().NewPrivateKey(k)
		wipe(k)
		if err == nil {
			return priv, nil
		}
	}
	return nil, errors.New("recovery: could not derive a key")
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
