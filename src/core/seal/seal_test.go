package seal

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func TestSealOpen(t *testing.T) {
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	recip := priv.PublicKey().Bytes()
	secret := []byte("0123456789abcdef0123456789abcdef")

	b, err := Seal(recip, secret, []byte("vault:prod"))
	if err != nil {
		t.Fatal(err)
	}
	peer, _ := ecdh.P256().NewPublicKey(b.Ephemeral)
	shared, _ := priv.ECDH(peer)

	got, err := Open(b, recip, shared, []byte("vault:prod"))
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("open: %v %x", err, got)
	}
	if _, err := Open(b, recip, shared, []byte("vault:dev")); err == nil {
		t.Fatal("box opened under another vault name")
	}
	b.Ciphertext[0] ^= 1
	if _, err := Open(b, recip, shared, []byte("vault:prod")); err == nil {
		t.Fatal("tampered box opened")
	}
	other, _ := ecdh.P256().GenerateKey(rand.Reader)
	wrong, _ := other.ECDH(peer)
	b.Ciphertext[0] ^= 1
	if _, err := Open(b, recip, wrong, []byte("vault:prod")); err == nil {
		t.Fatal("box opened with the wrong key")
	}
}
