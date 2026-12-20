package sealer

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"testing"
)

func TestSealOpenRoundTrip(t *testing.T) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	plain := []byte("disk-key-bytes-not-a-secret-here")
	blob, err := sealTo(pub, plain, []byte("credential-vault"))
	if err != nil {
		t.Fatal(err)
	}
	eph, _, _, err := splitBlob(blob)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.P256().NewPublicKey(eph)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := priv.ECDH(peer)
	if err != nil {
		t.Fatal(err)
	}
	got, err := openWith(shared, pub, blob, []byte("credential-vault"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("plain %q", got)
	}
	if _, err := openWith(shared, pub, blob, []byte("other")); err == nil {
		t.Fatal("wrong aad opened")
	}
}

func TestSealOpenEmpty(t *testing.T) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey().Bytes()
	blob, err := sealTo(pub, nil, []byte("lab"))
	if err != nil {
		t.Fatal(err)
	}
	eph, _, _, err := splitBlob(blob)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.P256().NewPublicKey(eph)
	if err != nil {
		t.Fatal(err)
	}
	shared, err := priv.ECDH(peer)
	if err != nil {
		t.Fatal(err)
	}
	got, err := openWith(shared, pub, blob, []byte("lab"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("got %q", got)
	}
}
