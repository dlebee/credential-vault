package recovery

import (
	"bytes"
	"strings"
	"testing"
)

func TestPhrase(t *testing.T) {
	if len(words) != 2048 {
		t.Fatalf("word list has %d words", len(words))
	}
	p, err := NewPhrase()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Check(p); err != nil {
		t.Fatalf("fresh phrase fails check: %v", err)
	}
	ws := Words(p)

	changed := append([]string{}, ws...)
	changed[4] = words[(index[changed[4]]+1)%2048]
	if _, err := Check(strings.Join(changed, " ")); err == nil {
		t.Error("one changed word passed")
	}
	if _, err := Check(strings.Join(ws[:11], " ")); err == nil {
		t.Error("11 words passed")
	}
	bad := append([]string{}, ws...)
	bad[0] = "notaword"
	if _, err := Check(strings.Join(bad, " ")); err == nil || !strings.Contains(err.Error(), "word 1") {
		t.Errorf("unknown word: %v", err)
	}
}

func TestDerive(t *testing.T) {
	// Known BIP-0039 test vector phrase: checksum valid.
	p := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	a, err := Derive(p)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Derive(strings.ToUpper("  " + p + " "))
	if !bytes.Equal(a.PublicKey().Bytes(), b.PublicKey().Bytes()) {
		t.Fatal("same phrase gave different keys")
	}
	q, _ := NewPhrase()
	c, _ := Derive(q)
	if bytes.Equal(a.PublicKey().Bytes(), c.PublicKey().Bytes()) {
		t.Fatal("different phrases gave the same key")
	}
}
