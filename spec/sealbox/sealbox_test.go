package sealbox

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestSealOpen(t *testing.T) {
	priv, pub, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	vp, _ := base64.StdEncoding.DecodeString(pub)
	m, err := Seal(vp, "DigitalOcean token", []byte("example-token"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(priv, "DigitalOcean token", m)
	if err != nil || !bytes.Equal(got, []byte("example-token")) {
		t.Fatalf("Open = %q, %v", got, err)
	}
}

func TestOpenRefuses(t *testing.T) {
	priv, pub, _ := NewKey()
	other, _, _ := NewKey()
	vp, _ := base64.StdEncoding.DecodeString(pub)
	m, _ := Seal(vp, "x", []byte("t"))
	if _, err := Open(other, "x", m); err != ErrOpen {
		t.Fatal("another key opened it")
	}
	if _, err := Open(priv, "y", m); err != ErrOpen {
		t.Fatal("another label opened it")
	}
	bad := m
	bad.CT = bad.CT[:len(bad.CT)-4] + "AAAA"
	if _, err := Open(priv, "x", bad); err != ErrOpen {
		t.Fatal("a changed message opened")
	}
	c := m
	c.Cancel = true
	if _, err := Open(priv, "x", c); err != ErrOpen {
		t.Fatal("a cancel opened")
	}
	if _, err := Seal([]byte("short"), "x", []byte("t")); err == nil {
		t.Fatal("a short key sealed")
	}
	if _, err := Seal(vp, "x", nil); err == nil {
		t.Fatal("an empty token sealed")
	}
	if _, err := Seal(vp, "x", make([]byte, MaxToken+1)); err == nil {
		t.Fatal("an oversized token sealed")
	}
}
