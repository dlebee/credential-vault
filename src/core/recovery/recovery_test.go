package recovery

import (
	"bytes"
	"strings"
	"testing"
)

func TestCodeFormat(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		c, err := NewCode()
		if err != nil {
			t.Fatal(err)
		}
		if len(c) != 39 || strings.Count(c, "-") != 7 || !Valid(c) {
			t.Fatalf("bad code %q", c)
		}
		if seen[c] {
			t.Fatal("repeated code")
		}
		seen[c] = true
	}
}

func TestSealOpen(t *testing.T) {
	code, _ := NewCode()
	secret := []byte("0123456789abcdef0123456789abcdef")
	aad := []byte("credential-vault:vault:prod")
	b, err := Seal(code, secret, aad)
	if err != nil {
		t.Fatal(err)
	}

	typed := strings.ToLower(strings.ReplaceAll(code, "-", " "))
	got, err := Open(b, typed, aad)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("typed code: %v", err)
	}

	wrong := []byte(code)
	if wrong[0] == '0' {
		wrong[0] = '1'
	} else {
		wrong[0] = '0'
	}
	if _, err := Open(b, string(wrong), aad); err != ErrWrongCode {
		t.Fatalf("one wrong character: %v", err)
	}
	if _, err := Open(b, code, []byte("credential-vault:vault:dev")); err != ErrWrongCode {
		t.Fatalf("other vault: %v", err)
	}
	if _, err := Open(b, "too-short", aad); err != ErrWrongCode {
		t.Fatalf("malformed: %v", err)
	}
}
