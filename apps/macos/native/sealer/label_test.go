package sealer

import (
	"strings"
	"testing"

	port "github.com/dlebee/credential-vault/core/ports/sealer"
)

func TestCheckLabel(t *testing.T) {
	if err := checkLabel("credential-vault"); err != nil {
		t.Fatal(err)
	}
	if err := checkLabel("prod"); err != nil {
		t.Fatal(err)
	}
	if err := checkLabel(""); err == nil {
		t.Fatal("empty label accepted")
	}
	if err := checkLabel("bad\nlabel"); err == nil {
		t.Fatal("control character accepted")
	}
	if err := checkLabel(strings.Repeat("a", MaxLabelLen+1)); err == nil {
		t.Fatal("long label accepted")
	}
	if err := checkLabel(string([]byte{0xff, 0xfe})); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
}

func TestCheckRef(t *testing.T) {
	if err := checkRef(port.KeyRef{ID: "abcd", Label: "credential-vault"}); err != nil {
		t.Fatal(err)
	}
	if err := checkRef(port.KeyRef{}); err != port.ErrUnknownKey {
		t.Fatalf("empty ref: %v", err)
	}
	if err := checkRef(port.KeyRef{ID: "abcd"}); err != port.ErrUnknownKey {
		t.Fatalf("missing label: %v", err)
	}
	if err := checkRef(port.KeyRef{Label: "prod"}); err != port.ErrUnknownKey {
		t.Fatalf("missing id: %v", err)
	}
	if err := checkRef(port.KeyRef{ID: "ab\x00", Label: "prod"}); err != port.ErrUnknownKey {
		t.Fatalf("control in id: %v", err)
	}
}
