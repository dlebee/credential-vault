package bridge

import (
	"fmt"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/statemac"
)

func TestShortErrorKeepsRefusedAdvice(t *testing.T) {
	r := &statemac.RefusedError{Refusal: statemac.Refusal{Vault: "prod", File: "rules/prod.json"}}
	err := fmt.Errorf("unlock prod: %w", fmt.Errorf("rules: load prod: %w", r))
	got := shortError(err)
	if strings.HasPrefix(got, "unlock prod") {
		t.Fatalf("kept the wrapping: %q", got)
	}
	if !strings.HasSuffix(got, "once you have checked it.") {
		t.Fatalf("advice cut off: %q", got)
	}
}

func TestShortErrorCutsOnACharacter(t *testing.T) {
	msg := strings.Repeat("é", maxErrorBytes)
	got := shortError(fmt.Errorf("%s", msg))
	if !strings.HasSuffix(got, "…") {
		t.Fatalf("no ellipsis: %q", got[len(got)-8:])
	}
	if !utf8Valid(got) {
		t.Fatal("cut inside a character")
	}
	if len(got) > maxErrorBytes+len("…") {
		t.Fatalf("too long: %d", len(got))
	}
}

func utf8Valid(s string) bool { return strings.ToValidUTF8(s, "�") == s }
