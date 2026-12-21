package mcp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/statemac"
)

var testMaster = []byte("0123456789abcdef0123456789abcdef")

// appKeys is a keyring as the app holds it: adopted, with the master key
// unwrapped (set) or not yet.
func appKeys(t *testing.T, unlocked bool) (*statemac.Keyring, *[]statemac.Refusal) {
	t.Helper()
	k := statemac.New()
	k.SetAdopted(true)
	var got []statemac.Refusal
	k.SetReporter(func(r statemac.Refusal) { got = append(got, r) })
	k.SetUnlocker(func(context.Context, string) error { return k.SetMaster(testMaster) })
	if unlocked {
		if err := k.SetMaster(testMaster); err != nil {
			t.Fatal(err)
		}
	}
	return k, &got
}

func openWith(t *testing.T, root string, k *statemac.Keyring) *Pairings {
	t.Helper()
	p, err := OpenPairings(PairingsConfig{Root: root, Approver: &stubApprover{}, Keys: k})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func forge(t *testing.T, root, token string) {
	t.Helper()
	dir := filepath.Join(root, "mcp")
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"enabled":true,"showVaultNames":true,"enabledMac":"00"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	pairs := fmt.Sprintf(`[{"id":"aabbccddeeff","name":"Claude Desktop","keyHash":%q,"tokenFile":%q,"pairedAt":"2026-12-18T15:00:00Z","mac":"00"}]`,
		tokenHash(token), filepath.Join(dir, "claude-desktop.token"))
	if err := os.WriteFile(filepath.Join(dir, "pairs.json"), []byte(pairs), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPairingsForgedFilesRefusedWithKey(t *testing.T) {
	root := t.TempDir()
	k, got := appKeys(t, true)
	p := openWith(t, root, k)
	const token = "cvp_forged"
	forge(t, root, token)
	if p.Enabled() {
		t.Fatal("forged settings turned MCP on")
	}
	if _, ok := p.Lookup(token); ok {
		t.Fatal("forged pairing accepted")
	}
	if len(*got) < 2 {
		t.Fatalf("refusals reported: %+v", *got)
	}
	// Unpair still removes the refused record.
	if err := p.UnpairName("Claude Desktop"); err != nil {
		t.Fatal(err)
	}
}

func TestPairingsForgedBeforeKeyIsCaughtAtUnlock(t *testing.T) {
	root := t.TempDir()
	k, _ := appKeys(t, false)
	p := openWith(t, root, k)
	const token = "cvp_forged"
	forge(t, root, token)
	// Before any Touch ID the files can only be read.
	pair, ok := p.Lookup(token)
	if !p.Enabled() || !ok {
		t.Fatal("unchecked files should still be readable before the key is in memory")
	}
	if err := p.Confirm(pair.ID); !errors.Is(err, statemac.ErrNoKey) {
		t.Fatalf("confirm without key: %v", err)
	}
	// The unlock's Touch ID puts the key in memory; the gate then refuses.
	_ = k.SetMaster(testMaster)
	if err := p.Confirm(pair.ID); err == nil {
		t.Fatal("forged pairing confirmed")
	}
	if _, ok := p.Lookup(token); ok || p.Enabled() {
		t.Fatal("forged files still used once the key is in memory")
	}
}

func TestPairingsSurviveRestart(t *testing.T) {
	root := t.TempDir()
	k, got := appKeys(t, true)
	p := openWith(t, root, k)
	ctx := context.Background()
	if err := p.SetEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	res, err := p.Pair(ctx, "Claude Code")
	if err != nil {
		t.Fatal(err)
	}
	p.Touch(res.Pair.ID, "claude-code 2.0")

	k2, _ := appKeys(t, false)
	p2 := openWith(t, root, k2)
	pair, ok := p2.Lookup(res.Code)
	if !ok || !p2.Enabled() {
		t.Fatal("own pairing not readable after restart")
	}
	_ = k2.SetMaster(testMaster)
	if err := p2.Confirm(pair.ID); err != nil {
		t.Fatalf("own pairing after restart: %v", err)
	}
	if len(*got) != 0 {
		t.Fatalf("refusals of the app's own files: %+v", *got)
	}
	// Renaming the pairing in the file breaks its MAC.
	raw, _ := os.ReadFile(filepath.Join(root, "mcp", "pairs.json"))
	_ = os.WriteFile(filepath.Join(root, "mcp", "pairs.json"), []byte(strings.Replace(string(raw), "Claude Code", "Claude Desktop", 1)), 0o600)
	if _, ok := p2.Lookup(res.Code); ok {
		t.Fatal("renamed pairing accepted")
	}
}

func TestPairingsPairWithoutKeyAsksOnce(t *testing.T) {
	root := t.TempDir()
	k, _ := appKeys(t, true)
	p := openWith(t, root, k)
	if err := p.SetEnabled(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	k2, _ := appKeys(t, false)
	unwraps := 0
	k2.SetUnlocker(func(context.Context, string) error { unwraps++; return k2.SetMaster(testMaster) })
	a := &stubApprover{}
	p2, err := OpenPairings(PairingsConfig{Root: root, Approver: a, Keys: k2})
	if err != nil {
		t.Fatal(err)
	}
	res, err := p2.Pair(context.Background(), "Claude Code")
	if err != nil {
		t.Fatal(err)
	}
	if unwraps != 1 || len(a.reqs) != 0 {
		t.Fatalf("pairing with no key in memory: unwraps=%d plain prompts=%d", unwraps, len(a.reqs))
	}
	if _, ok := p2.Lookup(res.Code); !ok {
		t.Fatal("new pairing not accepted")
	}
}
