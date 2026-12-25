package mcp

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/ports/biometric"
)

type stubApprover struct {
	result biometric.Result
	err    error
	reqs   []biometric.Request
}

func (s *stubApprover) Approve(_ context.Context, req biometric.Request) (biometric.Result, error) {
	s.reqs = append(s.reqs, req)
	if s.err != nil {
		return "", s.err
	}
	if s.result == "" {
		return biometric.Approved, nil
	}
	return s.result, nil
}

type frozenClock struct{ t time.Time }

func (c frozenClock) Now() time.Time { return c.t }

func openTestPairings(t *testing.T, a biometric.Approver) (*Pairings, string) {
	t.Helper()
	root := t.TempDir()
	p, err := OpenPairings(PairingsConfig{Root: root, Approver: a, Clock: frozenClock{t: time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)}})
	if err != nil {
		t.Fatal(err)
	}
	return p, root
}

func TestPairingsPairListUnpair(t *testing.T) {
	a := &stubApprover{}
	p, root := openTestPairings(t, a)
	ctx := context.Background()

	if err := p.SetEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	if len(a.reqs) != 1 || a.reqs[0].Reason != "turn MCP on" {
		t.Fatalf("enable prompt: %+v", a.reqs)
	}

	got, err := p.Pair(ctx, "Claude Desktop")
	if err != nil {
		t.Fatal(err)
	}
	if got.Code == "" || !strings.HasPrefix(got.Code, "cvp_") {
		t.Fatalf("code %q", got.Code)
	}
	if got.TokenFile != DesktopTokenFile(root) {
		t.Fatalf("token file %s want %s", got.TokenFile, DesktopTokenFile(root))
	}
	fi, err := os.Stat(got.TokenFile)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("token mode %o", fi.Mode().Perm())
	}
	b, err := os.ReadFile(filepath.Join(root, "mcp", "pairs.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), got.Code) {
		t.Error("pairs.json holds the code")
	}
	fi, err = os.Stat(filepath.Join(root, "mcp", "pairs.json"))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("pairs.json mode %o", fi.Mode().Perm())
	}

	list, err := p.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "Claude Desktop" || list[0].Fingerprint == "" {
		t.Fatalf("list %+v", list)
	}

	pair, ok := p.Lookup(got.Code)
	if !ok || pair.Name != "Claude Desktop" {
		t.Fatalf("lookup %+v %v", pair, ok)
	}
	if _, ok := p.Lookup("cvp_" + strings.Repeat("0", 64)); ok {
		t.Fatal("wrong code accepted")
	}
	if _, ok := p.Lookup(""); ok {
		t.Fatal("empty code accepted")
	}

	if err := p.UnpairName("claude desktop"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(got.TokenFile); !os.IsNotExist(err) {
		t.Error("token file kept after unpair")
	}
	if _, ok := p.Lookup(got.Code); ok {
		t.Fatal("unpaired code still works")
	}
}

func TestPairingsOffRefusesPair(t *testing.T) {
	a := &stubApprover{}
	p, _ := openTestPairings(t, a)
	if p.Enabled() {
		t.Fatal("MCP should start off")
	}
	_, err := p.Pair(context.Background(), "Cursor")
	if err == nil || !strings.Contains(err.Error(), "turned off") {
		t.Fatalf("pair while off: %v", err)
	}
}

func TestPairingsEnableNeedsApproval(t *testing.T) {
	a := &stubApprover{result: biometric.Cancelled}
	p, _ := openTestPairings(t, a)
	err := p.SetEnabled(context.Background(), true)
	if err == nil {
		t.Fatal("enable without approval")
	}
	if p.Enabled() {
		t.Fatal("enabled after cancel")
	}
}

func TestPairingsLastUsed(t *testing.T) {
	a := &stubApprover{}
	clock := &stepClock{now: time.Date(2026, 12, 19, 1, 0, 0, 0, time.UTC)}
	root := t.TempDir()
	p, err := OpenPairings(PairingsConfig{Root: root, Approver: a, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := p.SetEnabled(ctx, true); err != nil {
		t.Fatal(err)
	}
	got, err := p.Pair(ctx, "Cursor")
	if err != nil {
		t.Fatal(err)
	}
	p.Touch(got.Pair.ID, "cursor 1.0")
	list, _ := p.List()
	if list[0].LastUsed.IsZero() || list[0].LastClientInfo != "cursor 1.0" {
		t.Fatalf("last used %+v", list[0])
	}
	first := list[0].LastUsed
	clock.now = clock.now.Add(30 * time.Second)
	p.Touch(got.Pair.ID, "")
	list, _ = p.List()
	if !list[0].LastUsed.Equal(first) {
		t.Fatalf("last used updated inside a minute: %s then %s", first, list[0].LastUsed)
	}
	clock.now = clock.now.Add(time.Minute)
	p.Touch(got.Pair.ID, "")
	list, _ = p.List()
	if !list[0].LastUsed.After(first) {
		t.Fatal("last used not updated after a minute")
	}
}

type stepClock struct{ now time.Time }

func (c *stepClock) Now() time.Time { return c.now }

func TestPairingsBadNames(t *testing.T) {
	a := &stubApprover{}
	p, _ := openTestPairings(t, a)
	if err := p.SetEnabled(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Pair(context.Background(), "Cursor"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "you", "cursor", "Сlaude", strings.Repeat("x", 33), "credential-vault"} {
		if _, err := p.Pair(context.Background(), name); err == nil {
			t.Errorf("accepted name %q", name)
		}
	}
}

func TestShowVaultNamesSetting(t *testing.T) {
	a := &stubApprover{}
	p, _ := openTestPairings(t, a)
	if !p.ShowVaultNames() {
		t.Fatal("names should default on")
	}
	if err := p.SetShowVaultNames(false); err != nil {
		t.Fatal(err)
	}
	if p.ShowVaultNames() {
		t.Fatal("names still on")
	}
}

func TestReadTokenFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "claude-desktop.token")
	if err := os.WriteFile(path, []byte("cvp_abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadTokenFile(path)
	if err != nil || got != "cvp_abc" {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := ParseTokenFile([]string{"--token-file", path}); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseTokenFile(nil); err == nil {
		t.Fatal("missing flag accepted")
	}
}

func TestWriteHelper(t *testing.T) {
	root := t.TempDir()
	if err := WriteHelper(root, "/Apps/credential-vault"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(HelperPointer(root))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(b)) != "/Apps/credential-vault" {
		t.Fatalf("%q", b)
	}
	fi, _ := os.Stat(HelperPointer(root))
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("helper mode %o", fi.Mode().Perm())
	}
}

// Reveal shows a pairing's code again after Touch ID, and refuses a code
// file that was swapped or removed.
func TestRevealAsksTouchIDAndChecksFile(t *testing.T) {
	root := t.TempDir()
	appr := &countingApprover{result: biometric.Approved}
	p, err := OpenPairings(PairingsConfig{Root: root, Approver: appr})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SetEnabled(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	got, err := p.Pair(context.Background(), "Claude Code")
	if err != nil {
		t.Fatal(err)
	}
	before := appr.n
	pair, code, err := p.Reveal(context.Background(), "claude code")
	if err != nil {
		t.Fatal(err)
	}
	if code != got.Code || pair.Name != "Claude Code" {
		t.Fatalf("revealed %q for %q", code, pair.Name)
	}
	if appr.n != before+1 || appr.last != "show the pairing code for Claude Code" {
		t.Fatalf("Touch ID asked %d times, reason %q", appr.n-before, appr.last)
	}

	appr.result = biometric.Cancelled
	if _, _, err := p.Reveal(context.Background(), "Claude Code"); err == nil {
		t.Fatal("revealed without Touch ID")
	}
	appr.result = biometric.Approved
	if err := os.WriteFile(got.TokenFile, []byte("cvp_swapped\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.Reveal(context.Background(), "Claude Code"); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("swapped file: %v", err)
	}
	_ = os.Remove(got.TokenFile)
	if _, _, err := p.Reveal(context.Background(), "Claude Code"); err == nil || !strings.Contains(err.Error(), "gone") {
		t.Fatalf("missing file: %v", err)
	}
	if _, _, err := p.Reveal(context.Background(), "Cursor"); err == nil {
		t.Fatal("revealed an unknown pairing")
	}
}

type countingApprover struct {
	result biometric.Result
	n      int
	last   string
}

func (a *countingApprover) Approve(_ context.Context, r biometric.Request) (biometric.Result, error) {
	a.n++
	a.last = r.Reason
	return a.result, nil
}

// EnsureDesktop makes the Claude Desktop pairing once (Touch ID), reuses
// it, and makes it again when its code file is gone.
func TestEnsureDesktop(t *testing.T) {
	root := t.TempDir()
	appr := &countingApprover{result: biometric.Approved}
	p, err := OpenPairings(PairingsConfig{Root: root, Approver: appr})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SetEnabled(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	first, err := p.EnsureDesktop(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if first.Name != DesktopPairName || first.TokenFile != DesktopTokenFile(root) {
		t.Fatalf("pair %+v", first)
	}
	n := appr.n
	again, err := p.EnsureDesktop(context.Background())
	if err != nil || again.ID != first.ID || appr.n != n {
		t.Fatalf("not reused: %+v %v asks=%d", again, err, appr.n-n)
	}
	_ = os.Remove(first.TokenFile)
	fresh, err := p.EnsureDesktop(context.Background())
	if err != nil || fresh.ID == first.ID {
		t.Fatalf("not remade: %+v %v", fresh, err)
	}
	if _, err := os.Stat(DesktopTokenFile(root)); err != nil {
		t.Fatal("no code file after remaking")
	}
}
