//go:build !windows

package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

func azLab(t *testing.T) azHookup {
	t.Helper()
	home := t.TempDir()
	helper := filepath.Join(t.TempDir(), "Credential Vault.app", "cv")
	if err := os.MkdirAll(filepath.Dir(helper), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helper, []byte("#!/bin/sh\necho vault az\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return (&Engine{root: filepath.Join(home, ".cv"), helper: helper}).azHookupFor(home)
}

// Off leaves ~/.zshrc byte for byte what it was.
func TestAZHookupRestoresTheFile(t *testing.T) {
	for name, before := range map[string]string{
		"usual":         "export A=1\n",
		"no line break": "export A=1",
		"empty":         "",
		"other blocks":  hookupBegin + "\nx\n" + hookupEnd + "\n",
	} {
		a := azLab(t)
		if err := os.WriteFile(a.profile, []byte(before), 0o600); err != nil {
			t.Fatal(err)
		}
		for range 2 { // twice changes nothing more
			if err := a.on(); err != nil {
				t.Fatalf("%s: on: %v", name, err)
			}
		}
		raw, _ := os.ReadFile(a.profile)
		if a.state() != "on" || strings.Count(string(raw), "export PATH=") != 1 || !strings.HasPrefix(string(raw), before) {
			t.Fatalf("%s: on wrote %q", name, raw)
		}
		if err := os.MkdirAll(filepath.Join(a.config, "dev"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := a.off(); err != nil {
			t.Fatalf("%s: off: %v", name, err)
		}
		raw, err := os.ReadFile(a.profile)
		if err != nil || string(raw) != before || a.state() != "off" {
			t.Fatalf("%s: off left %q (%v)", name, raw, err)
		}
		if fi, _ := os.Stat(a.profile); fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v", name, fi.Mode())
		}
		for _, p := range []string{a.link, a.config} {
			if _, err := os.Lstat(p); err == nil {
				t.Errorf("%s: %s is still there", name, p)
			}
		}
	}
}

func TestAZHookupEdges(t *testing.T) {
	// No ~/.zshrc: the app makes one and takes it away again.
	a := azLab(t)
	if err := a.on(); err != nil {
		t.Fatal(err)
	}
	if err := a.off(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(a.profile); err == nil {
		t.Error("the file the app made is still there")
	}

	// Lines added after ours stay.
	a = azLab(t)
	if err := os.WriteFile(a.profile, []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.on(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(a.profile)
	if err := os.WriteFile(a.profile, append(raw, "two\n"...), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.off(); err != nil {
		t.Fatal(err)
	}
	if raw, _ = os.ReadFile(a.profile); string(raw) != "one\ntwo\n" {
		t.Errorf("left %q", raw)
	}

	// Another copy of the app keeps its own block.
	a = azLab(t)
	other := (&Engine{root: filepath.Join(a.home, ".cv-other"), helper: a.helper}).azHookupFor(a.home)
	if err := other.on(); err != nil {
		t.Fatal(err)
	}
	alone, _ := os.ReadFile(a.profile)
	if a.state() != "off" {
		t.Error("another copy's block counts as ours")
	}
	if err := a.off(); err != nil {
		t.Fatal(err)
	}
	if err := a.on(); err != nil {
		t.Fatal(err)
	}
	if a.state() != "on" || other.state() != "on" {
		t.Errorf("two copies: %s, %s", a.state(), other.state())
	}
	if err := a.off(); err != nil {
		t.Fatal(err)
	}
	if raw, _ = os.ReadFile(a.profile); string(raw) != string(alone) || other.state() != "on" {
		t.Errorf("off changed another copy's block: %q", raw)
	}

	// A block someone cut the end off is reported, not guessed at.
	a = azLab(t)
	broken := azHookupBegin + "\nexport B=2\n"
	if err := os.WriteFile(a.profile, []byte(broken), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.off(); err == nil {
		t.Error("a broken block was accepted")
	}
	if raw, _ = os.ReadFile(a.profile); string(raw) != broken {
		t.Errorf("a broken block was changed: %q", raw)
	}

	// ~/.zshrc as a link into a dotfiles folder stays a link.
	a = azLab(t)
	dot := filepath.Join(t.TempDir(), "zshrc")
	if err := os.WriteFile(dot, []byte("dot\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dot, a.profile); err != nil {
		t.Fatal(err)
	}
	if err := a.on(); err != nil {
		t.Fatal(err)
	}
	if raw, _ = os.ReadFile(dot); !strings.Contains(string(raw), azHookupBegin) {
		t.Error("the linked file was not written")
	}
	if dest, err := os.Readlink(a.profile); err != nil || dest != dot {
		t.Errorf("the link is gone: %q %v", dest, err)
	}

	// Something else at <root>/bin/az is left alone.
	a = azLab(t)
	if err := os.MkdirAll(filepath.Dir(a.link), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.link, []byte("mine"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := a.on(); err == nil || a.state() != "off" {
		t.Errorf("took over someone's file: %v", err)
	}
}

// Real zsh, started the ways Terminal and Claude Code start it, with
// another az put first by ~/.zprofile as Homebrew does.
func TestAZHookupInZsh(t *testing.T) {
	const zsh = "/bin/zsh"
	if _, err := os.Stat(zsh); err != nil {
		t.Skip("no zsh")
	}
	a := azLab(t)
	brew := t.TempDir()
	if err := os.WriteFile(filepath.Join(brew, "az"), []byte("#!/bin/sh\necho own az\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.home, ".zprofile"), []byte("export PATH='"+brew+"':\"$PATH\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.on(); err != nil {
		t.Fatal(err)
	}
	az := func(args ...string) string {
		cmd := exec.Command(zsh, args...)
		cmd.Env = []string{"HOME=" + a.home, "PATH=/usr/bin:/bin", "TERM=dumb"}
		out, _ := cmd.CombinedOutput()
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		return lines[len(lines)-1]
	}
	terminal := []string{"-l", "-i", "-c", "az"}
	copied := []string{"-l", "-c", `source "$HOME/.zshrc"; az`}
	for _, args := range [][]string{terminal, copied} {
		if got := az(args...); got != "vault az" {
			t.Errorf("zsh %q ran %q", args, got)
		}
	}
	// The app was deleted without switching off: the next az runs.
	if err := os.Remove(a.helper); err != nil {
		t.Fatal(err)
	}
	if got := az(terminal...); got != "own az" {
		t.Errorf("without the app: %q", got)
	}
	if err := a.off(); err != nil {
		t.Fatal(err)
	}
	if got := az(terminal...); got != "own az" {
		t.Errorf("switched off: %q", got)
	}
}

func TestAZMacHookupRequest(t *testing.T) {
	a := azLab(t)
	t.Setenv("HOME", a.home)
	appr := &stubApprover{result: biometric.Cancelled}
	e := &Engine{root: filepath.Join(a.home, ".cv"), helper: a.helper, approver: appr}
	m := &manifest.Manifest{ID: "azure-cli", Repository: manifest.OfficialRepository}
	call := func(m *manifest.Manifest, op string) string {
		r, err := protocol.NewRequest(protocol.NumberID(1), "macHookup", map[string]string{"op": op})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := e.hostMacHookup(context.Background(), "dev", "azure-cli", m, r)
		return string(raw)
	}
	if got := call(m, "get"); !strings.Contains(got, `"state":"off"`) || !strings.Contains(got, `"file":"~/.zshrc"`) {
		t.Fatalf("get %s", got)
	}
	if got := call(m, "on"); !strings.Contains(got, "not approved") || a.state() != "off" {
		t.Fatalf("on without approval %s", got)
	}
	appr.result = biometric.Approved
	if got := call(m, "on"); !strings.Contains(got, `"state":"on"`) {
		t.Fatalf("on %s", got)
	}
	if len(appr.reqs) != 2 || !strings.Contains(appr.reqs[1].Reason, "az on this Mac") || !strings.Contains(appr.reqs[1].Reason, "~/.zshrc") {
		t.Fatalf("on asked %+v", appr.reqs)
	}
	if got := call(m, "off"); !strings.Contains(got, `"state":"off"`) || len(appr.reqs) != 2 {
		t.Fatalf("off %s", got)
	}
	if got := call(&manifest.Manifest{ID: "azure-cli", Repository: "github.com/example/az"}, "on"); !strings.Contains(got, "has no Mac hookup") {
		t.Fatalf("unofficial %s", got)
	}
}

// azDev is the record of the switch in the vault the tests use.
var azDev = switchFile(azPlugin, "dev")

// azSwitchLab is an engine with a state key, and what its plugin would call.
func azSwitchLab(t *testing.T) (e *Engine, a azHookup, appr *stubApprover, call func(op string) string) {
	t.Helper()
	a = azLab(t)
	t.Setenv("HOME", a.home)
	appr = &stubApprover{result: biometric.Approved}
	e = &Engine{root: filepath.Join(a.home, ".cv"), helper: a.helper, approver: appr, keys: statemac.NewEphemeral()}
	m := &manifest.Manifest{ID: "azure-cli", Repository: manifest.OfficialRepository}
	call = func(op string) string {
		t.Helper()
		r, err := protocol.NewRequest(protocol.NumberID(1), "macHookup", map[string]string{"op": op})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := e.hostMacHookup(context.Background(), "dev", "azure-cli", m, r)
		return string(raw)
	}
	return e, a, appr, call
}

// A block in ~/.zshrc does not switch az in Terminal on, whoever wrote it:
// only the approved "on" does. The block of a version that kept no record
// reads as off and is taken out, and switching on asks as usual.
func TestAZSwitchIsNotTheBlock(t *testing.T) {
	e, a, appr, call := azSwitchLab(t)
	before := "export A=1\n"
	if err := os.WriteFile(a.profile, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	// What a.on() does is what another program, or the earlier version, did.
	if err := a.on(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(a.config, "dev"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := call("get"); !strings.Contains(got, `"state":"off"`) {
		t.Fatalf("a block alone reads as %s", got)
	}
	if len(appr.reqs) != 0 {
		t.Fatalf("get asked %+v", appr.reqs)
	}
	if raw, _ := os.ReadFile(a.profile); string(raw) != before {
		t.Errorf("the leftover block stayed: %q", raw)
	}
	for _, p := range []string{a.link, a.config, e.statePath(azDev)} {
		if _, err := os.Lstat(p); err == nil {
			t.Errorf("%s is there", p)
		}
	}

	appr.result = biometric.Cancelled
	if got := call("on"); !strings.Contains(got, "not approved") || !strings.Contains(call("get"), `"state":"off"`) {
		t.Fatalf("on without approval: %s", got)
	}
	if _, err := os.Lstat(e.statePath(azDev)); err == nil {
		t.Fatal("a record was written without approval")
	}
	appr.result = biometric.Approved
	if got := call("on"); !strings.Contains(got, `"state":"on"`) || a.state() != "on" {
		t.Fatalf("on: %s", got)
	}
	if len(appr.reqs) != 2 {
		t.Fatalf("asked %d times", len(appr.reqs))
	}
	// On again asks nothing.
	if got := call("on"); !strings.Contains(got, `"state":"on"`) || len(appr.reqs) != 2 {
		t.Fatalf("on twice: %s, asked %d times", got, len(appr.reqs))
	}
	if got := call("off"); !strings.Contains(got, `"state":"off"`) {
		t.Fatalf("off: %s", got)
	}
	if _, err := os.Lstat(e.statePath(azDev)); err == nil {
		t.Error("off left the record")
	}
	if raw, _ := os.ReadFile(a.profile); string(raw) != before {
		t.Errorf("off left %q", raw)
	}
}

// A record another program wrote, with no MAC or one it made up, reads as
// off, and so does the app's own record under another key or with no key
// in memory. Nothing is exported on such a record and the block is not
// taken as proof.
func TestAZSwitchRecordIsChecked(t *testing.T) {
	e, a, appr, call := azSwitchLab(t)
	if got := call("on"); !strings.Contains(got, `"state":"on"`) {
		t.Fatalf("on: %s", got)
	}
	good, err := os.ReadFile(e.statePath(azDev))
	if err != nil || !strings.Contains(string(good), `"mac"`) {
		t.Fatalf("record %q %v", good, err)
	}
	for name, forged := range map[string]string{
		"no MAC":      `{"on":true}`,
		"made-up MAC": `{"on":true,"mac":"00ff"}`,
		"not JSON":    "on",
	} {
		if err := os.WriteFile(e.statePath(azDev), []byte(forged), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := call("get"); !strings.Contains(got, `"state":"off"`) {
			t.Errorf("%s: %s", name, got)
		}
	}
	if got := e.keys.Refused(); len(got) != 1 || got[0] != azDev {
		t.Errorf("refused files %v", got)
	}
	// A refused record that says on is sealed by "Trust changed files".
	if err := os.WriteFile(e.statePath(azDev), []byte(`{"on":true,"mac":"00ff"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := e.keys.RunAdopters()
	if err != nil || len(files) != 1 || files[0] != azDev {
		t.Fatalf("adopt %v %v", files, err)
	}
	if got := call("get"); !strings.Contains(got, `"state":"on"`) {
		t.Fatalf("after trusting: %s", got)
	}

	// The same file under another installation's key.
	e.keys = statemac.NewEphemeral()
	if got := call("get"); !strings.Contains(got, `"state":"off"`) {
		t.Errorf("another key: %s", got)
	}
	// No key in memory: not checked, so off, and nothing is touched.
	if err := os.WriteFile(e.statePath(azDev), good, 0o600); err != nil {
		t.Fatal(err)
	}
	e.keys = statemac.New()
	e.keys.SetAdopted(true)
	if got := call("get"); !strings.Contains(got, `"state":"off"`) || a.state() != "on" {
		t.Errorf("no key: %s, block %s", got, a.state())
	}
	if raw, _ := os.ReadFile(e.statePath(azDev)); string(raw) != string(good) {
		t.Errorf("the record was changed: %q", raw)
	}
	if len(appr.reqs) != 1 {
		t.Errorf("asked %d times", len(appr.reqs))
	}
}

// Switched on, with the block taken out of ~/.zshrc by hand or the app
// moved: the record decides, and the block and the link are put back.
func TestAZSwitchRepairsTheBlock(t *testing.T) {
	_, a, _, call := azSwitchLab(t)
	if got := call("on"); !strings.Contains(got, `"state":"on"`) {
		t.Fatalf("on: %s", got)
	}
	if err := os.Remove(a.profile); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(a.link); err != nil {
		t.Fatal(err)
	}
	if got := call("get"); !strings.Contains(got, `"state":"on"`) || a.state() != "on" {
		t.Fatalf("get: %s, block %s", got, a.state())
	}
	if dest, err := os.Readlink(a.link); err != nil || dest != a.helper {
		t.Errorf("link %q %v", dest, err)
	}
}

// Off switches off even when the block was changed and cannot be taken out.
func TestAZSwitchOffWithABrokenBlock(t *testing.T) {
	e, a, _, call := azSwitchLab(t)
	if got := call("on"); !strings.Contains(got, `"state":"on"`) {
		t.Fatalf("on: %s", got)
	}
	raw, _ := os.ReadFile(a.profile)
	if err := os.WriteFile(a.profile, []byte(strings.Replace(string(raw), rcEnd, "", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := call("off"); !strings.Contains(got, "remove its lines yourself") {
		t.Fatalf("off: %s", got)
	}
	if _, err := os.Lstat(e.statePath(azDev)); err == nil {
		t.Error("the record stayed")
	}
}
