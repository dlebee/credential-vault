package engine

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/device"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// Turning Git's "Use on this Mac" on adds one marked include block to
// ~/.gitconfig; off removes exactly that block and leaves the file as it
// was. An include the person added by hand reads as manual and is never
// removed. The test uses its own home folder, never the real one.
func TestGitHookupOnOff(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".gitconfig")
	include := filepath.Join(home, ".cv rewrite", "exports", "git", "config")
	orig := "[user]\n\tname = Lab\n\temail = dev@example.com\n[core]\n\teditor = vim" // no trailing newline
	if err := os.WriteFile(path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, _ := gitHookupState(path, include, home); st != "off" {
		t.Fatalf("state before %s", st)
	}
	if err := gitHookupOn(path, include, home); err != nil {
		t.Fatal(err)
	}
	if err := gitHookupOn(path, include, home); err != nil { // twice: one block
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Count(string(raw), hookupBegin) != 1 || !strings.Contains(string(raw), `path = `+quoteGitPath(include)) || !strings.HasPrefix(string(raw), orig+"\n") {
		t.Fatalf("after on:\n%s", raw)
	}
	if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode changed to %v", fi.Mode().Perm())
	}
	if st, _ := gitHookupState(path, include, home); st != "on" {
		t.Fatalf("state on %s", st)
	}
	if err := gitHookupOff(path); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(path)
	if string(raw) != orig+"\n" {
		t.Fatalf("after off:\n%q", raw)
	}

	// Added by hand: manual, and off does not touch it.
	hand := "[include]\n\tpath = ~/.cv rewrite/exports/git/config\n"
	if err := os.WriteFile(path, []byte(hand), 0o644); err != nil {
		t.Fatal(err)
	}
	if st, _ := gitHookupState(path, include, home); st != "manual" {
		t.Fatalf("hand-added state %s", st)
	}
	_ = gitHookupOn(path, include, home)
	_ = gitHookupOff(path)
	if raw, _ = os.ReadFile(path); string(raw) != hand {
		t.Fatalf("hand-added include changed:\n%s", raw)
	}

	// No file yet: on creates it, off empties our part.
	_ = os.Remove(path)
	if err := gitHookupOn(path, include, home); err != nil {
		t.Fatal(err)
	}
	_ = gitHookupOff(path)
	if raw, _ = os.ReadFile(path); len(raw) != 0 {
		t.Fatalf("left over: %q", raw)
	}
}

// Only the official Git plugin gets the hookup; any other plugin is told
// there is none, and nothing is read or written.
func TestMacHookupOnlyOfficialGit(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	e := &Engine{root: t.TempDir()}
	req := func(op string) protocol.Request {
		r, err := protocol.NewRequest(protocol.NumberID(1), "macHookup", map[string]string{"op": op})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, m := range []*manifest.Manifest{
		{ID: "git", Repository: "github.com/example/cv-git"},
		{ID: "evil", Repository: manifest.OfficialRepository},
	} {
		raw, _ := e.hostMacHookup(context.Background(), "dev", m.ID, m, req("on"))
		if !strings.Contains(string(raw), "has no Mac hookup") {
			t.Fatalf("%s/%s got %s", m.Repository, m.ID, raw)
		}
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("HOME"), ".gitconfig")); err == nil {
		t.Fatal("a refused plugin wrote ~/.gitconfig")
	}
	raw, _ := e.hostMacHookup(context.Background(), "dev", "git", &manifest.Manifest{ID: "git", Repository: manifest.OfficialRepository}, req("get"))
	if !strings.Contains(string(raw), `"state":"off"`) {
		t.Fatalf("official get: %s", raw)
	}
}

// stubApprover answers every Touch ID request with result and records it.
type stubApprover struct {
	mu     sync.Mutex
	result biometric.Result
	reqs   []biometric.Request
}

func (s *stubApprover) Approve(_ context.Context, req biometric.Request) (biometric.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reqs = append(s.reqs, req)
	return s.result, nil
}

// plugin.wasm asking for "on" is not the person's consent: without the
// app's own Touch ID approval ~/.gitconfig is not touched. With it, the
// include is added and the prompt names the plugin and git on this Mac.
// Off needs no approval; on when the include is already there asks nothing.
func TestGitMacHookupOnNeedsApproval(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	path := filepath.Join(home, ".gitconfig")
	m := &manifest.Manifest{ID: "git", Name: "Git", Repository: manifest.OfficialRepository}
	req := func(op string) protocol.Request {
		r, err := protocol.NewRequest(protocol.NumberID(1), "macHookup", map[string]string{"op": op})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	// No approver at all: refused.
	e := &Engine{root: t.TempDir()}
	raw, _ := e.hostMacHookup(context.Background(), "dev", "git", m, req("on"))
	if !strings.Contains(string(raw), `"error"`) {
		t.Fatalf("on without an approver: %s", raw)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("on without an approver wrote ~/.gitconfig")
	}

	for _, res := range []biometric.Result{biometric.Cancelled, biometric.TimedOut, biometric.Unavailable} {
		appr := &stubApprover{result: res}
		e := &Engine{root: t.TempDir(), approver: appr}
		raw, _ := e.hostMacHookup(context.Background(), "dev", "git", m, req("on"))
		if !strings.Contains(string(raw), "not approved") {
			t.Fatalf("on with %s: %s", res, raw)
		}
		if len(appr.reqs) != 1 {
			t.Fatalf("on with %s asked %d times", res, len(appr.reqs))
		}
		if _, err := os.Stat(path); err == nil {
			t.Fatalf("on with %s wrote ~/.gitconfig", res)
		}
	}

	appr := &stubApprover{result: biometric.Approved}
	root := t.TempDir()
	e = &Engine{root: root, approver: appr}
	raw, _ = e.hostMacHookup(context.Background(), "dev", "git", m, req("on"))
	if !strings.Contains(string(raw), `"state":"on"`) {
		t.Fatalf("approved on: %s", raw)
	}
	if len(appr.reqs) != 1 {
		t.Fatalf("approved on asked %d times", len(appr.reqs))
	}
	reason := appr.reqs[0].Reason
	if appr.reqs[0].Vault != "dev" || !strings.Contains(reason, "Git") || !strings.Contains(reason, "git on "+device.This) || !strings.Contains(reason, "~/.gitconfig") {
		t.Fatalf("reason %q vault %q", reason, appr.reqs[0].Vault)
	}
	got, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(got), hookupBegin) || !strings.Contains(string(got), quoteGitPath(filepath.Join(root, "exports", "git", "config"))) {
		t.Fatalf("~/.gitconfig after approved on: %q %v", got, err)
	}

	// Already on: no second prompt.
	raw, _ = e.hostMacHookup(context.Background(), "dev", "git", m, req("on"))
	if !strings.Contains(string(raw), `"state":"on"`) || len(appr.reqs) != 1 {
		t.Fatalf("second on: %s asked %d", raw, len(appr.reqs))
	}
	// Off is free.
	appr.result = biometric.Cancelled
	raw, _ = e.hostMacHookup(context.Background(), "dev", "git", m, req("off"))
	if !strings.Contains(string(raw), `"state":"off"`) || len(appr.reqs) != 1 {
		t.Fatalf("off: %s asked %d", raw, len(appr.reqs))
	}
}

// A block whose marker lines the person indented, or left spaces after,
// reads as on and is taken out by off: the two agree. A marker inside
// another line is not the block.
func TestGitHookupStateAndOffAgree(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".gitconfig")
	include := filepath.Join(home, ".cv", "exports", "git", "config")
	edited := "[user]\n\tname = Lab\n  " + hookupBegin + " \n[include]\n\tpath = " + include + "\n\t" + hookupEnd + "\t\n[core]\n"
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, _ := gitHookupState(path, include, home); st != "on" {
		t.Fatalf("state of an indented block: %s", st)
	}
	if err := gitHookupOff(path); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != "[user]\n\tname = Lab\n[core]\n" {
		t.Fatalf("after off:\n%q", raw)
	}
	if st, _ := gitHookupState(path, include, home); st != "off" {
		t.Fatalf("state after off: %s", st)
	}

	quoted := "# I removed the line \"" + hookupBegin + "\" by hand\n[core]\n"
	if err := os.WriteFile(path, []byte(quoted), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, _ := gitHookupState(path, include, home); st != "off" {
		t.Fatalf("a marker inside another line reads as %s", st)
	}
}

// A ~/.gitconfig that is a link into a dotfiles folder stays a link: on
// and off write the file it leads to.
func TestGitHookupKeepsLinkedConfig(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need a privilege on Windows")
	}
	home := t.TempDir()
	real := filepath.Join(home, "dotfiles", "gitconfig")
	if err := os.MkdirAll(filepath.Dir(real), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(real, []byte("[user]\n\tname = Lab\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(home, ".gitconfig")
	if err := os.Symlink(real, path); err != nil {
		t.Fatal(err)
	}
	include := filepath.Join(home, ".cv", "exports", "git", "config")
	if err := gitHookupOn(path, include, home); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(path); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("on replaced the link with a file")
	}
	if raw, _ := os.ReadFile(real); !strings.Contains(string(raw), hookupBegin) {
		t.Fatalf("the linked file was not written:\n%s", raw)
	}
	if err := gitHookupOff(path); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(path); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("off replaced the link with a file")
	}
	if raw, _ := os.ReadFile(real); string(raw) != "[user]\n\tname = Lab\n" {
		t.Fatalf("after off:\n%q", raw)
	}
}

// While a git config command holds the file's lock, on does not write
// over it.
func TestGitHookupWaitsForGitsLock(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".gitconfig")
	if err := os.WriteFile(path, []byte("[user]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".lock", []byte("[user]\n[alias]\n\tco = checkout\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	go func() {
		// git finishes: its lock file becomes the config.
		time.Sleep(150 * time.Millisecond)
		_ = os.Rename(path+".lock", path)
	}()
	include := filepath.Join(home, ".cv", "exports", "git", "config")
	if err := gitHookupOn(path, include, home); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "co = checkout") || !strings.Contains(string(raw), hookupBegin) {
		t.Fatalf("git's change or the block is missing:\n%s", raw)
	}
}
