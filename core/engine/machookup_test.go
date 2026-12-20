package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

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
	if strings.Count(string(raw), hookupBegin) != 1 || !strings.Contains(string(raw), `path = "`+include+`"`) || !strings.HasPrefix(string(raw), orig+"\n") {
		t.Fatalf("after on:\n%s", raw)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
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
		raw, _ := e.hostMacHookup("dev", m.ID, m, req("on"))
		if !strings.Contains(string(raw), "has no Mac hookup") {
			t.Fatalf("%s/%s got %s", m.Repository, m.ID, raw)
		}
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("HOME"), ".gitconfig")); err == nil {
		t.Fatal("a refused plugin wrote ~/.gitconfig")
	}
	raw, _ := e.hostMacHookup("dev", "git", &manifest.Manifest{ID: "git", Repository: manifest.OfficialRepository}, req("get"))
	if !strings.Contains(string(raw), `"state":"off"`) {
		t.Fatalf("official get: %s", raw)
	}
}
