//go:build !windows

package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rcLab is a home with the az block and the wrangler block of one app.
func rcLab(t *testing.T) (rc string, az, wrangler rcBlock) {
	t.Helper()
	home := t.TempDir()
	e := &Engine{root: filepath.Join(home, ".cv")}
	wrangler, _ = e.wranglerBlock(home)
	return filepath.Join(home, ".zshrc"), e.azHookupFor(home).block(), wrangler
}

func rcWrite(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func rcRead(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// A block that lost its last line ends where it stands: the person's lines
// below it stay, and the caller is told.
func TestRcBlockWithoutItsLastLineKeepsThePersonsLines(t *testing.T) {
	rc, az, _ := rcLab(t)
	const above, below = "export A=1\n", "export MINE=keep-me\nalias k=kubectl\n# <<< a comment of mine\n"
	rcWrite(t, rc, above+az.begin+"\n"+az.line+"\n"+below)
	if got := az.state(); got != "off" {
		t.Errorf("state %s", got)
	}
	err := az.remove()
	if err == nil || !strings.Contains(err.Error(), "lost its last line") {
		t.Errorf("the caller was not told: %v", err)
	}
	if got := rcRead(t, rc); got != above+below {
		t.Errorf("left %q", got)
	}
	// Nothing of it is left: a second time there is nothing to say.
	if err := az.remove(); err != nil {
		t.Errorf("second time: %v", err)
	}
}

// The block of another switch below one without its last line is not taken
// for its end.
func TestRcBlockWithoutItsLastLineKeepsTheNextBlock(t *testing.T) {
	rc, az, wrangler := rcLab(t)
	rcWrite(t, rc, "export A=1\n")
	if err := az.add(); err != nil {
		t.Fatal(err)
	}
	cut := strings.Replace(rcRead(t, rc), rcEnd+"\n", "", 1) + "export MINE=keep-me\n"
	rcWrite(t, rc, cut)
	if err := wrangler.add(); err != nil {
		t.Fatal(err)
	}
	theirs := strings.TrimPrefix(rcRead(t, rc), cut)
	if got := az.state(); got != "off" {
		t.Errorf("a block without its last line reads %s", got)
	}
	if err := az.remove(); err == nil {
		t.Error("the caller was not told")
	}
	if got := rcRead(t, rc); got != "export A=1\nexport MINE=keep-me\n"+theirs {
		t.Errorf("left %q", got)
	}
	if got := wrangler.state(); got != "on" {
		t.Errorf("the block below reads %s", got)
	}

	// The same the other way round, and with a line that is not the app's
	// after the first: nothing is taken out.
	rc, az, wrangler = rcLab(t)
	changed := wrangler.begin + "\n. ~/mine.sh\n"
	rcWrite(t, rc, changed)
	if err := az.add(); err != nil {
		t.Fatal(err)
	}
	before := rcRead(t, rc)
	if err := wrangler.remove(); err == nil || !strings.Contains(err.Error(), "remove its lines yourself") {
		t.Errorf("a changed block: %v", err)
	}
	if got := rcRead(t, rc); got != before || az.state() != "on" {
		t.Errorf("left %q", got)
	}
}

// A file an editor saved with Windows line ends.
func TestRcBlockWithWindowsLineEnds(t *testing.T) {
	rc, az, wrangler := rcLab(t)
	block := func(b rcBlock) string { return b.begin + "\r\n" + b.line + "\r\n" + rcEnd + "\r\n" }
	rcWrite(t, rc, "export A=1\r\n"+block(az)+"export B=2\r\n"+block(wrangler))
	if az.state() != "on" || wrangler.state() != "on" {
		t.Fatalf("states %s, %s", az.state(), wrangler.state())
	}
	if err := az.remove(); err != nil {
		t.Fatal(err)
	}
	if got := rcRead(t, rc); got != "export A=1\r\nexport B=2\r\n"+block(wrangler) {
		t.Errorf("left %q", got)
	}

	// Without its last line.
	rcWrite(t, rc, "export A=1\r\n"+az.begin+"\r\n"+az.line+"\r\nexport B=2\r\n"+block(wrangler))
	if err := az.remove(); err == nil {
		t.Error("the caller was not told")
	}
	if got := rcRead(t, rc); got != "export A=1\r\nexport B=2\r\n"+block(wrangler) {
		t.Errorf("left %q", got)
	}

	// The line break the app added to a file that had none at its end.
	rcWrite(t, rc, "export A=1\r\n"+az.begin+rcMadeLine+"\r\n"+az.line+"\r\n"+rcEnd+"\r\n")
	if err := az.remove(); err != nil {
		t.Fatal(err)
	}
	if got := rcRead(t, rc); got != "export A=1" {
		t.Errorf("left %q", got)
	}
}

// The block as the file's last lines, with no line break at the end.
func TestRcBlockAtTheEndWithoutALineBreak(t *testing.T) {
	rc, az, _ := rcLab(t)
	rcWrite(t, rc, "export A=1\n"+az.begin+"\n"+az.line+"\n"+rcEnd)
	if got := az.state(); got != "on" {
		t.Fatalf("state %s", got)
	}
	if err := az.remove(); err != nil {
		t.Fatal(err)
	}
	if got := rcRead(t, rc); got != "export A=1\n" {
		t.Errorf("left %q", got)
	}

	// Without its last line too.
	rcWrite(t, rc, "export A=1\n"+az.begin+"\n"+az.line)
	if err := az.remove(); err == nil {
		t.Error("the caller was not told")
	}
	if got := rcRead(t, rc); got != "export A=1\n" {
		t.Errorf("left %q", got)
	}

	// Only the first line is left: it alone is not enough to say whose it is.
	rcWrite(t, rc, "export A=1\n"+az.begin)
	if err := az.remove(); err == nil {
		t.Error("a changed block was accepted")
	}
	if got := rcRead(t, rc); got != "export A=1\n"+az.begin {
		t.Errorf("left %q", got)
	}

	// A file the app made and whose block lost its last line stays, empty.
	rcWrite(t, rc, az.begin+rcMadeFile+"\n"+az.line+"\n")
	if err := az.remove(); err == nil {
		t.Error("the caller was not told")
	}
	if got := rcRead(t, rc); got != "" {
		t.Errorf("left %q", got)
	}
}

// ~/.zshrc as a link into a dotfiles folder: the file it leads to is edited
// and the link stays.
func TestRcBlockThroughALink(t *testing.T) {
	rc, az, _ := rcLab(t)
	dot := filepath.Join(t.TempDir(), "zshrc")
	rcWrite(t, dot, "dot\n")
	if err := os.Chmod(dot, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dot, rc); err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		if dest, err := os.Readlink(rc); err != nil || dest != dot {
			t.Errorf("the link is gone: %q %v", dest, err)
		}
		if got := rcRead(t, dot); got != want {
			t.Errorf("the linked file holds %q", got)
		}
		if fi, err := os.Stat(dot); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("the linked file's mode changed: %v %v", fi.Mode(), err)
		}
	}
	if err := az.add(); err != nil {
		t.Fatal(err)
	}
	check("dot\n" + az.begin + "\n" + az.line + "\n" + rcEnd + "\n")
	if err := az.remove(); err != nil {
		t.Fatal(err)
	}
	check("dot\n")

	// Without its last line.
	rcWrite(t, dot, "dot\n"+az.begin+"\n"+az.line+"\nmine\n")
	if err := az.remove(); err == nil {
		t.Error("the caller was not told")
	}
	check("dot\nmine\n")
}

// A file the person made read-only is not edited, and nothing is left
// beside it.
func TestRcBlockLeavesAReadOnlyFile(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes read-only files")
	}
	rc, az, _ := rcLab(t)
	for _, text := range []string{
		"export A=1\n",
		"export A=1\n" + az.begin + "\n" + az.line + "\n" + rcEnd + "\n",
		"export A=1\n" + az.begin + "\n" + az.line + "\nmine\n",
	} {
		_ = os.Chmod(rc, 0o644)
		rcWrite(t, rc, text)
		if err := os.Chmod(rc, 0o444); err != nil {
			t.Fatal(err)
		}
		for name, change := range map[string]func() error{"add": az.add, "remove": az.remove} {
			if name == "add" && az.state() == "on" || name == "remove" && !strings.Contains(text, az.begin) {
				continue
			}
			err := change()
			if err == nil || !strings.Contains(err.Error(), "is read-only") || !strings.Contains(err.Error(), rc) {
				t.Errorf("%s: %v", name, err)
			}
			if got := rcRead(t, rc); got != text {
				t.Errorf("%s changed the file: %q", name, got)
			}
			if fi, err := os.Stat(rc); err != nil || fi.Mode().Perm() != 0o444 {
				t.Errorf("%s changed the mode: %v", name, err)
			}
		}
		if left, _ := os.ReadDir(filepath.Dir(rc)); len(left) != 1 {
			t.Errorf("%d entries beside the file", len(left)-1)
		}
	}
}
