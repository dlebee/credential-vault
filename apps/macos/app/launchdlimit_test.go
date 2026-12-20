//go:build darwin && cgo

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The limiter builds the exact root script macOS's prompt runs, keeps the
// limit from before the first change, and puts it back. A fake prompt
// runs nothing; launchctl output is faked too.
func TestLaunchdLimits(t *testing.T) {
	root := filepath.Join(t.TempDir(), "cv root")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	daemons := t.TempDir()
	soft := "1024"
	var scripts, whys []string
	l := &LaunchdLimits{
		Root:      root,
		DaemonDir: daemons,
		read:      func() ([]byte, error) { return []byte("\tmaxfiles    " + soft + "            unlimited      \n"), nil },
		admin: func(_ context.Context, script, why string) error {
			scripts = append(scripts, script)
			whys = append(whys, why)
			return nil
		},
	}
	st, err := l.State()
	if err != nil || st.Soft != 1024 || st.Hard != "unlimited" || st.Always || st.Recommended != 10240 {
		t.Fatalf("state %+v %v", st, err)
	}

	// Until restart: launchctl only.
	if err := l.Set(context.Background(), 10240, false); err != nil {
		t.Fatal(err)
	}
	if scripts[0] != "/bin/launchctl limit maxfiles 10240 unlimited" || !strings.Contains(whys[0], "to 10240 for programs started from now on.") {
		t.Fatalf("session script %q / %q", scripts[0], whys[0])
	}

	// Always: also installs the LaunchDaemon from a file the app wrote.
	var plist string
	l.admin = func(_ context.Context, script, why string) error {
		scripts = append(scripts, script)
		raw, err := os.ReadFile(filepath.Join(root, maxFilesLabel+".plist"))
		if err != nil {
			t.Fatal(err)
		}
		plist = string(raw)
		// What install would do, so State sees the boot setting.
		return os.WriteFile(filepath.Join(daemons, maxFilesLabel+".plist"), raw, 0o644)
	}
	soft = "10240"
	if err := l.Set(context.Background(), 10240, true); err != nil {
		t.Fatal(err)
	}
	want := "/bin/launchctl limit maxfiles 10240 unlimited && /usr/bin/install -m 644 -o root -g wheel '" + filepath.Join(root, maxFilesLabel+".plist") + "' '" + filepath.Join(daemons, maxFilesLabel+".plist") + "'"
	if scripts[1] != want {
		t.Fatalf("always script\n%s\nwant\n%s", scripts[1], want)
	}
	for _, s := range []string{"<string>" + maxFilesLabel + "</string>", "<string>/bin/launchctl</string>", "<string>10240</string>", "<string>unlimited</string>", "<key>RunAtLoad</key>"} {
		if !strings.Contains(plist, s) {
			t.Fatalf("plist lacks %s:\n%s", s, plist)
		}
	}
	if _, err := os.Stat(filepath.Join(root, maxFilesLabel+".plist")); err == nil {
		t.Fatal("the staged plist was left in the app folder")
	}
	if st, _ := l.State(); !st.Always {
		t.Fatal("State does not see the boot setting")
	}

	// Off: back to the limit from before the first change, daemon removed.
	l.admin = func(_ context.Context, script, why string) error {
		scripts = append(scripts, script)
		whys = append(whys, why)
		return nil
	}
	if err := l.Restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	last := scripts[len(scripts)-1]
	if last != "/bin/launchctl limit maxfiles 1024 unlimited && /bin/rm -f '"+filepath.Join(daemons, maxFilesLabel+".plist")+"'" {
		t.Fatalf("restore script %q", last)
	}
	if _, err := os.Stat(filepath.Join(root, "file-limit.json")); err == nil {
		t.Fatal("previous limit kept after restore")
	}

	if err := l.Set(context.Background(), 100, false); err == nil {
		t.Fatal("out-of-range limit accepted")
	}
}

func TestAdminScriptEscaping(t *testing.T) {
	if got := appleScriptEscape(`a "b" \c`); got != `a \"b\" \\c` {
		t.Fatalf("%q", got)
	}
	if limitWord("unlimited; rm -rf /") != "unlimited" || limitWord("4096") != "4096" {
		t.Fatal("limitWord let a word through")
	}
	if quoteArg("it's") != `'it'\''s'` {
		t.Fatal(quoteArg("it's"))
	}
	if _, _, err := parseMaxFiles([]byte("garbage")); err == nil {
		t.Fatal("parsed garbage")
	}
}
