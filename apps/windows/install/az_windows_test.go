//go:build windows

package install

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows/registry"
)

// TestAzPath uses a key of its own in place of the system's environment.
func TestAzPath(t *testing.T) {
	name := fmt.Sprintf(`Software\cv-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	k, _, err := registry.CreateKey(registry.CURRENT_USER, name, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { k.Close(); _ = registry.DeleteKey(registry.CURRENT_USER, name) })
	prog, theirs, data := t.TempDir(), t.TempDir(), t.TempDir()
	write := func(p, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(prog, HelperExe), "one")
	write(filepath.Join(theirs, "az.cmd"), "")
	mark := filepath.Join(data, "someone", "az-on")
	write(mark, "")
	perVault := filepath.Join(data, "someone", "switches", "azure-cli", "dev.json")
	write(perVault, "{}")
	l := Layout{Program: prog, Data: data, envKey: &envKey{registry.CURRENT_USER, name}}
	az := filepath.Join(prog, "bin", "az.exe")

	before := `%SystemRoot%\system32;;C:\Some Folder\;` + theirs + `;%NoSuchThing%\x`
	if err := k.SetExpandStringValue("Path", before); err != nil {
		t.Fatal(err)
	}
	path := func() string {
		t.Helper()
		s, kind, err := k.GetStringValue("Path")
		if err != nil || kind != registry.EXPAND_SZ {
			t.Fatalf("Path: kind %d, %v", kind, err)
		}
		return s
	}
	if err := l.refreshAz(); err != nil || l.AzFirst() {
		t.Fatalf("before anybody asked: %v", err)
	}
	if _, err := os.Stat(az); err == nil {
		t.Fatal("an update made az.exe by itself")
	}
	for range 2 { // the second time changes nothing
		if err := l.AddAz(); err != nil {
			t.Fatal(err)
		}
		if got := path(); got != filepath.Join(prog, "bin")+";"+before || !l.AzFirst() {
			t.Fatalf("on: %q", got)
		}
	}
	// Another installer put its own in front; then an update of the app.
	if err := k.SetExpandStringValue("Path", theirs+";"+path()); err != nil {
		t.Fatal(err)
	}
	if l.AzFirst() {
		t.Fatal("another az is first")
	}
	if err := l.AddAz(); err != nil || !l.AzFirst() || strings.Count(path(), `\bin`) != 1 {
		t.Fatalf("first again: %v %q", err, path())
	}
	write(filepath.Join(prog, HelperExe), "two")
	if err := l.refreshAz(); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(az); string(b) != "two" {
		t.Fatalf("az.exe after an update: %q", b)
	}
	if err := k.SetExpandStringValue("Path", filepath.Join(prog, "bin")+";"+before); err != nil {
		t.Fatal(err)
	}
	if err := l.dropAz(); err != nil || path() != before {
		t.Fatalf("removed: %v %q", err, path())
	}
	if _, err := os.Stat(perVault); err == nil {
		t.Error("a vault's switch is still on")
	}
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("somebody's switch is still on")
	}
	long := strings.Repeat(`C:\x;`, 2000)
	if err := k.SetExpandStringValue("Path", long); err != nil {
		t.Fatal(err)
	}
	if err := l.AddAz(); err == nil || path() != long {
		t.Fatalf("a PATH that is too long: %v", err)
	}
}
