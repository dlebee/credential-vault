package bootsum

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInBinary(t *testing.T) {
	a := "vmlinuz:" + strings.Repeat("ab", 32)
	b := "initramfs.cpio:" + strings.Repeat("cd", 32)
	other := "initramfs.cpio:" + strings.Repeat("ef", 32)
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good.exe", "MZ\x00\x01"+a+","+b+"\x00rest")
	if err := InBinary(good, a+","+b); err != nil {
		t.Fatal(err)
	}
	// A program linked without the pins, or with another file's digest.
	for name, content := range map[string]string{
		"none.exe":  "MZ\x00\x01 nothing here",
		"one.exe":   "MZ" + a,
		"other.exe": "MZ" + a + "," + other,
	} {
		if err := InBinary(write(name, content), a+","+b); err == nil {
			t.Errorf("%s passed", name)
		}
	}
	if err := InBinary(good, ""); err == nil {
		t.Error("no pins to look for passed")
	}
	if err := InBinary(good, "vmlinuz:zz"); err == nil {
		t.Error("a bad pin passed")
	}
	if err := InBinary(filepath.Join(dir, "missing.exe"), a); err == nil {
		t.Error("a missing program passed")
	}
}
