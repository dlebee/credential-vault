package rpmx

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// newc appends one "newc" cpio member.
func newc(b *bytes.Buffer, name string, mode, mtime int64, data string) {
	fmt.Fprintf(b, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
		1, mode, 0, 0, 1, mtime, len(data), 0, 0, 0, 0, len(name)+1, 0)
	b.WriteString(name)
	b.WriteByte(0)
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
	b.WriteString(data)
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
}

// An unpacked file has the time its package gives it, not the time of the
// unpack: compiled Python beside its source stays valid, and is not
// written again into the installed tree.
func TestUnpackKeepsFileTimes(t *testing.T) {
	const packaged = 1700000000
	var b bytes.Buffer
	newc(&b, "./usr/lib/tool/cli.py", 0o100644, packaged, "print('x')\n")
	newc(&b, "./usr/bin/tool", 0o100755, packaged+60, "binary")
	newc(&b, "TRAILER!!!", 0, 0, "")
	dst := t.TempDir()
	var st Stats
	if err := cpio(&b, dst, &st); err != nil {
		t.Fatal(err)
	}
	for rel, want := range map[string]int64{"usr/lib/tool/cli.py": packaged, "usr/bin/tool": packaged + 60} {
		info, err := os.Stat(filepath.Join(dst, rel))
		if err != nil {
			t.Fatal(err)
		}
		if !info.ModTime().Equal(time.Unix(want, 0)) {
			t.Errorf("%s: modified %v, packaged %v", rel, info.ModTime().Unix(), want)
		}
	}
	if info, _ := os.Stat(filepath.Join(dst, "usr/bin/tool")); info.Mode().Perm() != 0o755 {
		t.Errorf("mode %v", info.Mode())
	}
}
