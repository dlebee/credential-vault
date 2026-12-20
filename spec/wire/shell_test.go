package wire

import (
	"bytes"
	"errors"
	"testing"
)

func TestShellFrames(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteShellFrame(&buf, ShellData, []byte("ls\n")); err != nil {
		t.Fatal(err)
	}
	if err := WriteShellFrame(&buf, ShellResize, ShellSize(120, 40)); err != nil {
		t.Fatal(err)
	}
	typ, p, err := ReadShellFrame(&buf)
	if err != nil || typ != ShellData || string(p) != "ls\n" {
		t.Fatalf("%d %q %v", typ, p, err)
	}
	typ, p, err = ReadShellFrame(&buf)
	if err != nil || typ != ShellResize {
		t.Fatalf("%d %v", typ, err)
	}
	c, r, err := ParseShellSize(p)
	if err != nil || c != 120 || r != 40 {
		t.Fatalf("%d %d %v", c, r, err)
	}
	if err := WriteShellFrame(&buf, ShellData, make([]byte, MaxShellFrame+1)); !errors.Is(err, ErrShellFrame) {
		t.Fatalf("oversize write: %v", err)
	}
	if _, _, err := ReadShellFrame(bytes.NewReader([]byte{0, 0xff, 0xff, 0xff, 0xff})); !errors.Is(err, ErrShellFrame) {
		t.Fatalf("oversize read: %v", err)
	}
	if _, _, err := ReadShellFrame(bytes.NewReader([]byte{9, 0, 0, 0, 0})); !errors.Is(err, ErrShellFrame) {
		t.Fatalf("bad type: %v", err)
	}
	if _, _, err := ParseShellSize([]byte{1}); !errors.Is(err, ErrShellFrame) {
		t.Fatalf("bad resize: %v", err)
	}
	if got := ShellSize(0, 99999); got[1] != 1 || (int(got[2])<<8|int(got[3])) != 1000 {
		t.Fatalf("clamp %v", got)
	}
}
