package dirsync

import (
	"os"
	"testing"
)

func TestSync(t *testing.T) {
	d, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := Sync(d); err != nil {
		t.Fatal(err)
	}
}
