package vz

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBoundLogCapsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.console.log")
	lg, err := openBoundLog(path, 64)
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 40)
	for i := range chunk {
		chunk[i] = 'a' + byte(i%26)
	}
	for i := 0; i < 6; i++ {
		if _, err := lg.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if err := lg.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() > 64 {
		t.Fatalf("log grew to %d", st.Size())
	}
	if st.Size() == 0 {
		t.Fatal("log empty")
	}
}
