package hello_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestNormalHellodHasNoTestSecretHook(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "hellod")
	cmd := exec.Command("go", "build", "-o", bin, "./hellod")
	cmd.Dir = moduleRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	body, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(body, []byte("CV_HELLO_TEST_SECRET_OUT")) {
		t.Fatal("normal hellod contains CV_HELLO_TEST_SECRET_OUT")
	}
}
