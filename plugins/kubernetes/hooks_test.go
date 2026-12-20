package kubernetes_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestNormalKubedHasNoTestHooks(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "kubed")
	cmd := exec.Command("go", "build", "-o", bin, "./kubed")
	cmd.Dir = moduleRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	body, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"CV_KUBE_STATE", "CV_KUBE_TEST_", "CV_HELLO_TEST_SECRET_OUT"} {
		if bytes.Contains(body, []byte(name)) {
			t.Fatalf("normal kubed contains %s", name)
		}
	}
}
