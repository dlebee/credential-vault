package digitalocean_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestNormalCLIHasNoTestHooks(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "cli")
	cmd := exec.Command("go", "build", "-o", bin, "./cli")
	cmd.Dir = moduleRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	body, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"CV_DOCTL", "CV_DOCTL_CANNED"} {
		if bytes.Contains(body, []byte(name)) {
			t.Fatalf("normal cli contains %s", name)
		}
	}
}
