package git_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestNormalDaemonsHaveNoTestSecretHook(t *testing.T) {
	dir := t.TempDir()
	for _, daemon := range []string{"proxy", "agent"} {
		bin := filepath.Join(dir, daemon)
		cmd := exec.Command("go", "build", "-o", bin, "./"+daemon)
		cmd.Dir = moduleRoot(t)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", daemon, err, out)
		}
		body, err := os.ReadFile(bin)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"CV_GIT_TEST_SECRET_OUT", "CV_HELLO_TEST_SECRET_OUT", "CV_GIT_STATE_DIR"} {
			if bytes.Contains(body, []byte(name)) {
				t.Fatalf("normal %s contains %s", daemon, name)
			}
		}
	}
}
