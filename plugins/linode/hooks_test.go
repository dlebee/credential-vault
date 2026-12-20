package linode_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestNormalCLIHasNoStandinHooks(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "cli")
	cmd := exec.Command("go", "build", "-o", bin, "./cli")
	cmd.Dir = pluginRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	body, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"CV_LINODE_STANDIN_NET", "CV_LINODE_STANDIN_TOKEN"} {
		if bytes.Contains(body, []byte(name)) {
			t.Fatalf("normal cli contains %s", name)
		}
	}
}

func pluginRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(1)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Dir(file)
}
