package installer_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoesNotImportFakes(t *testing.T) {
	t.Parallel()
	hits, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range hits {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		body, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "core/fakes/") {
			t.Fatalf("%s imports a fakes package", name)
		}
	}
}
