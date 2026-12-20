package manifest

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOfficialCatalogManifests(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	root := filepath.Join(filepath.Dir(file), "..", "..")
	ids := []string{"kubernetes", "azure-cli", "github-cli", "git", "digitalocean", "linode"}
	for _, id := range ids {
		t.Run(id, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(root, "plugins", id, "cvplugin.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			m, err := Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if len(m.Tools) == 0 {
				t.Fatal("no tools")
			}
			for name, tool := range m.Tools {
				if len(tool.Check) == 0 {
					t.Fatalf("%s has no check", name)
				}
				if tool.Check[0] != name {
					t.Fatalf("%s check argv0 %q", name, tool.Check[0])
				}
			}
		})
	}
}

func TestCheckValidation(t *testing.T) {
	assets := "assets:\n  plugin.wasm: \"sha256:" + hex64 + "\"\n"
	head := idHead("tools:\n  kubectl:\n    version: \">=1.36 <1.40\"\n    check: [\"kubectl\", \"version\"]\n" + assets)
	if _, err := Parse([]byte(head)); err != nil {
		t.Fatal(err)
	}
	bad := idHead("tools:\n  kubectl:\n    version: \">=1.36 <1.40\"\n    check: [\"other\"]\n" + assets)
	if _, err := Parse([]byte(bad)); err == nil {
		t.Fatal("expected argv0 error")
	}
}

func TestToolEnvValidation(t *testing.T) {
	ok := []string{"AZURE_CONFIG_DIR=$DATA/cli/azure", "HOME=$DATA/cli", "X="}
	if err := validateToolEnv("az", ok); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]string{
		{"lower=x"}, {"NOEQUALS"}, {"PATH=/evil"}, {"LD_PRELOAD=/x.so"},
		{"A=b\nc"}, make([]string, 17),
	} {
		if err := validateToolEnv("az", bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
