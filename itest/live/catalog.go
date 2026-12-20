//go:build live

package live

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/dlebee/credential-vault/spec/manifest"
)

var officialPlugins = []string{
	"kubernetes", "azure-cli", "github-cli", "git", "digitalocean", "linode",
}

var arches = []string{"arm64", "amd64"}

// officialChecks is the contract: every official catalog tool has this check.
var officialChecks = map[string][]string{
	"kubectl":    {"kubectl", "version", "--client"},
	"az":         {"az", "version", "-o", "none"},
	"kubelogin":  {"kubelogin", "--version"},
	"k9s":        {"k9s", "version", "--short"},
	"gh":         {"gh", "--version"},
	"git":        {"git", "--version"},
	"doctl":      {"doctl", "version"},
	"linode-cli": {"linode-cli", "--version"},
}

func repoRoot() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "."
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func loadManifest(id string) (*manifest.Manifest, []byte, error) {
	path := filepath.Join(repoRoot(), "plugins", id, "cvplugin.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	m, err := manifest.Parse(raw)
	if err != nil {
		return nil, raw, err
	}
	return m, raw, nil
}

func toolNames(m *manifest.Manifest) []string {
	names := make([]string, 0, len(m.Tools))
	for name := range m.Tools {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func hasRuntime(runtimes []string, name string) bool {
	for _, r := range runtimes {
		if r == name {
			return true
		}
	}
	return false
}

func expandPlaceholders(s, tool, version, arch string) string {
	if s == "" {
		return ""
	}
	return strings.NewReplacer(
		"{tool}", tool,
		"{name}", tool,
		"{version}", version,
		"{arch}", arch,
		"{os}", "linux",
	).Replace(s)
}

func checksEqual(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func checkShape(tool string, argv []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("tool %s: check is empty", tool)
	}
	if argv[0] != tool {
		return fmt.Errorf("tool %s: check argv[0] is %q", tool, argv[0])
	}
	if len(argv) > 16 {
		return fmt.Errorf("tool %s: check has %d args, max 16", tool, len(argv))
	}
	for i, a := range argv {
		if len(a) > 256 {
			return fmt.Errorf("tool %s: check arg %d is %d bytes, max 256", tool, i, len(a))
		}
	}
	return nil
}
