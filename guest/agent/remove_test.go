package agent

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// "remove" deletes one plugin's data and sign-in, and "remove-others" those
// of every plugin that is not listed; both say what they deleted something
// of. A request that is not exactly one of the two is refused.
func TestRemovePlugins(t *testing.T) {
	dir, err := os.MkdirTemp("", "cva")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	st := boot(t, dir, nil, nil)
	hosts := filepath.Join(dir, "home", ".config", "gh", "hosts.yml")
	linode := filepath.Join(dir, "home", ".config", "linode-cli")
	if err := os.MkdirAll(filepath.Dir(hosts), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{hosts, linode} {
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ask := func(line string) string {
		c := dial(t, st.ln)
		defer c.Close()
		if _, err := io.WriteString(c, line+"\n"); err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(bufio.NewReader(c))
		return strings.TrimSpace(string(raw))
	}
	for _, line := range []string{
		`{"op":"remove"}`,
		`{"op":"remove","plugin":"../x"}`,
		`{"op":"remove","plugin":"linode","paths":["/etc"]}`,
		`{"op":"remove-others"}`,
		`{"op":"remove-others","plugins":null}`,
		`{"op":"remove-others","plugins":["../x"]}`,
	} {
		if got := ask(line); !strings.HasPrefix(got, "error ") {
			t.Errorf("%s: %q", line, got)
		}
	}
	if got := ask(`{"op":"remove","plugin":"github-cli"}`); got != "ok\n"+`{"removed":["github-cli"]}` {
		t.Fatalf("remove: %q", got)
	}
	if got := ask(`{"op":"remove-others","plugins":["linode"]}`); got != "ok\n"+`{"removed":[]}` {
		t.Fatalf("remove-others with the plugin listed: %q", got)
	}
	if got := ask(`{"op":"remove-others","plugins":[]}`); got != "ok\n"+`{"removed":["linode"]}` {
		t.Fatalf("remove-others: %q", got)
	}
}
