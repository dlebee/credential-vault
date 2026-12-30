package kvod

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"

	"gopkg.in/yaml.v3"
)

// The vault's own shell has the tool too. It uses the sign-ins as the tool on
// the computer does: through the proxy, without a token, and only for what the
// proxy passes. It has a socket of its own inside the vault, which the switch
// in the tab does not close: that one is for programs on the computer.
//
// The daemon writes what the tool needs to find that socket in ~/.kevaso of the
// vault's home, in the files Kevaso has for other programs. The files hold
// names and addresses, and no secret.

// shellFile is the name of the plugins' own files in ~/.kevaso.
const shellFile = "credential-vault.yaml"

// maxSocket is the longest path of a Unix socket that every system takes.
const maxSocket = 103

// shellHandler answers the vault's shell.
type shellHandler struct{ d *daemon }

func (h shellHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) { h.d.answer(w, r, true) }

type proxyAt struct {
	Socket  string `yaml:"socket"`
	Cluster string `yaml:"cluster"`
}

// tellShell writes the tool's files again for the clusters there are now. A
// file that cannot be written stops no sign-in: it is tried again with the
// next one, and at the next unlock.
func (d *daemon) tellShell() {
	if d.home == "" || d.shell == "" {
		return
	}
	d.shellMu.Lock()
	defer d.shellMu.Unlock()
	d.tellKvo()
}

// tellKvo writes a context for each cluster, under the cluster's own name.
func (d *daemon) tellKvo() {
	type context struct {
		Proxy proxyAt `yaml:"proxy"`
	}
	contexts := map[string]context{}
	var names []string
	for _, c := range d.all() {
		s, _ := c.get()
		contexts[s.Name] = context{proxyAt{d.shell, s.Name}}
		names = append(names, s.Name)
	}
	dir := filepath.Join(d.home, ".kevaso")
	if writeYAML(filepath.Join(dir, "config.d", shellFile), map[string]any{"contexts": contexts}, len(names) == 0) != nil {
		return
	}
	// kvo takes no context for the current one by itself. The person's choice
	// (kvo ctx) stays for as long as that cluster is there.
	file := filepath.Join(dir, "config.yaml")
	config := map[string]any{}
	raw, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, os.ErrNotExist) || yaml.Unmarshal(raw, &config) != nil {
		return
	}
	now, _ := config["current-context"].(string)
	own, _ := config["contexts"].(map[string]any) // of a kvo login in the shell
	want := ""
	if len(names) == 1 {
		want = names[0]
	}
	if _, there := own[now]; there || slices.Contains(names, now) || now == want {
		return
	}
	if config == nil {
		config = map[string]any{} // an empty file
	}
	config["current-context"] = want
	_ = writeYAML(file, config, false)
}

// writeYAML replaces file, for this user only, or removes it.
func writeYAML(file string, v any, remove bool) error {
	if remove {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	raw, err := yaml.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	return writeFile(file, append([]byte("# Written by credential-vault.\n"), raw...))
}
