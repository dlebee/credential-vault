package kvod

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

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
	if d.Admin {
		d.tellKvoadm()
	} else {
		d.tellKvo()
	}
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
	mine := filepath.Join(dir, "config.d", shellFile)
	var was struct{ Contexts map[string]context }
	if raw, err := os.ReadFile(mine); err == nil {
		_ = yaml.Unmarshal(raw, &was)
	}
	if writeYAML(mine, map[string]any{"contexts": contexts}, len(names) == 0) != nil {
		return
	}
	// kvo takes no context for the current one by itself. The person's choice
	// (kvo ctx) stays for as long as that cluster is there, and a context that
	// was never one of these is not this plugin's to change.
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
	if _, ours := was.Contexts[now]; now != "" && !ours {
		return
	}
	if config == nil {
		config = map[string]any{} // an empty file
	}
	config["current-context"] = want
	_ = writeYAML(file, config, false)
}

// tellKvoadm makes a cluster folder for each cluster, and says in clusters.d
// that this vault holds its administrator's sign-in. kvoadm takes the entry for
// that folder only, and only with that CA.
func (d *daemon) tellKvoadm() {
	type entry struct {
		Dir   string  `yaml:"dir"`
		CA    string  `yaml:"ca"`
		Proxy proxyAt `yaml:"proxy"`
	}
	dir := filepath.Join(d.home, ".kevaso")
	file, folders := filepath.Join(dir, "clusters.d", shellFile), filepath.Join(dir, "clusters")
	var was struct{ Clusters map[string]entry }
	if raw, err := os.ReadFile(file); err == nil {
		_ = yaml.Unmarshal(raw, &was)
	}
	clusters, signedIn := map[string]entry{}, map[string]bool{}
	for _, c := range d.all() {
		s, _ := c.get()
		signedIn[s.Name] = true
		if folder := filepath.Join(folders, s.Name); makeFolder(folder, s) {
			clusters[s.Name] = entry{folder, c.fingerprint(), proxyAt{d.shell, s.Name}}
		}
	}
	if writeYAML(file, map[string]any{"clusters": clusters}, len(clusters) == 0) != nil {
		return
	}
	// Only a sign-out takes a folder away: one that makeFolder just left alone is
	// the person's by now.
	for name := range was.Clusters {
		if !signedIn[name] && nameRE.MatchString(name) {
			dropFolder(filepath.Join(folders, name))
		}
	}
}

// makeFolder writes what kvoadm has to know of a cluster in its folder, and
// leaves the rest of it alone, such as the hosts of a kvoadm host sync. A folder
// of another cluster, or with a credential of its own, is the person's: it
// reports false.
func makeFolder(folder string, s saved) bool {
	file := filepath.Join(folder, "cluster.yaml")
	shared := map[string]any{}
	raw, err := os.ReadFile(file)
	if err == nil {
		err = yaml.Unmarshal(raw, &shared)
		if ca, _ := shared["ca"].(string); err != nil || pemFingerprint(ca) != pemFingerprint(s.CA) {
			return false
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false
	}
	if _, own := localFile(folder); own {
		return false
	}
	server := "https://" + strings.Join(s.Servers, ",https://")
	if shared["cluster"] == s.Name && shared["server"] == server {
		return true
	}
	shared["cluster"], shared["server"], shared["ca"] = s.Name, server, s.CA
	return writeYAML(file, shared, false) == nil
}

// dropFolder takes back what makeFolder made, and what kvoadm wrote beside it.
// Anything else in the folder stays, with the folder.
func dropFolder(folder string) {
	empty, own := localFile(folder)
	if own {
		return
	}
	for _, name := range []string{"cluster.yaml", "kvo-admin.yaml"} {
		_ = os.Remove(filepath.Join(folder, name))
	}
	if empty {
		_ = os.Remove(filepath.Join(folder, "local.yaml"))
	}
	_ = os.Remove(folder)
}

// localFile looks at local.yaml, where kvoadm keeps what is one person's: empty
// is a file that says nothing, own one that names a credential.
func localFile(folder string) (empty, own bool) {
	raw, err := os.ReadFile(filepath.Join(folder, "local.yaml"))
	if errors.Is(err, os.ErrNotExist) {
		return false, false
	}
	local := map[string]any{}
	if err != nil || yaml.Unmarshal(raw, &local) != nil {
		return false, true // not known to be ours
	}
	return len(local) == 0, local["certificate"] != nil || local["key"] != nil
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
