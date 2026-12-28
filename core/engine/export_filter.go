package engine

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/dlebee/credential-vault/core/channels"
	"github.com/dlebee/credential-vault/spec/manifest"
)

// Export formats the engine recognises by plugin id. Official Kubernetes
// and Git exports are filtered before they are written. Other plugins
// write their files unchanged.
const (
	formatKubeconfig = "kubeconfig"
	formatGitConfig  = "gitconfig"
)

func exportFormat(plugin string) string {
	switch plugin {
	case "kubernetes":
		return formatKubeconfig
	case "git":
		return formatGitConfig
	default:
		return ""
	}
}

// filterExport refuses a Kubernetes or Git export that could make a
// user's tools run a program, or send kubectl anywhere but this plugin's
// channel. Other plugins pass through. name is the
// expanded export path. The body is not rewritten: a refused file is
// not written at all.
func (e *Engine) filterExport(vault, plugin string, m *manifest.Manifest, name string, body []byte) error {
	switch exportFormat(plugin) {
	case formatKubeconfig:
		return e.filterKubeconfig(vault, plugin, m, name, body)
	case formatGitConfig:
		return e.filterGitConfig(name, body)
	default:
		return nil
	}
}

// The keys a kubeconfig export may hold, at each level. They are the keys
// the Kubernetes plugin writes and no others: kubectl gives meaning to many
// more (proxy-url, tokenFile, insecure-skip-tls-verify, extensions), and a
// key that is not listed here refuses the file.
var (
	kubeTopKeys     = []string{"apiVersion", "kind", "clusters", "contexts", "users", "current-context"}
	kubeClusterItem = []string{"name", "cluster"}
	kubeClusterKeys = []string{"server", "certificate-authority"}
	kubeContextItem = []string{"name", "context"}
	kubeContextKeys = []string{"cluster", "user"}
	kubeUserItem    = []string{"name", "user"}
	kubeUserKeys    = []string{"client-certificate", "client-key"}
)

// onlyKeys refuses a mapping that has a key not in allowed. Keys match
// exactly: kubectl reads keys without regard to case, so another spelling
// of an allowed key is refused too.
func onlyKeys(m map[string]any, where string, allowed []string) error {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if !slices.Contains(allowed, key) {
			return fmt.Errorf("%s.%s is refused: a kubeconfig export may not set it", where, key)
		}
	}
	return nil
}

// kubeEntries walks one of the lists clusters, contexts and users: each
// item has a name and one mapping (inner), and nothing else.
func kubeEntries(root map[string]any, list, inner string, item []string, each func(i int, where string, m map[string]any) error) error {
	raw, ok := root[list]
	if !ok {
		return nil
	}
	entries, err := asList(raw, list)
	if err != nil {
		return err
	}
	for i, it := range entries {
		at := fmt.Sprintf("%s[%d]", list, i)
		entry, err := asMap(it, at)
		if err != nil {
			return err
		}
		if err := onlyKeys(entry, at, item); err != nil {
			return err
		}
		where := at + "." + inner
		m, err := asMap(entry[inner], where)
		if err != nil {
			return err
		}
		if err := each(i, where, m); err != nil {
			return err
		}
	}
	return nil
}

// filterKubeconfig checks a kubeconfig before it is written: a vault's own
// file, or the shared one, which lists every vault's clusters.
func (e *Engine) filterKubeconfig(vault, plugin string, m *manifest.Manifest, name string, body []byte) error {
	if isSharedExport(m, name) {
		vault = ""
	}
	_, err := e.checkKubeconfig(vault, plugin, body)
	return err
}

// checkKubeconfig checks a kubeconfig and returns what is in it. With a
// vault it is that vault's own file: it names only that vault's channel and
// certificates, and calls everything <vault>/<name>.
func (e *Engine) checkKubeconfig(vault, plugin string, body []byte) (map[string]any, error) {
	var doc any
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("kubeconfig is not valid YAML: %w", err)
	}
	root, ok := doc.(map[string]any)
	if !ok {
		converted, err := asMap(doc, "kubeconfig")
		if err != nil {
			return nil, fmt.Errorf("kubeconfig is not a mapping")
		}
		root = converted
	}
	if err := refuseCommandTree(root, "kubeconfig"); err != nil {
		return nil, err
	}
	if err := onlyKeys(root, "kubeconfig", kubeTopKeys); err != nil {
		return nil, err
	}
	ports, err := e.pluginTCPPorts(plugin, vault)
	if err != nil {
		return nil, err
	}
	err = kubeEntries(root, "clusters", "cluster", kubeClusterItem, func(i int, where string, cluster map[string]any) error {
		if err := refuseCommandKeys(cluster, where); err != nil {
			return err
		}
		if err := onlyKeys(cluster, where, kubeClusterKeys); err != nil {
			return err
		}
		server, _ := cluster["server"].(string)
		if err := checkClusterServer(server, ports); err != nil {
			return fmt.Errorf("clusters[%d]: %w", i, err)
		}
		if err := e.checkCertPath(cluster, "certificate-authority", plugin, vault, channels.CAFile); err != nil {
			return fmt.Errorf("clusters[%d]: %w", i, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = kubeEntries(root, "contexts", "context", kubeContextItem, func(_ int, where string, context map[string]any) error {
		return onlyKeys(context, where, kubeContextKeys)
	})
	if err != nil {
		return nil, err
	}
	err = kubeEntries(root, "users", "user", kubeUserItem, func(i int, where string, user map[string]any) error {
		if _, ok := user["exec"]; ok {
			return fmt.Errorf("users[%d].user.exec is refused", i)
		}
		if _, ok := user["auth-provider"]; ok {
			return fmt.Errorf("users[%d].user.auth-provider is refused", i)
		}
		if err := refuseCommandKeys(user, where); err != nil {
			return err
		}
		if err := onlyKeys(user, where, kubeUserKeys); err != nil {
			return err
		}
		for key, file := range map[string]string{"client-certificate": channels.CertFile, "client-key": channels.KeyFile} {
			if err := e.checkCertPath(user, key, plugin, vault, file); err != nil {
				return fmt.Errorf("users[%d]: %w", i, err)
			}
		}
		return nil
	})
	if err == nil && vault != "" {
		err = checkKubeNames(root, vault)
	}
	if err != nil {
		return nil, err
	}
	return root, nil
}

// isSharedExport reports whether name is one of the manifest's shared
// exports. Every other name is some vault's own file.
func isSharedExport(m *manifest.Manifest, name string) bool {
	return m == nil || slices.Contains(m.Exports, name)
}

func refuseCommandKeys(m map[string]any, where string) error {
	if m == nil {
		return nil
	}
	for key := range m {
		lower := strings.ToLower(key)
		switch lower {
		case "exec", "auth-provider", "command", "cmd":
			return fmt.Errorf("%s.%s is refused", where, key)
		}
	}
	return nil
}

func refuseCommandTree(v any, where string) error {
	if v == nil {
		return nil
	}
	if m, err := asMap(v, where); err == nil {
		if err := refuseCommandKeys(m, where); err != nil {
			return err
		}
		for key, val := range m {
			if err := refuseCommandTree(val, where+"."+key); err != nil {
				return err
			}
		}
		return nil
	}
	if list, ok := v.([]any); ok {
		for i, item := range list {
			if err := refuseCommandTree(item, fmt.Sprintf("%s[%d]", where, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkClusterServer(server string, ports map[string]struct{}) error {
	if strings.TrimSpace(server) == "" {
		return fmt.Errorf("cluster server is empty")
	}
	u, err := url.Parse(server)
	if err != nil {
		return fmt.Errorf("cluster server %q: %w", server, err)
	}
	host := u.Hostname()
	if host != "127.0.0.1" {
		return fmt.Errorf("cluster server %q is not this plugin's channel on 127.0.0.1", server)
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	if _, ok := ports[port]; !ok {
		return fmt.Errorf("cluster server %q is not this plugin's channel on 127.0.0.1", server)
	}
	return nil
}

// checkCertPath accepts only a file the app made for one of this plugin's
// channels: <root>/channels/<vault>/<plugin>/<channel>/<file>. vault is
// the one vault allowed, or "" for any.
func (e *Engine) checkCertPath(m map[string]any, key, plugin, vault, file string) error {
	if m == nil {
		return nil
	}
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil
	}
	path, ok := raw.(string)
	if !ok {
		return fmt.Errorf("%s is not a path", key)
	}
	refused := fmt.Errorf("%s %q is not a certificate of this plugin's channel", key, path)
	if !filepath.IsAbs(path) || filepath.ToSlash(filepath.Clean(path)) != filepath.ToSlash(path) {
		return refused
	}
	rel, err := filepath.Rel(filepath.Join(e.root, "channels"), filepath.Clean(path))
	if err != nil {
		return refused
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if len(parts) != 4 || parts[0] == ".." || parts[0] == "." || parts[2] == ".." || parts[1] != plugin || parts[3] != file {
		return refused
	}
	if vault != "" && parts[0] != vault {
		return refused
	}
	return nil
}

// pluginTCPPorts collects the TCP ports this plugin currently holds in
// vault, or in every vault when vault is "": the shared kube/config lists
// every vault's clusters.
func (e *Engine) pluginTCPPorts(plugin, vault string) (map[string]struct{}, error) {
	ports := map[string]struct{}{}
	base := filepath.Join(e.root, "channels")
	vaults, err := os.ReadDir(base)
	if err != nil {
		if os.IsNotExist(err) {
			return ports, nil
		}
		return nil, fmt.Errorf("channel ports: %w", err)
	}
	for _, v := range vaults {
		if !v.IsDir() || (vault != "" && v.Name() != vault) {
			continue
		}
		pluginDir := filepath.Join(base, v.Name(), plugin)
		chans, err := os.ReadDir(pluginDir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("channel ports: %w", err)
		}
		for _, ch := range chans {
			if !ch.IsDir() {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(pluginDir, ch.Name(), "port"))
			if err != nil {
				continue
			}
			port := strings.TrimSpace(string(raw))
			if port == "" {
				continue
			}
			if _, err := strconv.Atoi(port); err != nil {
				continue
			}
			ports[port] = struct{}{}
		}
	}
	return ports, nil
}

func asList(v any, where string) ([]any, error) {
	if v == nil {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("%s is not a list", where)
	}
	return list, nil
}

func asMap(v any, where string) (map[string]any, error) {
	if v == nil {
		return map[string]any{}, nil
	}
	if m, ok := v.(map[string]any); ok {
		return m, nil
	}
	// yaml.v3 may decode mappings as map[any]any in some cases.
	if m, ok := v.(map[any]any); ok {
		out := make(map[string]any, len(m))
		for k, val := range m {
			ks, ok := k.(string)
			if !ok {
				return nil, fmt.Errorf("%s has a non-string key", where)
			}
			out[ks] = val
		}
		return out, nil
	}
	return nil, fmt.Errorf("%s is not a mapping", where)
}
