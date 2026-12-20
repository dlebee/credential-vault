package engine

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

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
// user's tools run a program. Other plugins pass through. name is the
// expanded export path. The body is not rewritten: a refused file is
// not written at all.
func (e *Engine) filterExport(vault, plugin string, m *manifest.Manifest, name string, body []byte) error {
	switch exportFormat(plugin) {
	case formatKubeconfig:
		return e.filterKubeconfig(vault, plugin, m, body)
	case formatGitConfig:
		return e.filterGitConfig(name, body)
	default:
		return nil
	}
}

func (e *Engine) filterKubeconfig(vault, plugin string, m *manifest.Manifest, body []byte) error {
	var doc any
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return fmt.Errorf("kubeconfig is not valid YAML: %w", err)
	}
	root, ok := doc.(map[string]any)
	if !ok {
		converted, err := asMap(doc, "kubeconfig")
		if err != nil {
			return fmt.Errorf("kubeconfig is not a mapping")
		}
		root = converted
	}
	if err := refuseCommandTree(root, "kubeconfig"); err != nil {
		return err
	}
	ports, err := e.pluginTCPPorts(plugin)
	if err != nil {
		return err
	}
	if clusters, ok := root["clusters"]; ok {
		list, err := asList(clusters, "clusters")
		if err != nil {
			return err
		}
		for i, item := range list {
			entry, err := asMap(item, fmt.Sprintf("clusters[%d]", i))
			if err != nil {
				return err
			}
			cluster, err := asMap(entry["cluster"], fmt.Sprintf("clusters[%d].cluster", i))
			if err != nil {
				return err
			}
			if err := refuseCommandKeys(cluster, fmt.Sprintf("clusters[%d].cluster", i)); err != nil {
				return err
			}
			server, _ := cluster["server"].(string)
			if err := checkClusterServer(server, ports); err != nil {
				return fmt.Errorf("clusters[%d]: %w", i, err)
			}
			if err := e.checkCertPath(cluster, "certificate-authority"); err != nil {
				return fmt.Errorf("clusters[%d]: %w", i, err)
			}
		}
	}
	if users, ok := root["users"]; ok {
		list, err := asList(users, "users")
		if err != nil {
			return err
		}
		for i, item := range list {
			entry, err := asMap(item, fmt.Sprintf("users[%d]", i))
			if err != nil {
				return err
			}
			user, err := asMap(entry["user"], fmt.Sprintf("users[%d].user", i))
			if err != nil {
				return err
			}
			if _, ok := user["exec"]; ok {
				return fmt.Errorf("users[%d].user.exec is refused", i)
			}
			if _, ok := user["auth-provider"]; ok {
				return fmt.Errorf("users[%d].user.auth-provider is refused", i)
			}
			if err := refuseCommandKeys(user, fmt.Sprintf("users[%d].user", i)); err != nil {
				return err
			}
			for _, key := range []string{"client-certificate", "client-key", "tokenFile"} {
				if err := e.checkCertPath(user, key); err != nil {
					return fmt.Errorf("users[%d]: %w", i, err)
				}
			}
		}
	}
	_ = vault
	_ = m
	return nil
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

func (e *Engine) checkCertPath(m map[string]any, key string) error {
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
	path = strings.TrimSpace(path)
	if path == "" {
		return nil
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%s %q is not under the app data root", key, path)
	}
	clean := filepath.Clean(path)
	rel, err := filepath.Rel(e.root, clean)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%s %q is not under the app data root", key, path)
	}
	return nil
}

// pluginTCPPorts collects every TCP port this plugin currently holds.
// Shared kube/config lists every vault's clusters, so the scan covers
// every vault under the data root, not only the vault that exported.
func (e *Engine) pluginTCPPorts(plugin string) (map[string]struct{}, error) {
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
		if !v.IsDir() {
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
