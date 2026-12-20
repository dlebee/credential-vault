package engine

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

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

func (e *Engine) filterGitConfig(name string, body []byte) error {
	shared := !strings.Contains(name, ".gitconfig") && (name == "config" || strings.HasSuffix(name, "/config"))
	entries, err := parseGitConfig(body)
	if err != nil {
		return err
	}
	if shared {
		return filterSharedGitConfig(entries)
	}
	helper := strings.TrimSpace(e.helper)
	for _, ent := range entries {
		if err := allowGitKey(ent, helper); err != nil {
			return err
		}
	}
	return nil
}

func filterSharedGitConfig(entries []gitEntry) error {
	for _, ent := range entries {
		if ent.section != "include" || ent.subsection != "" || ent.key != "path" {
			return fmt.Errorf("git config key %s is refused", ent.fullKey())
		}
		path := unquoteGit(ent.value)
		if path == "" || strings.Contains(path, "/") || strings.Contains(path, "\\") || strings.Contains(path, "..") {
			return fmt.Errorf("shared git include path %q is refused", path)
		}
		if !strings.HasSuffix(path, ".gitconfig") {
			return fmt.Errorf("shared git include path %q is refused", path)
		}
		vault := strings.TrimSuffix(path, ".gitconfig")
		if vault == "" || !isVaultToken(vault) {
			return fmt.Errorf("shared git include path %q is refused", path)
		}
	}
	return nil
}

func isVaultToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

func allowGitKey(ent gitEntry, helper string) error {
	key := ent.fullKey()
	switch {
	case ent.section == "url" && ent.subsection != "" && ent.key == "insteadof":
		return nil
	case ent.section == "http" && ent.key == "proxy":
		return checkHTTPSubsection(ent)
	case ent.section == "http" && ent.key == "extraheader":
		return checkHTTPSubsection(ent)
	case ent.section == "user" && ent.subsection == "" && ent.key == "signingkey":
		return nil
	case ent.section == "gpg" && ent.subsection == "" && ent.key == "format":
		return nil
	case ent.section == "commit" && ent.subsection == "" && ent.key == "gpgsign":
		return nil
	case ent.section == "gpg" && ent.subsection == "ssh" && ent.key == "program":
		got := unquoteGit(ent.value)
		if helper == "" || got != helper {
			return fmt.Errorf("gpg.ssh.program is refused")
		}
		return nil
	default:
		return fmt.Errorf("git config key %s is refused", key)
	}
}

func checkHTTPSubsection(ent gitEntry) error {
	if ent.subsection == "" {
		return nil
	}
	u, err := url.Parse(ent.subsection)
	if err != nil || u.Host == "" {
		// Git plugin writes http "http://127.0.0.1:port/"
		if strings.HasPrefix(ent.subsection, "http://127.0.0.1:") || strings.HasPrefix(ent.subsection, "https://127.0.0.1:") {
			return nil
		}
		return fmt.Errorf("git config key %s is refused", ent.fullKey())
	}
	host, _, err := net.SplitHostPort(u.Host)
	if err != nil {
		host = u.Hostname()
	}
	if host != "127.0.0.1" {
		return fmt.Errorf("git config key %s is refused", ent.fullKey())
	}
	return nil
}

type gitEntry struct {
	section    string
	subsection string
	key        string
	value      string
}

func (e gitEntry) fullKey() string {
	if e.subsection != "" {
		return e.section + "." + e.subsection + "." + e.key
	}
	return e.section + "." + e.key
}

func parseGitConfig(body []byte) ([]gitEntry, error) {
	text := strings.ReplaceAll(string(body), "\r\n", "\n")
	var entries []gitEntry
	section, subsection := "", ""
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		for strings.HasSuffix(strings.TrimRightFunc(line, unicode.IsSpace), "\\") && i+1 < len(lines) {
			line = strings.TrimSuffix(strings.TrimRightFunc(line, unicode.IsSpace), "\\") + lines[i+1]
			i++
		}
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, ";") {
			continue
		}
		if strings.HasPrefix(trim, "[") {
			sec, sub, err := parseGitSection(trim)
			if err != nil {
				return nil, err
			}
			section, subsection = sec, sub
			continue
		}
		if section == "" {
			return nil, fmt.Errorf("git config key outside a section")
		}
		key, val, err := parseGitKey(trim)
		if err != nil {
			return nil, err
		}
		entries = append(entries, gitEntry{section: section, subsection: subsection, key: key, value: val})
	}
	return entries, nil
}

func parseGitSection(line string) (section, subsection string, err error) {
	if !strings.HasSuffix(line, "]") {
		return "", "", fmt.Errorf("git config section %q is malformed", line)
	}
	inner := strings.TrimSpace(line[1 : len(line)-1])
	if inner == "" {
		return "", "", fmt.Errorf("git config section is empty")
	}
	if i := strings.IndexAny(inner, " \t"); i >= 0 {
		section = strings.ToLower(strings.TrimSpace(inner[:i]))
		rest := strings.TrimSpace(inner[i:])
		subsection = unquoteGit(rest)
		return section, subsection, nil
	}
	if i := strings.Index(inner, "."); i >= 0 {
		// [gpg.ssh] is not the form the Git plugin writes; treat as section.subsection.
		return strings.ToLower(inner[:i]), inner[i+1:], nil
	}
	return strings.ToLower(inner), "", nil
}

func parseGitKey(line string) (key, value string, err error) {
	name, rest, ok := strings.Cut(line, "=")
	if !ok {
		key = strings.ToLower(strings.TrimSpace(line))
		if key == "" {
			return "", "", fmt.Errorf("git config key is empty")
		}
		return key, "true", nil
	}
	key = strings.ToLower(strings.TrimSpace(name))
	if key == "" {
		return "", "", fmt.Errorf("git config key is empty")
	}
	return key, strings.TrimSpace(rest), nil
}

func unquoteGit(s string) string {
	s = strings.TrimSpace(s)
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return s
	}
	inner := s[1 : len(s)-1]
	var b strings.Builder
	for i := 0; i < len(inner); i++ {
		if inner[i] != '\\' || i+1 >= len(inner) {
			b.WriteByte(inner[i])
			continue
		}
		i++
		switch inner[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		default:
			b.WriteByte(inner[i])
		}
	}
	return b.String()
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
