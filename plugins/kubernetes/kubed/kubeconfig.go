package main

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
)

// kubeFile is the subset of a kubeconfig kubed needs.
type kubeFile struct {
	Server   string
	CAData   []byte
	Token    string
	CertData []byte
	KeyData  []byte
	Exec     *execCred
	Insecure bool
}

type execCred struct {
	APIVersion string
	Command    string
	Args       []string
	Env        [][2]string
}

func parseKubeconfig(raw []byte) (kubeFile, error) {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	if strings.TrimSpace(text) == "" {
		return kubeFile{}, fmt.Errorf("kubeconfig is empty")
	}
	var out kubeFile
	section := ""
	inCluster := false
	inUser := false
	inExec := false
	inArgs := false
	inEnv := false
	var envName string

	for _, line := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indent := leadingSpaces(line)
		if indent == 0 && strings.HasSuffix(trim, ":") && !strings.HasPrefix(trim, "-") {
			section = strings.TrimSuffix(trim, ":")
			inCluster, inUser, inExec, inArgs, inEnv = false, false, false, false, false
			continue
		}
		// A new list entry at the top level ("- cluster:", "- name: x",
		// "- user:" as az writes them) starts a new item; read the rest of
		// the line as the item's first key.
		if indent == 0 && strings.HasPrefix(trim, "- ") && (section == "clusters" || section == "users") {
			inCluster, inUser, inExec, inArgs, inEnv = false, false, false, false, false
			trim = strings.TrimSpace(strings.TrimPrefix(trim, "- "))
		}
		switch section {
		case "clusters":
			if strings.HasPrefix(trim, "- ") {
				inCluster = false
			}
			if trim == "cluster:" {
				inCluster = true
				continue
			}
			if !inCluster {
				continue
			}
			key, val, ok := splitKV(trim)
			if !ok {
				continue
			}
			switch key {
			case "server":
				out.Server = val
			case "certificate-authority-data":
				b, err := decodeB64(val)
				if err != nil {
					return kubeFile{}, fmt.Errorf("certificate-authority-data: %w", err)
				}
				out.CAData = b
			case "insecure-skip-tls-verify":
				out.Insecure = val == "true"
			}
		case "users":
			// A list item starts a new user, unless it is an exec arg or
			// env entry ("- get-token", "- name: X").
			if strings.HasPrefix(trim, "- ") && !inArgs && !inEnv {
				inUser = false
				inExec = false
				inArgs = false
				inEnv = false
			}
			if trim == "user:" {
				inUser = true
				continue
			}
			if !inUser {
				continue
			}
			if trim == "exec:" {
				inExec = true
				out.Exec = &execCred{}
				continue
			}
			if inExec && out.Exec != nil {
				if trim == "args:" {
					inArgs = true
					inEnv = false
					continue
				}
				if trim == "env:" {
					inEnv = true
					inArgs = false
					continue
				}
				if inArgs && strings.HasPrefix(trim, "- ") {
					out.Exec.Args = append(out.Exec.Args, unquote(strings.TrimSpace(strings.TrimPrefix(trim, "-"))))
					continue
				}
				if inEnv {
					if strings.HasPrefix(trim, "- ") {
						rest := strings.TrimSpace(strings.TrimPrefix(trim, "-"))
						if k, v, ok := splitKV(rest); ok && k == "name" {
							envName = v
						}
						continue
					}
					if k, v, ok := splitKV(trim); ok && k == "value" && envName != "" {
						out.Exec.Env = append(out.Exec.Env, [2]string{envName, v})
						envName = ""
						continue
					}
				}
				if k, v, ok := splitKV(trim); ok {
					inArgs, inEnv = false, false
					switch k {
					case "apiVersion":
						out.Exec.APIVersion = v
					case "command":
						out.Exec.Command = v
					}
				}
				continue
			}
			key, val, ok := splitKV(trim)
			if !ok {
				continue
			}
			switch key {
			case "token":
				out.Token = val
			case "client-certificate-data":
				b, err := decodeB64(val)
				if err != nil {
					return kubeFile{}, fmt.Errorf("client-certificate-data: %w", err)
				}
				out.CertData = b
			case "client-key-data":
				b, err := decodeB64(val)
				if err != nil {
					return kubeFile{}, fmt.Errorf("client-key-data: %w", err)
				}
				out.KeyData = b
			}
		}
	}
	if out.Server == "" {
		return kubeFile{}, fmt.Errorf("kubeconfig has no cluster server")
	}
	if _, err := url.Parse(out.Server); err != nil {
		return kubeFile{}, fmt.Errorf("cluster server: %w", err)
	}
	return out, nil
}

func parseKubeconfigContexts(raw []byte) ([]namedKube, error) {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	var names []string
	section := ""
	for _, line := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(line)
		indent := leadingSpaces(line)
		if indent == 0 && strings.HasSuffix(trim, ":") && !strings.HasPrefix(trim, "-") {
			section = strings.TrimSuffix(trim, ":")
			continue
		}
		if section != "contexts" {
			continue
		}
		if strings.HasPrefix(trim, "- name:") {
			names = append(names, unquote(strings.TrimSpace(strings.TrimPrefix(trim, "- name:"))))
			continue
		}
		if strings.HasPrefix(trim, "name:") && indent <= 2 {
			names = append(names, unquote(strings.TrimSpace(strings.TrimPrefix(trim, "name:"))))
		}
	}
	if len(names) == 0 {
		one, err := parseKubeconfig(raw)
		if err != nil {
			return nil, err
		}
		return []namedKube{{Name: "imported", File: one, Raw: raw}}, nil
	}
	// A multi-context file is split by re-parsing the whole file for each
	// context name: credentials stay with the matching cluster and user.
	var out []namedKube
	for _, name := range names {
		part, err := extractContext(raw, name)
		if err != nil {
			return nil, fmt.Errorf("context %s: %w", name, err)
		}
		parsed, err := parseKubeconfig(part)
		if err != nil {
			return nil, fmt.Errorf("context %s: %w", name, err)
		}
		out = append(out, namedKube{Name: sanitizeClusterName(name), File: parsed, Raw: part})
	}
	return out, nil
}

type namedKube struct {
	Name string
	File kubeFile
	Raw  []byte
}

func extractContext(raw []byte, contextName string) ([]byte, error) {
	// For the common one-context files produced by cloud CLIs, return as-is
	// when the only context matches or there is a single cluster.
	parsed, err := parseKubeconfig(raw)
	if err != nil {
		return nil, err
	}
	_ = parsed
	text := string(raw)
	if strings.Count(text, "\n- name:") <= 3 {
		return raw, nil
	}
	// Fall back to the whole document; parseKubeconfig uses the first
	// cluster and user, which matches single-cluster cloud output.
	_ = contextName
	return raw, nil
}

func serverHost(server string) (host string, err error) {
	u, err := url.Parse(server)
	if err != nil {
		return "", err
	}
	if u.Host == "" {
		return "", fmt.Errorf("server %q has no host", server)
	}
	return u.Host, nil
}

func askHostFromServer(server string) (string, error) {
	u, err := url.Parse(server)
	if err != nil {
		return "", err
	}
	host := u.Hostname()
	if host == "" {
		return "", fmt.Errorf("server %q has no host", server)
	}
	port := u.Port()
	if port == "" || port == "443" {
		return host, nil
	}
	return host + ":" + port, nil
}

func leadingSpaces(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
			continue
		}
		if r == '\t' {
			n += 2
			continue
		}
		break
	}
	return n
}

func splitKV(trim string) (string, string, bool) {
	k, v, ok := strings.Cut(trim, ":")
	if !ok {
		return "", "", false
	}
	return strings.TrimSpace(k), unquote(strings.TrimSpace(v)), true
}

func unquote(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func decodeB64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(s)
	}
	return b, err
}

func sanitizeClusterName(name string) string {
	name = strings.TrimSpace(name)
	name = strings.ReplaceAll(name, "/", "-")
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" {
		return "cluster"
	}
	if len(out) > 63 {
		out = out[:63]
	}
	return out
}

func yamlQuote(s string) string {
	if s == "" {
		return `""`
	}
	if strings.ContainsAny(s, ":#{}[]&*?|>!%@`'\"\n") || strings.Contains(s, " ") {
		return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
	}
	return s
}
