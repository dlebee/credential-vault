package main

import (
	"encoding/base64"
	"fmt"
	"sort"
	"strings"
)

type exportParams struct {
	Vault   string `json:"vault"`
	Address string `json:"address"`
	CA      string `json:"ca"`
	Cert    string `json:"cert"`
	Key     string `json:"key"`
}

func renderExport(p exportParams, clusters []clusterMeta) string {
	var b strings.Builder
	b.WriteString("apiVersion: v1\nkind: Config\nclusters:\n")
	names := make([]string, 0, len(clusters))
	for _, c := range clusters {
		names = append(names, c.Name)
	}
	sort.Strings(names)
	byName := map[string]clusterMeta{}
	for _, c := range clusters {
		byName[c.Name] = c
	}
	for _, name := range names {
		ctx := p.Vault + "/" + name
		server := strings.TrimRight(p.Address, "/") + "/" + name
		b.WriteString("- name: " + yamlQuote(ctx) + "\n")
		b.WriteString("  cluster:\n")
		b.WriteString("    server: " + yamlQuote(server) + "\n")
		if p.CA != "" {
			b.WriteString("    certificate-authority: " + yamlQuote(p.CA) + "\n")
		}
	}
	b.WriteString("contexts:\n")
	for _, name := range names {
		ctx := p.Vault + "/" + name
		b.WriteString("- name: " + yamlQuote(ctx) + "\n")
		b.WriteString("  context:\n")
		b.WriteString("    cluster: " + yamlQuote(ctx) + "\n")
		b.WriteString("    user: " + yamlQuote(ctx) + "\n")
	}
	b.WriteString("users:\n")
	for _, name := range names {
		ctx := p.Vault + "/" + name
		b.WriteString("- name: " + yamlQuote(ctx) + "\n")
		b.WriteString("  user:\n")
		if p.Cert != "" {
			b.WriteString("    client-certificate: " + yamlQuote(p.Cert) + "\n")
		}
		if p.Key != "" {
			b.WriteString("    client-key: " + yamlQuote(p.Key) + "\n")
		}
	}
	if len(names) > 0 {
		b.WriteString("current-context: " + yamlQuote(p.Vault+"/"+names[0]) + "\n")
	} else {
		b.WriteString("current-context: \"\"\n")
	}
	_ = byName
	return b.String()
}

func mergeExports(files map[string][]byte) []byte {
	type item struct {
		vault string
		raw   string
	}
	var parts []item
	for vault, raw := range files {
		parts = append(parts, item{vault: vault, raw: string(raw)})
	}
	sort.Slice(parts, func(i, j int) bool { return parts[i].vault < parts[j].vault })

	var clusters, contexts, users []string
	current := ""
	for _, p := range parts {
		c, ctx, u, cur := splitExportSections(p.raw)
		clusters = append(clusters, c...)
		contexts = append(contexts, ctx...)
		users = append(users, u...)
		if current == "" {
			current = cur
		}
	}
	var b strings.Builder
	b.WriteString("apiVersion: v1\nkind: Config\nclusters:\n")
	for _, line := range clusters {
		b.WriteString(line)
		if !strings.HasSuffix(line, "\n") {
			b.WriteByte('\n')
		}
	}
	b.WriteString("contexts:\n")
	for _, line := range contexts {
		b.WriteString(line)
		if !strings.HasSuffix(line, "\n") {
			b.WriteByte('\n')
		}
	}
	b.WriteString("users:\n")
	for _, line := range users {
		b.WriteString(line)
		if !strings.HasSuffix(line, "\n") {
			b.WriteByte('\n')
		}
	}
	if current != "" {
		b.WriteString("current-context: " + current + "\n")
	}
	return []byte(b.String())
}

func splitExportSections(raw string) (clusters, contexts, users []string, current string) {
	section := ""
	var buf []string
	flush := func() {
		if len(buf) == 0 {
			return
		}
		block := strings.Join(buf, "\n")
		if !strings.HasSuffix(block, "\n") {
			block += "\n"
		}
		switch section {
		case "clusters":
			clusters = append(clusters, block)
		case "contexts":
			contexts = append(contexts, block)
		case "users":
			users = append(users, block)
		}
		buf = nil
	}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "clusters:" {
			flush()
			section = "clusters"
			continue
		}
		if trim == "contexts:" {
			flush()
			section = "contexts"
			continue
		}
		if trim == "users:" {
			flush()
			section = "users"
			continue
		}
		if strings.HasPrefix(trim, "current-context:") {
			flush()
			section = ""
			current = strings.TrimSpace(strings.TrimPrefix(trim, "current-context:"))
			continue
		}
		if section == "" {
			continue
		}
		if strings.HasPrefix(trim, "- ") && len(buf) > 0 {
			flush()
		}
		if trim == "" {
			continue
		}
		buf = append(buf, line)
	}
	flush()
	return clusters, contexts, users, current
}

func encodeExport(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func exportName(vault string) string {
	return fmt.Sprintf("kube/%s.config", vault)
}
