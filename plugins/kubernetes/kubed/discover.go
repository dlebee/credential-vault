package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
)

// discovered is one cluster a provider plugin listed. ID is
// "<provider plugin>|<the provider's own id>"; only the provider reads the
// second part.
type discovered struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Group    string `json:"group"`
	Where    string `json:"where"`
	Version  string `json:"version"`
	Region   string `json:"region"`
	Provider string `json:"provider"`
	InVault  bool   `json:"inVault"`
	RG       string `json:"rg,omitempty"`
	Sub      string `json:"sub,omitempty"`
	CloudID  string `json:"cloudId,omitempty"`
}

// source is one provider plugin's state in a discovery.
type source struct {
	Plugin   string `json:"plugin"`
	Title    string `json:"title"`
	SignedIn bool   `json:"signedIn"`
	Error    string `json:"error,omitempty"`
	Note     string `json:"note,omitempty"`
	Count    int    `json:"count"`
}

type discoverResult struct {
	Sources  []source     `json:"sources"`
	Clusters []discovered `json:"clusters"`
	Notes    []string     `json:"notes"`
}

func kubectlVersion(ctx context.Context, run Runner) (string, error) {
	stdout, _, err := run.Run(ctx, "kubectl", []string{"version", "--client", "-o", "json"}, nil, nil)
	if err != nil {
		stdout, _, err = run.Run(ctx, "kubectl", []string{"version", "--client"}, nil, nil)
		if err != nil {
			return "", err
		}
		return parseKubectlVersionText(string(stdout)), nil
	}
	var doc struct {
		ClientVersion struct {
			GitVersion string `json:"gitVersion"`
		} `json:"clientVersion"`
	}
	if err := json.Unmarshal(stdout, &doc); err != nil {
		return parseKubectlVersionText(string(stdout)), nil
	}
	v := strings.TrimPrefix(doc.ClientVersion.GitVersion, "v")
	if v == "" {
		return parseKubectlVersionText(string(stdout)), nil
	}
	return v, nil
}

func parseKubectlVersionText(s string) string {
	s = strings.TrimSpace(s)
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(strings.ToLower(line), "client") {
			fields := strings.Fields(line)
			for _, f := range fields {
				f = strings.TrimPrefix(f, "v")
				if len(f) > 0 && f[0] >= '0' && f[0] <= '9' {
					return f
				}
			}
		}
	}
	return strings.TrimPrefix(s, "v")
}

func kubeloginPresent(run Runner) bool {
	_, err := run.Look("kubelogin")
	return err == nil
}

func kubeconfigNeedsKubelogin(k kubeFile) bool {
	if k.Exec == nil {
		return false
	}
	cmd := strings.ToLower(filepath.Base(k.Exec.Command))
	return cmd == "kubelogin" || strings.Contains(cmd, "kubelogin")
}
