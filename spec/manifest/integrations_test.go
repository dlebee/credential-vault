package manifest

import (
	"strings"
	"testing"
)

const integrationBase = `manifest: 1
id: %ID%
name: Test
version: "0.1.0"
protocol: cv.plugin.v1
author: Test
repository: %REPO%
daemons:
  cli: {}
%INTEG%
assets:
  plugin.wasm: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  cli-linux-arm64: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
`

func integrationDoc(id, repo, integ string) []byte {
	r := strings.NewReplacer("%ID%", id, "%REPO%", repo, "%INTEG%", integ)
	return []byte(r.Replace(integrationBase))
}

func TestIntegrationsParse(t *testing.T) {
	kube, err := Parse(integrationDoc("kubernetes", "github.com/dlebee/credential-vault", `integrations:
  accepts:
    - v1/cluster-list
    - v1/kubeconfig`))
	if err != nil {
		t.Fatal(err)
	}
	if kube.Namespace() != "cv/kubernetes" || len(kube.Integrations.Accepts) != 2 {
		t.Fatalf("kubernetes %q %+v", kube.Namespace(), kube.Integrations)
	}
	az, err := Parse(integrationDoc("azure-cli", "github.com/dlebee/credential-vault", `integrations:
  provides:
    kubernetes:
      name: cv/kubernetes
      calls:
        - v1/cluster-list
        - v1/kubeconfig`))
	if err != nil {
		t.Fatal(err)
	}
	p := az.Integrations.Provides["kubernetes"]
	if p.Name != "cv/kubernetes" || len(p.Calls) != 2 || FullCall(p.Name, p.Calls[0]) != "cv/kubernetes/v1/cluster-list" {
		t.Fatalf("provides %+v", p)
	}
	third, err := Parse(integrationDoc("rancher", "github.com/Acme/cv-plugins", ""))
	if err != nil {
		t.Fatal(err)
	}
	if third.Namespace() != "acme/rancher" {
		t.Fatalf("third-party namespace %q", third.Namespace())
	}
}

func TestIntegrationsRefused(t *testing.T) {
	cases := map[string]string{
		"bad accept":       "integrations:\n  accepts:\n    - cluster-list",
		"dup accept":       "integrations:\n  accepts:\n    - v1/a\n    - v1/a",
		"unknown key":      "integrations:\n  offers:\n    - v1/a",
		"name mismatch":    "integrations:\n  provides:\n    kubernetes:\n      name: cv/linode\n      calls:\n        - v1/a",
		"no calls":         "integrations:\n  provides:\n    kubernetes:\n      name: cv/kubernetes\n      calls: []",
		"self":             "integrations:\n  provides:\n    azure-cli:\n      name: cv/azure-cli\n      calls:\n        - v1/a",
		"bad call":         "integrations:\n  provides:\n    kubernetes:\n      name: cv/kubernetes\n      calls:\n        - V1/A",
		"extra field":      "integrations:\n  provides:\n    kubernetes:\n      name: cv/kubernetes\n      daemon: cli\n      calls:\n        - v1/a",
		"accepts not list": "integrations:\n  accepts: v1/a",
	}
	for name, integ := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(integrationDoc("azure-cli", "github.com/dlebee/credential-vault", integ)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
