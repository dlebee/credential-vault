package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

// fixtureCA is certificate-authority-data as the cloud tools write it: a
// certificate in PEM, in base64. It is nobody's authority.
const fixtureCA = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUJaVENDQVF1Z0F3SUJBZ0lCQVRBS0JnZ3Foa2pPUFFRREFqQWFNUmd3RmdZRFZRUURFdzkwWlhOMExXTnMKZFhOMFpYSXRZMkV3SGhjTk1qWXdNVEF4TURBd01EQXdXaGNOTkRZd01UQXhNREF3TURBd1dqQWFNUmd3RmdZRApWUVFERXc5MFpYTjBMV05zZFhOMFpYSXRZMkV3V1RBVEJnY3Foa2pPUFFJQkJnZ3Foa2pPUFFNQkJ3TkNBQVNQClV6TTJWQnk2K3FrLzdpaFMyU0NRajlzRnpCNnhEVjNLN1dXcUlGRVFDTHRHSXJQbkthdVhZNVdESFUrZVZsamkKUHZERW9YTWEvVzVNRmpyc04xUlFvMEl3UURBT0JnTlZIUThCQWY4RUJBTUNBZ1F3RHdZRFZSMFRBUUgvQkFVdwpBd0VCL3pBZEJnTlZIUTRFRmdRVUJCTlEwc2dDMXd6SmhqMHV4MkgvSU9RVHJIc3dDZ1lJS29aSXpqMEVBd0lEClNBQXdSUUloQU1JdWRMTzM3RFlPc0JQTUZsUERyUlZVZllDU2NDUWZXWTJYQUFuRll4RjZBaUJWOFdZbkt4K1kKKzI5M1VyTTZGVnNObkQ0anRMWGdRT1NMRXJBQS8zWm5RZz09Ci0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0K"

// azKubeconfig is laid out the way az aks get-credentials writes it: list
// entries start with "- cluster:", "- context:" and "- name:".
const azKubeconfig = `apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: ` + fixtureCA + `
    server: https://aks-prod-dns-1a2b3c.hcp.eastus.azmk8s.io:443
  name: aks-prod
contexts:
- context:
    cluster: aks-prod
    user: clusterUser_rg-prod_aks-prod
  name: aks-prod
current-context: aks-prod
kind: Config
preferences: {}
users:
- name: clusterUser_rg-prod_aks-prod
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      args:
      - get-token
      - --login
      - devicecode
      - --server-id
      - 6dae42f8-4368-4678-94ff-3960e28e3630
      command: kubelogin
      env: null
`

// azCertKubeconfig is a local-accounts AKS cluster: the user entry is a
// client certificate, and az writes "- name:" before "user:".
const azCertKubeconfig = `apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: ` + fixtureCA + `
    server: https://aks-lab-dns-9f8e.hcp.westus2.azmk8s.io:443
  name: aks-lab
contexts:
- context:
    cluster: aks-lab
    user: clusterUser_rg-lab_aks-lab
  name: aks-lab
current-context: aks-lab
kind: Config
preferences: {}
users:
- name: clusterUser_rg-lab_aks-lab
  user:
    client-certificate-data: Y2VydA==
    client-key-data: a2V5
    token: abc123
`

func TestParseAzKubeconfig(t *testing.T) {
	k, err := parseKubeconfig([]byte(azKubeconfig))
	if err != nil {
		t.Fatal(err)
	}
	if k.Server != "https://aks-prod-dns-1a2b3c.hcp.eastus.azmk8s.io:443" || base64.StdEncoding.EncodeToString(k.CAData) != fixtureCA {
		t.Fatalf("cluster: %+v", k)
	}
	if k.Exec == nil || k.Exec.Command != "kubelogin" || len(k.Exec.Args) != 5 || !kubeconfigNeedsKubelogin(k) {
		t.Fatalf("exec: %+v", k.Exec)
	}
	// az writes devicecode; in the vault the sign-in is az's own.
	if args, err := kubeloginArgs(k.Exec); err != nil || strings.Join(args, " ") != "get-token --login azurecli --server-id "+aksServerID {
		t.Fatalf("kubelogin arguments: %q %v", args, err)
	}
	host, err := askHostFromServer(k.Server)
	if err != nil || host != "aks-prod-dns-1a2b3c.hcp.eastus.azmk8s.io" {
		t.Fatalf("host %q: %v", host, err)
	}

	c, err := parseKubeconfig([]byte(azCertKubeconfig))
	if err != nil {
		t.Fatal(err)
	}
	if c.Server == "" || string(c.CertData) != "cert" || string(c.KeyData) != "key" || c.Token != "abc123" {
		t.Fatalf("cert user: %+v", c)
	}
	parts, _, err := parseKubeconfigContexts([]byte(azKubeconfig))
	if err != nil || len(parts) != 1 || parts[0].Name != "aks-prod" {
		t.Fatalf("contexts: %+v %v", parts, err)
	}
}
