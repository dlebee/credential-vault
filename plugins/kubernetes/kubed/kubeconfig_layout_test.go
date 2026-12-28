package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

// fixtureCA is certificate-authority-data as the cloud tools write it: a
// certificate in PEM, in base64. It is nobody's authority.
const fixtureCA = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUJaVENDQVF1Z0F3SUJBZ0lCQVRBS0JnZ3Foa2pPUFFRREFqQWFNUmd3RmdZRFZRUURFdzkwWlhOMExXTnMKZFhOMFpYSXRZMkV3SGhjTk1qWXdNVEF4TURBd01EQXdXaGNOTkRZd01UQXhNREF3TURBd1dqQWFNUmd3RmdZRApWUVFERXc5MFpYTjBMV05zZFhOMFpYSXRZMkV3V1RBVEJnY3Foa2pPUFFJQkJnZ3Foa2pPUFFNQkJ3TkNBQVNQClV6TTJWQnk2K3FrLzdpaFMyU0NRajlzRnpCNnhEVjNLN1dXcUlGRVFDTHRHSXJQbkthdVhZNVdESFUrZVZsamkKUHZERW9YTWEvVzVNRmpyc04xUlFvMEl3UURBT0JnTlZIUThCQWY4RUJBTUNBZ1F3RHdZRFZSMFRBUUgvQkFVdwpBd0VCL3pBZEJnTlZIUTRFRmdRVUJCTlEwc2dDMXd6SmhqMHV4MkgvSU9RVHJIc3dDZ1lJS29aSXpqMEVBd0lEClNBQXdSUUloQU1JdWRMTzM3RFlPc0JQTUZsUERyUlZVZllDU2NDUWZXWTJYQUFuRll4RjZBaUJWOFdZbkt4K1kKKzI5M1VyTTZGVnNObkQ0anRMWGdRT1NMRXJBQS8zWm5RZz09Ci0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0K"

// cloudKubeconfig is laid out the way a cloud's own tool writes one that
// signs in with a command: list entries start with "- cluster:",
// "- context:" and "- name:".
const cloudKubeconfig = `apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: ` + fixtureCA + `
    server: https://prod-dns-1a2b3c.clusters.example:443
  name: cloud-prod
contexts:
- context:
    cluster: cloud-prod
    user: clusterUser_rg-prod_cloud-prod
  name: cloud-prod
current-context: cloud-prod
kind: Config
preferences: {}
users:
- name: clusterUser_rg-prod_cloud-prod
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      args:
      - get-token
      - --login
      - devicecode
      - --audience
      - api://lab-clusters
      command: cloud-login
      env: null
`

// cloudCertKubeconfig is a cluster with local accounts: the user entry is
// a client certificate, and "- name:" comes before "user:".
const cloudCertKubeconfig = `apiVersion: v1
clusters:
- cluster:
    certificate-authority-data: ` + fixtureCA + `
    server: https://lab-dns-9f8e.clusters.example:443
  name: cloud-lab
contexts:
- context:
    cluster: cloud-lab
    user: clusterUser_rg-lab_cloud-lab
  name: cloud-lab
current-context: cloud-lab
kind: Config
preferences: {}
users:
- name: clusterUser_rg-lab_cloud-lab
  user:
    client-certificate-data: Y2VydA==
    client-key-data: a2V5
    token: abc123
`

func TestParseCloudKubeconfig(t *testing.T) {
	k, err := parseKubeconfig([]byte(cloudKubeconfig))
	if err != nil {
		t.Fatal(err)
	}
	if k.Server != "https://prod-dns-1a2b3c.clusters.example:443" || base64.StdEncoding.EncodeToString(k.CAData) != fixtureCA {
		t.Fatalf("cluster: %+v", k)
	}
	// The command and its arguments are read as written; kubed runs none.
	if k.Exec == nil || k.Exec.Command != "cloud-login" || strings.Join(k.Exec.Args, " ") != "get-token --login devicecode --audience api://lab-clusters" {
		t.Fatalf("exec: %+v", k.Exec)
	}
	host, err := askHostFromServer(k.Server)
	if err != nil || host != "prod-dns-1a2b3c.clusters.example" {
		t.Fatalf("host %q: %v", host, err)
	}

	c, err := parseKubeconfig([]byte(cloudCertKubeconfig))
	if err != nil {
		t.Fatal(err)
	}
	if c.Server == "" || string(c.CertData) != "cert" || string(c.KeyData) != "key" || c.Token != "abc123" {
		t.Fatalf("cert user: %+v", c)
	}
	parts, _, err := parseKubeconfigContexts([]byte(cloudKubeconfig))
	if err != nil || len(parts) != 1 || parts[0].Name != "cloud-prod" {
		t.Fatalf("contexts: %+v %v", parts, err)
	}
}
