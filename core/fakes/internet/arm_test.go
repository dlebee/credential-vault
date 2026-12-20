//go:build fakes

package internet

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestARMSubscriptionsAndClusters(t *testing.T) {
	t.Parallel()
	n := start(t)
	c := n.Client()
	auth := DefaultEntraToken

	code, _, body := doReq(t, c, http.MethodGet, "https://management.azure.com/subscriptions?api-version=2022-12-01", auth, "", nil)
	if code != http.StatusOK {
		t.Fatalf("subscriptions status %d body %s", code, body)
	}
	var subs struct {
		Value []struct {
			SubscriptionID string `json:"subscriptionId"`
			DisplayName    string `json:"displayName"`
			State          string `json:"state"`
			TenantID       string `json:"tenantId"`
		} `json:"value"`
	}
	if err := json.Unmarshal(body, &subs); err != nil {
		t.Fatal(err)
	}
	if len(subs.Value) != 2 || subs.Value[0].SubscriptionID != SubA || subs.Value[0].DisplayName != SubAName || subs.Value[0].State != "Enabled" || subs.Value[0].TenantID != EntraTenantID || subs.Value[1].SubscriptionID != SubB || subs.Value[1].DisplayName != SubBName {
		t.Fatalf("subs %+v", subs.Value)
	}

	code, _, body = doReq(t, c, http.MethodGet, "https://management.azure.com/tenants?api-version=2022-12-01", auth, "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), EntraTenantName) {
		t.Fatalf("tenants status %d body %s", code, body)
	}

	tests := []struct {
		name    string
		sub     string
		cluster string
		version string
	}{
		{"sub a", SubA, AKSProd, AKSProdVersion},
		{"sub b", SubB, AKSStaging, AKSStagingVersion},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, body := doReq(t, c, http.MethodGet, "https://management.azure.com/subscriptions/"+tt.sub+"/providers/Microsoft.ContainerService/managedClusters?api-version=2024-01-01", auth, "", nil)
			if code != http.StatusOK {
				t.Fatalf("status %d body %s", code, body)
			}
			var list struct {
				Value []struct {
					Name       string `json:"name"`
					Location   string `json:"location"`
					Properties struct {
						Version string `json:"kubernetesVersion"`
						FQDN    string `json:"fqdn"`
					} `json:"properties"`
				} `json:"value"`
			}
			if err := json.Unmarshal(body, &list); err != nil {
				t.Fatal(err)
			}
			if len(list.Value) != 1 || list.Value[0].Name != tt.cluster || list.Value[0].Location != AKSProdLocation || list.Value[0].Properties.Version != tt.version || list.Value[0].Properties.FQDN != AKSHost {
				t.Fatalf("clusters %+v", list.Value)
			}
		})
	}

	code, _, body = doReq(t, c, http.MethodGet, "https://management.azure.com/subscriptions?api-version=2022-12-01", "wrong", "", nil)
	if code != http.StatusUnauthorized || !strings.Contains(string(body), "AuthenticationFailed") {
		t.Fatalf("wrong token status %d body %s", code, body)
	}
	if err := n.SetRejectTokens(ServiceARM, true); err != nil {
		t.Fatal(err)
	}
	code, _, _ = doReq(t, c, http.MethodGet, "https://management.azure.com/subscriptions", auth, "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("reject status %d", code)
	}
}

func TestARMCredentialKubeconfig(t *testing.T) {
	t.Parallel()
	n := start(t)
	c := n.Client()
	tests := []struct {
		name, sub, rg, cluster string
		want                   int
	}{
		{"prod", SubA, AKSProdRG, AKSProd, http.StatusOK},
		{"staging", SubB, AKSStagingRG, AKSStaging, http.StatusOK},
		{"wrong group", SubA, "nope", AKSProd, http.StatusNotFound},
		{"wrong sub", SubB, AKSProdRG, AKSProd, http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rawURL := "https://management.azure.com/subscriptions/" + tt.sub + "/resourceGroups/" + tt.rg + "/providers/Microsoft.ContainerService/managedClusters/" + tt.cluster + "/listClusterUserCredential?api-version=2024-01-01"
			code, _, body := doReq(t, c, http.MethodPost, rawURL, DefaultEntraToken, "{}", map[string]string{"Content-Type": "application/json"})
			if code != tt.want {
				t.Fatalf("status %d body %s", code, body)
			}
			if tt.want != http.StatusOK {
				return
			}
			yaml := decodeKubeconfig(t, body)
			if !strings.Contains(yaml, "server: https://"+AKSHost) || !strings.Contains(yaml, "token: "+DefaultAKSToken) {
				t.Fatalf("kubeconfig %s", yaml)
			}
			if tt.cluster == AKSProd {
				dialWithKubeconfigCA(t, n, yaml)
			}
		})
	}
}

func TestARMSeparateToken(t *testing.T) {
	t.Parallel()
	n := startCfg(t, Config{EntraToken: "entra-custom", ARMToken: "arm-custom"})
	c := n.Client()
	code, _, _ := doReq(t, c, http.MethodGet, "https://management.azure.com/subscriptions/sub-a", "entra-custom", "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("entra token on ARM: %d", code)
	}
	code, _, body := doReq(t, c, http.MethodGet, "https://management.azure.com/subscriptions/sub-a", "arm-custom", "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), SubAName) {
		t.Fatalf("arm token status %d body %s", code, body)
	}
	code, _, _ = doReq(t, c, http.MethodGet, "https://management.azure.com/subscriptions/missing", "arm-custom", "", nil)
	if code != http.StatusNotFound {
		t.Fatalf("missing sub status %d", code)
	}
}

func decodeKubeconfig(t *testing.T, body []byte) string {
	t.Helper()
	var resp struct {
		Kubeconfigs []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"kubeconfigs"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Kubeconfigs) != 1 || resp.Kubeconfigs[0].Name != "clusterUser" {
		t.Fatalf("kubeconfigs %+v", resp.Kubeconfigs)
	}
	raw, err := base64.StdEncoding.DecodeString(resp.Kubeconfigs[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func dialWithKubeconfigCA(t *testing.T, n *Internet, yaml string) {
	t.Helper()
	const key = "certificate-authority-data: "
	i := strings.Index(yaml, key)
	if i < 0 {
		t.Fatalf("no CA in %s", yaml)
	}
	rest := yaml[i+len(key):]
	b64 := strings.TrimSpace(strings.SplitN(rest, "\n", 2)[0])
	pemBytes, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("kubeconfig CA was not added")
	}
	tr := &http.Transport{
		Proxy:       func(*http.Request) (*url.URL, error) { return nil, nil },
		DialContext: n.DialContext,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		},
	}
	client := &http.Client{Transport: tr}
	code, _, body := doReq(t, client, http.MethodGet, "https://"+AKSHost+"/api", DefaultAKSToken, "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), `"v1"`) {
		t.Fatalf("aks via kubeconfig CA: %d %s", code, body)
	}
}
