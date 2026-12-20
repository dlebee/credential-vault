//go:build fakes

package internet

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
)

func TestDigitalOcean(t *testing.T) {
	t.Parallel()
	n := start(t)
	c := n.Client()
	code, _, body := doReq(t, c, http.MethodGet, "https://api.digitalocean.com/v2/account", DefaultDigitalOceanToken, "", nil)
	if code != http.StatusOK {
		t.Fatalf("account status %d body %s", code, body)
	}
	var acct struct {
		Account struct {
			Email  string `json:"email"`
			Status string `json:"status"`
		} `json:"account"`
	}
	if err := json.Unmarshal(body, &acct); err != nil {
		t.Fatal(err)
	}
	if acct.Account.Email != DOAccountEmail || acct.Account.Status != "active" {
		t.Fatalf("account %+v", acct.Account)
	}

	code, _, body = doReq(t, c, http.MethodGet, "https://api.digitalocean.com/v2/kubernetes/clusters", DefaultDigitalOceanToken, "", nil)
	if code != http.StatusOK {
		t.Fatalf("clusters status %d body %s", code, body)
	}
	var clusters struct {
		KubernetesClusters []struct {
			ID      string `json:"id"`
			Name    string `json:"name"`
			Region  string `json:"region"`
			Version string `json:"version"`
			Status  struct {
				State string `json:"state"`
			} `json:"status"`
			Endpoint string `json:"endpoint"`
		} `json:"kubernetes_clusters"`
	}
	if err := json.Unmarshal(body, &clusters); err != nil {
		t.Fatal(err)
	}
	if len(clusters.KubernetesClusters) != 1 {
		t.Fatalf("clusters %+v", clusters.KubernetesClusters)
	}
	got := clusters.KubernetesClusters[0]
	if got.ID != DOClusterID || got.Name != DOClusterName || got.Region != DORegion || got.Version != DOVersion || got.Status.State != "running" || got.Endpoint != "https://"+DOKubeHost {
		t.Fatalf("cluster %+v", got)
	}

	code, hdr, body := doReq(t, c, http.MethodGet, "https://api.digitalocean.com/v2/kubernetes/clusters/"+DOClusterID+"/kubeconfig", DefaultDigitalOceanToken, "", nil)
	if code != http.StatusOK || !strings.Contains(hdr.Get("Content-Type"), "yaml") {
		t.Fatalf("kubeconfig status %d type %s body %s", code, hdr.Get("Content-Type"), body)
	}
	yaml := string(body)
	if !strings.Contains(yaml, "server: https://"+DOKubeHost) || !strings.Contains(yaml, "token: "+DefaultDOKubeToken) {
		t.Fatalf("kubeconfig %s", yaml)
	}
	_, err := n.DialContext(context.Background(), "tcp", DOKubeHost+":443")
	if !errors.Is(err, ErrUnknownHost) {
		t.Fatalf("doks api dial: %v", err)
	}

	code, _, body = doReq(t, c, http.MethodGet, "https://api.digitalocean.com/v2/kubernetes/clusters/missing/kubeconfig", DefaultDigitalOceanToken, "", nil)
	if code != http.StatusNotFound {
		t.Fatalf("missing cluster status %d body %s", code, body)
	}
	code, _, body = doReq(t, c, http.MethodGet, "https://api.digitalocean.com/v2/account", "wrong", "", nil)
	if code != http.StatusUnauthorized || !strings.Contains(string(body), "Unable to authenticate you") {
		t.Fatalf("wrong token status %d body %s", code, body)
	}
	if err := n.SetRejectTokens(ServiceDigitalOcean, true); err != nil {
		t.Fatal(err)
	}
	code, _, _ = doReq(t, c, http.MethodGet, "https://api.digitalocean.com/v2/account", DefaultDigitalOceanToken, "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("reject status %d", code)
	}
}

func TestLinode(t *testing.T) {
	t.Parallel()
	n := start(t)
	c := n.Client()
	code, _, body := doReq(t, c, http.MethodGet, "https://api.linode.com/v4/account", DefaultLinodeToken, "", nil)
	if code != http.StatusOK {
		t.Fatalf("account status %d body %s", code, body)
	}
	var acct struct {
		Email string `json:"email"`
	}
	if err := json.Unmarshal(body, &acct); err != nil {
		t.Fatal(err)
	}
	if acct.Email != LinodeAccountEmail {
		t.Fatalf("account %+v", acct)
	}

	code, _, body = doReq(t, c, http.MethodGet, "https://api.linode.com/v4/lke/clusters", DefaultLinodeToken, "", nil)
	if code != http.StatusOK {
		t.Fatalf("clusters status %d body %s", code, body)
	}
	var clusters struct {
		Data []struct {
			ID         int    `json:"id"`
			Label      string `json:"label"`
			Region     string `json:"region"`
			K8sVersion string `json:"k8s_version"`
			Status     string `json:"status"`
		} `json:"data"`
		Results int `json:"results"`
	}
	if err := json.Unmarshal(body, &clusters); err != nil {
		t.Fatal(err)
	}
	if clusters.Results != 1 || len(clusters.Data) != 1 || clusters.Data[0].Label != LinodeClusterName || clusters.Data[0].Region != LinodeRegion || clusters.Data[0].K8sVersion != LinodeVersion || clusters.Data[0].Status != "ready" || clusters.Data[0].ID != 101 {
		t.Fatalf("clusters %+v", clusters)
	}

	code, _, body = doReq(t, c, http.MethodGet, "https://api.linode.com/v4/lke/clusters/"+LinodeClusterID+"/kubeconfig", DefaultLinodeToken, "", nil)
	if code != http.StatusOK {
		t.Fatalf("kubeconfig status %d body %s", code, body)
	}
	var kc struct {
		Kubeconfig string `json:"kubeconfig"`
	}
	if err := json.Unmarshal(body, &kc); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(kc.Kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	yaml := string(raw)
	if !strings.Contains(yaml, "server: https://"+LinodeKubeHost) || !strings.Contains(yaml, "token: "+DefaultLinodeKubeToken) || !strings.Contains(yaml, "name: "+LinodeClusterName) {
		t.Fatalf("kubeconfig %s", yaml)
	}
	_, err = n.DialContext(context.Background(), "tcp", LinodeKubeHost+":443")
	if !errors.Is(err, ErrUnknownHost) {
		t.Fatalf("lke api dial: %v", err)
	}

	code, _, body = doReq(t, c, http.MethodGet, "https://api.linode.com/v4/lke/clusters/999/kubeconfig", DefaultLinodeToken, "", nil)
	if code != http.StatusNotFound {
		t.Fatalf("missing status %d body %s", code, body)
	}
	code, _, body = doReq(t, c, http.MethodGet, "https://api.linode.com/v4/account", "", "", nil)
	if code != http.StatusUnauthorized || !strings.Contains(string(body), "Invalid Token") {
		t.Fatalf("no token status %d body %s", code, body)
	}
	if err := n.SetRejectTokens(ServiceLinode, true); err != nil {
		t.Fatal(err)
	}
	code, _, _ = doReq(t, c, http.MethodGet, "https://api.linode.com/v4/account", DefaultLinodeToken, "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("reject status %d", code)
	}
}
