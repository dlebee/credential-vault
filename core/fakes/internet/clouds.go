//go:build fakes

package internet

import (
	"encoding/base64"
	"net/http"
	"time"
)

func (n *Internet) digitalOceanHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /v2/account", n.wrap(ServiceDigitalOcean, n.doAccount))
	mux.Handle("GET /v2/kubernetes/clusters", n.wrap(ServiceDigitalOcean, n.doClusters))
	mux.Handle("GET /v2/kubernetes/clusters/{id}/kubeconfig", n.wrap(ServiceDigitalOcean, n.doKubeconfig))
	return mux
}

func (n *Internet) doAccount(w http.ResponseWriter, r *http.Request) {
	if !n.allow(w, r, ServiceDigitalOcean, n.cfg.doToken()) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"account": map[string]any{
			"droplet_limit":     25,
			"floating_ip_limit": 5,
			"reserved_ip_limit": 5,
			"email":             DOAccountEmail,
			"uuid":              "00000000-0000-0000-0000-0000000000d0",
			"email_verified":    true,
			"status":            "active",
			"status_message":    "",
			"team": map[string]string{
				"uuid": "00000000-0000-0000-0000-0000000000d1",
				"name": "Lab",
			},
		},
	})
}

func (n *Internet) doClusters(w http.ResponseWriter, r *http.Request) {
	if !n.allow(w, r, ServiceDigitalOcean, n.cfg.doToken()) {
		return
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).Format(time.RFC3339)
	writeJSON(w, http.StatusOK, map[string]any{
		"kubernetes_clusters": []map[string]any{{
			"id":             DOClusterID,
			"name":           DOClusterName,
			"region":         DORegion,
			"version":        DOVersion,
			"cluster_subnet": "10.244.0.0/16",
			"service_subnet": "10.245.0.0/16",
			"ipv4":           "203.0.113.10",
			"endpoint":       "https://" + DOKubeHost,
			"tags":           []string{},
			"vpc_uuid":       "vpc-lab",
			"status":         map[string]string{"state": "running"},
			"created_at":     now,
			"updated_at":     now,
			"node_pools": []map[string]any{{
				"id":    "pool-lab",
				"name":  "pool",
				"size":  "s-1vcpu-2gb",
				"count": 1,
			}},
		}},
		"meta": map[string]int{"total": 1},
	})
}

func (n *Internet) doKubeconfig(w http.ResponseWriter, r *http.Request) {
	if !n.allow(w, r, ServiceDigitalOcean, n.cfg.doToken()) {
		return
	}
	if r.PathValue("id") != DOClusterID {
		writeJSON(w, http.StatusNotFound, map[string]string{
			"id":      "not_found",
			"message": "cluster not found",
		})
		return
	}
	body := kubeconfigYAML(DOClusterName, DOKubeHost, DefaultDOKubeToken, n.caPEM)
	w.Header().Set("Content-Type", "application/yaml")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

func (n *Internet) linodeHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /v4/account", n.wrap(ServiceLinode, n.linodeAccount))
	mux.Handle("GET /v4/profile", n.wrap(ServiceLinode, n.linodeProfile))
	mux.Handle("GET /v4/lke/clusters", n.wrap(ServiceLinode, n.linodeClusters))
	mux.Handle("GET /v4/lke/clusters/{id}/kubeconfig", n.wrap(ServiceLinode, n.linodeKubeconfig))
	return mux
}

func (n *Internet) linodeAccount(w http.ResponseWriter, r *http.Request) {
	if !n.allow(w, r, ServiceLinode, n.cfg.linodeToken()) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"email":              LinodeAccountEmail,
		"first_name":         "Lab",
		"last_name":          "User",
		"company":            "Lab",
		"address_1":          "1 Lab St",
		"address_2":          "",
		"city":               "Lab",
		"state":              "PA",
		"zip":                "00000",
		"country":            "US",
		"phone":              "000",
		"balance":            0,
		"balance_uninvoiced": 0,
		"active_since":       "2020-01-01T00:00:00",
		"capabilities":       []string{},
		"euuid":              "euuid-lab",
	})
}

// linodeProfile answers GET /v4/profile with the token's scopes in
// X-OAuth-Scopes, as api.linode.com does: "*" for a full-access token, no
// lke scope when LinodeNoLKE is on.
func (n *Internet) linodeProfile(w http.ResponseWriter, r *http.Request) {
	if !n.allow(w, r, ServiceLinode, n.cfg.linodeToken()) {
		return
	}
	scopes := "*"
	if n.cfg.LinodeNoLKE || n.noLKE.Load() {
		scopes = "account:read_write images:read_write ips:read_write linodes:read_write"
	}
	w.Header().Set("X-OAuth-Scopes", scopes)
	writeJSON(w, http.StatusOK, map[string]any{"username": "lab", "email": LinodeAccountEmail})
}

// linodeLKE checks the token for an LKE endpoint, including its scope.
func (n *Internet) linodeLKE(w http.ResponseWriter, r *http.Request) bool {
	if !n.allow(w, r, ServiceLinode, n.cfg.linodeToken()) {
		return false
	}
	if n.cfg.LinodeNoLKE || n.noLKE.Load() {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"errors": []map[string]string{{"reason": "Your OAuth token is not authorized to use this endpoint."}},
		})
		return false
	}
	return true
}

func (n *Internet) linodeClusters(w http.ResponseWriter, r *http.Request) {
	if !n.linodeLKE(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"data": []map[string]any{{
			"id":          101,
			"label":       LinodeClusterName,
			"region":      LinodeRegion,
			"k8s_version": LinodeVersion,
			"status":      "ready",
			"created":     "2020-01-01T00:00:00",
			"updated":     "2020-01-01T00:00:00",
			"tags":        []string{},
		}},
		"page":    1,
		"pages":   1,
		"results": 1,
	})
}

func (n *Internet) linodeKubeconfig(w http.ResponseWriter, r *http.Request) {
	if !n.linodeLKE(w, r) {
		return
	}
	if r.PathValue("id") != LinodeClusterID {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"errors": []map[string]string{{"reason": "Not found"}},
		})
		return
	}
	yaml := kubeconfigYAML(LinodeClusterName, LinodeKubeHost, DefaultLinodeKubeToken, n.caPEM)
	writeJSON(w, http.StatusOK, map[string]string{
		"kubeconfig": base64.StdEncoding.EncodeToString([]byte(yaml)),
	})
}
