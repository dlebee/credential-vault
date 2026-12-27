//go:build fakes

package internet

import (
	"encoding/base64"
	"fmt"
	"net/http"
)

type aksCluster struct {
	name, rg, sub, location, version string
}

func aksClusters() []aksCluster {
	return []aksCluster{
		{AKSProd, AKSProdRG, SubA, AKSProdLocation, AKSProdVersion},
		{AKSStaging, AKSStagingRG, SubB, AKSStagingLocation, AKSStagingVersion},
	}
}

func (c aksCluster) id() string {
	return fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.ContainerService/managedClusters/%s",
		c.sub, c.rg, c.name)
}

func (n *Internet) armHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /tenants", n.wrap(ServiceARM, n.armTenants))
	mux.Handle("GET /subscriptions", n.wrap(ServiceARM, n.armSubscriptions))
	mux.Handle("GET /subscriptions/{sub}", n.wrap(ServiceARM, n.armSubscription))
	mux.Handle("GET /subscriptions/{sub}/providers/Microsoft.ContainerService/managedClusters", n.wrap(ServiceARM, n.armClusters))
	mux.Handle("POST /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ContainerService/managedClusters/{name}/listClusterUserCredential", n.wrap(ServiceARM, n.armCredential))
	return mux
}

func (n *Internet) armTenants(w http.ResponseWriter, r *http.Request) {
	if !n.allow(w, r, ServiceARM, n.cfg.armToken()) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"value": []map[string]string{{
			"id":             "/tenants/" + EntraTenantID,
			"tenantId":       EntraTenantID,
			"displayName":    EntraTenantName,
			"tenantCategory": "Home",
		}},
	})
}

func (n *Internet) armSubscriptions(w http.ResponseWriter, r *http.Request) {
	if !n.allow(w, r, ServiceARM, n.cfg.armToken()) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"value": []map[string]string{
			subDoc(SubA, SubAName),
			subDoc(SubB, SubBName),
		},
	})
}

func (n *Internet) armSubscription(w http.ResponseWriter, r *http.Request) {
	if !n.allow(w, r, ServiceARM, n.cfg.armToken()) {
		return
	}
	switch r.PathValue("sub") {
	case SubA:
		writeJSON(w, http.StatusOK, subDoc(SubA, SubAName))
	case SubB:
		writeJSON(w, http.StatusOK, subDoc(SubB, SubBName))
	default:
		armNotFound(w, "subscription not found")
	}
}

func subDoc(id, name string) map[string]string {
	return map[string]string{
		"id":             "/subscriptions/" + id,
		"subscriptionId": id,
		"displayName":    name,
		"state":          "Enabled",
		"tenantId":       EntraTenantID,
	}
}

func (n *Internet) armClusters(w http.ResponseWriter, r *http.Request) {
	if !n.allow(w, r, ServiceARM, n.cfg.armToken()) {
		return
	}
	sub := r.PathValue("sub")
	if sub != SubA && sub != SubB {
		armNotFound(w, "subscription not found")
		return
	}
	var value []map[string]any
	for _, c := range aksClusters() {
		if c.sub == sub {
			value = append(value, clusterDoc(c))
		}
	}
	if value == nil {
		value = []map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func clusterDoc(c aksCluster) map[string]any {
	return map[string]any{
		"id":       c.id(),
		"name":     c.name,
		"type":     "Microsoft.ContainerService/managedClusters",
		"location": c.location,
		"properties": map[string]any{
			"provisioningState":        "Succeeded",
			"kubernetesVersion":        c.version,
			"currentKubernetesVersion": c.version,
			"fqdn":                     AKSHost,
			"powerState":               map[string]string{"code": "Running"},
		},
	}
}

func (n *Internet) armCredential(w http.ResponseWriter, r *http.Request) {
	if !n.allow(w, r, ServiceARM, n.cfg.armToken()) {
		return
	}
	drain(r)
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	var found bool
	for _, c := range aksClusters() {
		if c.sub == sub && c.rg == rg && c.name == name {
			found = true
			break
		}
	}
	if !found {
		armNotFound(w, "managed cluster not found")
		return
	}
	ca := n.caPEM
	if len(n.cfg.AKSCA) > 0 {
		ca = n.cfg.AKSCA
	}
	yaml := kubeconfigYAML(name, AKSHost, n.cfg.aksToken(), ca)
	writeJSON(w, http.StatusOK, map[string]any{
		"kubeconfigs": []map[string]string{{
			"name":  "clusterUser",
			"value": base64.StdEncoding.EncodeToString([]byte(yaml)),
		}},
	})
}
