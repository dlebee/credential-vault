//go:build fakes

package internet

import (
	"encoding/json"
	"net/http"
	"strings"
)

func (n *Internet) aksHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /api", n.wrap(ServiceAKS, n.aksAPI))
	mux.Handle("GET /api/v1/namespaces", n.wrap(ServiceAKS, n.aksNamespaces))
	mux.Handle("GET /api/v1/namespaces/{ns}/pods", n.wrap(ServiceAKS, n.aksPods))
	return mux
}

func (n *Internet) aksAPI(w http.ResponseWriter, r *http.Request) {
	if !n.allow(w, r, ServiceAKS, n.cfg.aksToken()) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"kind":     "APIVersions",
		"versions": []string{"v1"},
		"serverAddressByClientCIDRs": []map[string]string{{
			"clientCIDR":    "0.0.0.0/0",
			"serverAddress": AKSHost + ":443",
		}},
	})
}

func (n *Internet) aksNamespaces(w http.ResponseWriter, r *http.Request) {
	if !n.allow(w, r, ServiceAKS, n.cfg.aksToken()) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"kind":       "NamespaceList",
		"apiVersion": "v1",
		"metadata":   map[string]string{"resourceVersion": "1"},
		"items": []map[string]any{
			{"metadata": map[string]string{"name": AKSNamespace, "resourceVersion": "1"}},
			{"metadata": map[string]string{"name": "kube-system", "resourceVersion": "1"}},
		},
	})
}

func (n *Internet) aksPods(w http.ResponseWriter, r *http.Request) {
	if !n.allow(w, r, ServiceAKS, n.cfg.aksToken()) {
		return
	}
	ns := r.PathValue("ns")
	var items []any
	switch ns {
	case AKSNamespace:
		items = []any{podObject(ns, AKSPodName)}
	case "kube-system":
		items = []any{}
	default:
		writeJSON(w, http.StatusNotFound, map[string]any{
			"kind":       "Status",
			"apiVersion": "v1",
			"status":     "Failure",
			"message":    "namespace " + ns + " not found",
			"reason":     "NotFound",
			"code":       http.StatusNotFound,
		})
		return
	}
	if watchRequested(r) {
		n.aksWatch(w, r, items)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"kind":       "PodList",
		"apiVersion": "v1",
		"metadata":   map[string]string{"resourceVersion": "1"},
		"items":      items,
	})
}

func (n *Internet) aksWatch(w http.ResponseWriter, r *http.Request, items []any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	// One event when the namespace has pods. Headers are flushed either way
	// so the client can start reading, then the stream is cut or held open.
	if len(items) > 0 {
		if err := enc.Encode(map[string]any{"type": "ADDED", "object": items[0]}); err != nil {
			return
		}
	}
	if err := http.NewResponseController(w).Flush(); err != nil {
		return
	}
	if n.cut(ServiceAKS) {
		closeConn(w, r)
		return
	}
	<-r.Context().Done()
}

func watchRequested(r *http.Request) bool {
	switch strings.ToLower(r.URL.Query().Get("watch")) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func podObject(ns, name string) map[string]any {
	return map[string]any{
		"kind":       "Pod",
		"apiVersion": "v1",
		"metadata": map[string]string{
			"name":            name,
			"namespace":       ns,
			"resourceVersion": "1",
		},
		"spec": map[string]any{
			"containers": []map[string]string{{
				"name":  "app",
				"image": "lab",
			}},
		},
		"status": map[string]string{"phase": "Running"},
	}
}
