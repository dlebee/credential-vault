package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
)

// The Kubernetes integration (cv/kubernetes). Kubernetes's daemon asks
// for these through the supervisor; the answer never leaves the vault.
const (
	callClusterList = "cv/kubernetes/v1/cluster-list"
	callKubeconfig  = "cv/kubernetes/v1/kubeconfig"
)

type clusterItem struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Group    string `json:"group,omitempty"`
	Location string `json:"location,omitempty"`
	Version  string `json:"version,omitempty"`
}

type clusterList struct {
	SignedIn bool          `json:"signedIn"`
	Clusters []clusterItem `json:"clusters"`
	// Note says why the list is empty, for Kubernetes's picker.
	Note string `json:"note,omitempty"`
}

var lkeID = regexp.MustCompile(`^[0-9]{1,12}$`)

func (cfg *config) clusterList(ctx context.Context) (clusterList, error) {
	out := clusterList{Clusters: []clusterItem{}}
	cfg.mu.Lock()
	defer cfg.mu.Unlock()
	if !hasConfig(cfg.StateDir) {
		return out, nil
	}
	if _, err := cfg.accountEmail(ctx); err != nil {
		if isAuthError(err.Error()) {
			return out, nil
		}
		return out, err
	}
	out.SignedIn = true
	// A token without the lke scope has no clusters to list: not an error,
	// Linode is used for other things too.
	if allowed, known := cfg.lkeAllowed(ctx); known && !allowed {
		out.Note = noLKEAccess
		return out, nil
	}
	clusters, err := cfg.listClusters(ctx)
	if err != nil {
		// A token without Kubernetes access lists no clusters: that is an
		// answer, not a failure.
		if isNoLKEAccess(err.Error()) {
			out.Note = noLKEAccess
			return out, nil
		}
		return out, err
	}
	for _, c := range clusters {
		if !lkeID.MatchString(c.ID) {
			continue
		}
		out.Clusters = append(out.Clusters, clusterItem{ID: c.ID, Name: c.Label, Location: c.Region, Version: c.Version})
	}
	sort.Slice(out.Clusters, func(i, j int) bool { return out.Clusters[i].Name < out.Clusters[j].Name })
	return out, nil
}

// kubeconfig returns one LKE cluster's kubeconfig. id is the cluster number.
func (cfg *config) kubeconfig(ctx context.Context, id string) (map[string]string, error) {
	if !lkeID.MatchString(id) {
		return nil, errors.New("invalid cluster id")
	}
	cfg.mu.Lock()
	defer cfg.mu.Unlock()
	res, err := cfg.Runner.Run(ctx, RunRequest{
		Args: []string{"lke", "kubeconfig-view", id, "--json"},
		Env:  cliEnv(cfg.StateDir, cfg.Getenv),
	})
	if err != nil {
		return nil, fmt.Errorf("kubeconfig-view: %w", err)
	}
	if res.ExitCode != 0 {
		if isNoLKEAccess(cliFail(res)) {
			return nil, errors.New(noLKEAccess)
		}
		return nil, fmt.Errorf("kubeconfig-view: %s", cliFail(res))
	}
	var rows []struct {
		Kubeconfig string `json:"kubeconfig"`
	}
	if err := json.Unmarshal(res.Stdout, &rows); err != nil {
		var one struct {
			Kubeconfig string `json:"kubeconfig"`
		}
		if err2 := json.Unmarshal(res.Stdout, &one); err2 != nil {
			return nil, fmt.Errorf("kubeconfig-view: %w", err)
		}
		rows = append(rows, one)
	}
	if len(rows) == 0 || rows[0].Kubeconfig == "" {
		return nil, errors.New("kubeconfig-view returned no kubeconfig")
	}
	raw, err := base64.StdEncoding.DecodeString(rows[0].Kubeconfig)
	if err != nil {
		raw = []byte(rows[0].Kubeconfig)
	}
	return map[string]string{"kubeconfig": string(raw)}, nil
}
