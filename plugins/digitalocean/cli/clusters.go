package main

import (
	"context"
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
}

var doksID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func (cfg *config) clusterList(ctx context.Context) (clusterList, error) {
	out := clusterList{Clusters: []clusterItem{}}
	_, signedIn, err := cfg.account(ctx)
	if err != nil {
		return out, err
	}
	if !signedIn {
		return out, nil
	}
	out.SignedIn = true
	res, err := cfg.runDoctl(ctx, nil, "kubernetes", "cluster", "list", "-o", "json")
	if err != nil {
		return out, err
	}
	if res.ExitCode != 0 {
		return out, errors.New("doctl kubernetes cluster list failed")
	}
	var rows []struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Region  string `json:"region"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(res.Stdout, &rows); err != nil {
		return out, fmt.Errorf("doctl kubernetes cluster list: %w", err)
	}
	for _, c := range rows {
		if !doksID.MatchString(c.ID) {
			continue
		}
		out.Clusters = append(out.Clusters, clusterItem{ID: c.ID, Name: c.Name, Location: c.Region, Version: c.Version})
	}
	sort.Slice(out.Clusters, func(i, j int) bool { return out.Clusters[i].Name < out.Clusters[j].Name })
	return out, nil
}

// kubeconfig returns one DOKS cluster's kubeconfig. id is the cluster UUID.
func (cfg *config) kubeconfig(ctx context.Context, id string) (map[string]string, error) {
	if !doksID.MatchString(id) {
		return nil, errors.New("invalid cluster id")
	}
	res, err := cfg.runDoctl(ctx, nil, "kubernetes", "cluster", "kubeconfig", "show", id)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 || len(res.Stdout) == 0 {
		return nil, errors.New("doctl kubernetes cluster kubeconfig show failed")
	}
	return map[string]string{"kubeconfig": string(res.Stdout)}, nil
}
