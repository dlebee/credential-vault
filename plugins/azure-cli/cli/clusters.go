package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// The Kubernetes integration (cv/kubernetes). Kubernetes's daemon asks
// for these through the supervisor; the answer never leaves the vault.
const (
	callClusterList = "cv/kubernetes/v1/cluster-list"
	callKubeconfig  = "cv/kubernetes/v1/kubeconfig"
)

// subscriptionsAtOnce bounds the parallel `az aks list` calls.
const subscriptionsAtOnce = 6

// clusterItem is one row of a cluster-list answer.
type clusterItem struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Group    string `json:"group,omitempty"`
	Location string `json:"location,omitempty"`
	Version  string `json:"version,omitempty"`
}

// clusterGroupError is a subscription that could not be listed.
type clusterGroupError struct {
	Group string `json:"group"`
	Error string `json:"error"`
}

type clusterList struct {
	SignedIn bool                `json:"signedIn"`
	Clusters []clusterItem       `json:"clusters"`
	Errors   []clusterGroupError `json:"errors,omitempty"`
}

// azPart is one segment of an Azure cluster id: no colon, never an option.
var azPart = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._()-]{0,89}$`)

func (d *daemon) clusterList(ctx context.Context) (clusterList, error) {
	out := clusterList{Clusters: []clusterItem{}}
	if _, err := d.az.account(ctx); err != nil {
		return out, nil
	}
	out.SignedIn = true
	subs, err := d.az.subscriptions(ctx)
	if err != nil {
		return out, err
	}
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, subscriptionsAtOnce)
	)
	for _, s := range subs {
		if s.State != "enabled" {
			continue
		}
		wg.Add(1)
		go func(s Subscription) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			items, err := d.aksList(ctx, s)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				out.Errors = append(out.Errors, clusterGroupError{Group: s.Name, Error: err.Error()})
				return
			}
			out.Clusters = append(out.Clusters, items...)
		}(s)
	}
	wg.Wait()
	sort.Slice(out.Clusters, func(i, j int) bool {
		a, b := out.Clusters[i], out.Clusters[j]
		if a.Group != b.Group {
			return a.Group < b.Group
		}
		return a.Name < b.Name
	})
	return out, nil
}

func (d *daemon) aksList(ctx context.Context, s Subscription) ([]clusterItem, error) {
	res, err := d.az.runner.Run(ctx, d.az.azBin, []string{"aks", "list", "--subscription", s.ID, "-o", "json"}, d.az.env, nil)
	if err != nil {
		return nil, err
	}
	var rows []struct {
		Name       string `json:"name"`
		Location   string `json:"location"`
		ID         string `json:"id"`
		RG         string `json:"resourceGroup"`
		K8sVersion string `json:"kubernetesVersion"`
		Current    string `json:"currentKubernetesVersion"`
	}
	if err := json.Unmarshal(res.Stdout, &rows); err != nil {
		return nil, fmt.Errorf("az aks list: %w", err)
	}
	items := make([]clusterItem, 0, len(rows))
	for _, c := range rows {
		rg := c.RG
		if rg == "" {
			rg = resourceGroupFromID(c.ID)
		}
		ver := c.Current
		if ver == "" {
			ver = c.K8sVersion
		}
		if !azPart.MatchString(s.ID) || !azPart.MatchString(rg) || !azPart.MatchString(c.Name) {
			continue
		}
		items = append(items, clusterItem{
			ID:       s.ID + ":" + rg + ":" + c.Name,
			Name:     c.Name,
			Group:    s.Name,
			Location: c.Location,
			Version:  ver,
		})
	}
	return items, nil
}

func resourceGroupFromID(id string) string {
	parts := strings.Split(id, "/")
	for i, p := range parts {
		if strings.EqualFold(p, "resourceGroups") && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return ""
}

// kubeconfig fetches one cluster's kubeconfig. id is subscription:rg:name
// as cluster-list returned it.
func (d *daemon) kubeconfig(ctx context.Context, id string) (map[string]string, error) {
	parts := strings.Split(id, ":")
	if len(parts) != 3 || !azPart.MatchString(parts[0]) || !azPart.MatchString(parts[1]) || !azPart.MatchString(parts[2]) {
		return nil, errors.New("invalid cluster id")
	}
	dir, err := os.MkdirTemp(d.cfg.ConfigDir, "aks-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "config")
	args := []string{"aks", "get-credentials", "--subscription", parts[0], "--resource-group", parts[1],
		"--name", parts[2], "--file", path, "--overwrite-existing", "--only-show-errors"}
	if _, err := d.az.runner.Run(ctx, d.az.azBin, args, d.az.env, nil); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("az aks get-credentials wrote no kubeconfig: %w", err)
	}
	return map[string]string{"kubeconfig": string(raw)}, nil
}
