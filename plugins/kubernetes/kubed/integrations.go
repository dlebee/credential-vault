package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

// Calls this plugin accepts (cv/kubernetes). Provider plugins answer them
// through the supervisor; kubeconfigs never leave the vault. A third one,
// v1/kube-credential, is in signin.go.
const (
	callClusterList = "v1/cluster-list"
	callKubeconfig  = "v1/kubeconfig"
)

// provider is a plugin that answers a call, as the supervisor lists it.
type provider struct {
	Plugin string `json:"plugin"`
	Title  string `json:"title"`
}

// integrator reaches other plugins in the vault.
type integrator interface {
	Providers(ctx context.Context, call string) ([]provider, error)
	Call(ctx context.Context, to, call string, params, out any) error
}

// socketIntegrator talks to the supervisor on CV_INTEGRATION_SOCKET. One
// connection per call keeps it simple; calls are rare.
type socketIntegrator struct{ path string }

func (s socketIntegrator) roundTrip(ctx context.Context, req map[string]any, out any) error {
	if s.path == "" {
		return errors.New("no integration socket")
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", s.path)
	if err != nil {
		return err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	} else {
		_ = c.SetDeadline(time.Now().Add(4 * time.Minute))
	}
	req["id"] = 1
	raw, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if _, err := c.Write(append(raw, '\n')); err != nil {
		return err
	}
	br := bufio.NewReaderSize(c, 64<<10)
	line, err := br.ReadBytes('\n')
	if err != nil {
		return err
	}
	var resp struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		return fmt.Errorf("integration answer: %w", err)
	}
	if resp.Error != nil {
		return errors.New(resp.Error.Message)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(resp.Result, out)
}

func (s socketIntegrator) Providers(ctx context.Context, call string) ([]provider, error) {
	var out struct {
		Providers []provider `json:"providers"`
	}
	if err := s.roundTrip(ctx, map[string]any{"call": "providers", "for": call}, &out); err != nil {
		return nil, err
	}
	return out.Providers, nil
}

func (s socketIntegrator) Call(ctx context.Context, to, call string, params, out any) error {
	if params == nil {
		params = map[string]any{}
	}
	return s.roundTrip(ctx, map[string]any{"to": to, "call": call, "params": params}, out)
}

// listAnswer is a provider's cluster-list answer.
type listAnswer struct {
	SignedIn bool `json:"signedIn"`
	Clusters []struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Group    string `json:"group"`
		Location string `json:"location"`
		Version  string `json:"version"`
	} `json:"clusters"`
	Errors []struct {
		Group string `json:"group"`
		Error string `json:"error"`
	} `json:"errors"`
	// Note says why a signed-in provider lists no clusters (for example a
	// token without Kubernetes access).
	Note string `json:"note"`
}

// discover asks every provider of cluster-list, or only from, in parallel.
func discover(ctx context.Context, in integrator, from string, haveID map[string]bool) discoverResult {
	out := discoverResult{Sources: []source{}, Clusters: []discovered{}, Notes: []string{}}
	provs, err := in.Providers(ctx, callClusterList)
	if err != nil {
		out.Notes = append(out.Notes, "Could not ask the other plugins: "+err.Error())
		return out
	}
	if from != "" {
		var keep []provider
		for _, p := range provs {
			if p.Plugin == from {
				keep = append(keep, p)
			}
		}
		provs = keep
	}
	if len(provs) == 0 {
		out.Notes = append(out.Notes, "No plugin in this vault lists clusters. Add your cloud's plugin from the catalog.")
		return out
	}
	var (
		mu sync.Mutex
		wg sync.WaitGroup
	)
	for _, p := range provs {
		wg.Add(1)
		go func(p provider) {
			defer wg.Done()
			src := source{Plugin: p.Plugin, Title: p.Title}
			var ans listAnswer
			err := in.Call(ctx, p.Plugin, callClusterList, nil, &ans)
			var found []discovered
			switch {
			case err != nil:
				src.Error = err.Error()
			case !ans.SignedIn:
			default:
				src.SignedIn = true
				src.Note = ans.Note
				for _, e := range ans.Errors {
					if e.Group != "" {
						src.Error = strings.TrimSpace(src.Error + " " + e.Group + ": " + e.Error)
					}
				}
				for _, c := range ans.Clusters {
					if c.ID == "" || c.Name == "" {
						continue
					}
					group := p.Title
					if c.Group != "" {
						group = p.Title + " · " + c.Group
					}
					id := p.Plugin + "|" + c.ID
					where := group
					if c.Location != "" {
						where = group + " · " + c.Location
					}
					found = append(found, discovered{
						ID:       id,
						Name:     sanitizeClusterName(c.Name),
						Group:    group,
						Where:    where,
						Version:  c.Version,
						Region:   c.Location,
						Provider: p.Plugin,
						InVault:  haveID[id],
						CloudID:  c.ID,
					})
				}
				src.Count = len(found)
			}
			mu.Lock()
			out.Sources = append(out.Sources, src)
			out.Clusters = append(out.Clusters, found...)
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	sort.Slice(out.Sources, func(i, j int) bool { return out.Sources[i].Title < out.Sources[j].Title })
	sort.Slice(out.Clusters, func(i, j int) bool {
		a, b := out.Clusters[i], out.Clusters[j]
		if a.Group != b.Group {
			return a.Group < b.Group
		}
		return a.Name < b.Name
	})
	return out
}

// fetchKubeconfig asks the cluster's provider for its kubeconfig.
func fetchKubeconfig(ctx context.Context, in integrator, d discovered) ([]byte, error) {
	var ans struct {
		Kubeconfig string `json:"kubeconfig"`
	}
	if err := in.Call(ctx, d.Provider, callKubeconfig, map[string]string{"id": d.CloudID}, &ans); err != nil {
		return nil, err
	}
	if strings.TrimSpace(ans.Kubeconfig) == "" {
		return nil, fmt.Errorf("%s returned no kubeconfig for %s", d.Provider, d.Name)
	}
	return []byte(ans.Kubeconfig), nil
}
