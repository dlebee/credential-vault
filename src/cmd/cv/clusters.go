package main

// The cluster picker: list Kubernetes clusters from every installed,
// signed-in cloud plugin in a vault, add the picked ones to the vault's
// kubeconfig, and remove one context again. Every command runs inside the
// vault with the vault's own sign-ins; nothing here sees a credential.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/src/core/runner"
	"github.com/dlebee/credential-vault/src/core/vault"
)

// cluster is one cluster a cloud plugin can see, and also one pick for
// cluster-add.
type cluster struct {
	Provider      string `json:"provider"`               // azure-cli, digitalocean or linode
	Name          string `json:"name"`                   // cluster name
	ID            string `json:"id,omitempty"`           // DigitalOcean or Linode cluster ID
	Subscription  string `json:"subscription,omitempty"` // Azure subscription ID
	ResourceGroup string `json:"resourceGroup,omitempty"`
	Location      string `json:"location,omitempty"`
	Version       string `json:"version,omitempty"`
}

// clusterGroup is an Azure subscription, or the DigitalOcean or Linode account.
type clusterGroup struct {
	Name     string    `json:"name"`
	ID       string    `json:"id,omitempty"`
	Error    string    `json:"error,omitempty"` // this group couldn't be listed
	Clusters []cluster `json:"clusters"`
}

// clusterSource is one cloud plugin's answer.
type clusterSource struct {
	Provider    string         `json:"provider"`
	SignedIn    bool           `json:"signedIn"`
	NotSignedIn bool           `json:"notSignedIn,omitempty"`
	Error       string         `json:"error,omitempty"`
	Groups      []clusterGroup `json:"groups"`
}

// clusterClouds are the plugins that can list clusters, in display order.
var clusterClouds = []string{"azure-cli", "digitalocean", "linode"}

// subscriptionsAtOnce bounds the parallel `az aks list` calls.
const subscriptionsAtOnce = 6

func providersOf(name string) ([]string, bool) {
	list, _ := vault.List()
	for _, s := range list {
		if s.Name == name {
			return s.Providers, true
		}
	}
	return nil, false
}

func has(list []string, p string) bool {
	for _, x := range list {
		if x == p {
			return true
		}
	}
	return false
}

// runCapture runs a command in the vault and returns its output lines.
func runCapture(v runner.Vault, argv []string, timeout time.Duration) ([]string, int, error) {
	var lines []string
	code, err := v.Run(argv, timeout, func(l string) { lines = append(lines, l) })
	return lines, code, err
}

// parseJSONOut decodes the first JSON value in a command's output. stdout
// and stderr arrive merged, so warnings may come before or after it.
func parseJSONOut(lines []string, v any) error {
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if strings.HasPrefix(t, "[") || strings.HasPrefix(t, "{") || t == "null" {
			return json.NewDecoder(strings.NewReader(strings.Join(lines[i:], "\n"))).Decode(v)
		}
	}
	return errors.New("no JSON in the output")
}

// lastLines is a short error note from a failed command's output.
func lastLines(lines []string, code int) string {
	var keep []string
	for _, l := range lines {
		if l = strings.TrimSpace(l); l != "" {
			keep = append(keep, l)
		}
	}
	if len(keep) > 3 {
		keep = keep[len(keep)-3:]
	}
	msg := strings.Join(keep, " ")
	if len(msg) > 300 {
		msg = msg[:300] + "…"
	}
	if msg == "" {
		msg = fmt.Sprintf("exited with code %d", code)
	}
	return msg
}

func (e *engine) clusterSources(req request) response {
	res := response{ID: req.ID}
	e.mu.Lock()
	v, ok := e.vms[req.Vault]
	e.mu.Unlock()
	if !ok {
		res.Error, res.Kind = errLocked.Error(), "locked"
		return res
	}
	providers, _ := providersOf(req.Vault)
	res.Sources = []clusterSource{}
	n := 0
	for _, p := range clusterClouds {
		if !has(providers, p) || (req.Provider != "" && req.Provider != p) {
			continue
		}
		var src clusterSource
		switch p {
		case "azure-cli":
			src = azureClusters(v)
		case "digitalocean":
			src = doClusters(v)
		case "linode":
			src = linodeClusters(v)
		}
		for _, g := range src.Groups {
			n += len(g.Clusters)
		}
		res.Sources = append(res.Sources, src)
	}
	var names []string
	for _, s := range res.Sources {
		st := "signed in"
		if s.NotSignedIn {
			st = "not signed in"
		} else if s.Error != "" {
			st = "error"
		}
		names = append(names, s.Provider+": "+st)
	}
	record(e.log, "vault.kube", req.Vault, nil, map[string]string{"event": "clusters listed", "sources": strings.Join(names, ", "), "clusters": fmt.Sprint(n)})
	res.OK = true
	return res
}

func azureClusters(v runner.Vault) clusterSource {
	src := clusterSource{Provider: "azure-cli", Groups: []clusterGroup{}}
	lines, code, err := runCapture(v, []string{"az", "account", "list", "--query", "[?state=='Enabled']", "-o", "json"}, time.Minute)
	if err != nil {
		src.Error = err.Error()
		return src
	}
	var subs []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	perr := parseJSONOut(lines, &subs)
	if (code != 0 || len(subs) == 0) && strings.Contains(strings.Join(lines, " "), "az login") {
		src.NotSignedIn = true
		return src
	}
	if code != 0 || perr != nil {
		src.Error = lastLines(lines, code)
		return src
	}
	src.SignedIn = true
	src.Groups = make([]clusterGroup, len(subs))
	sem := make(chan struct{}, subscriptionsAtOnce)
	var wg sync.WaitGroup
	for i, s := range subs {
		src.Groups[i] = clusterGroup{Name: s.Name, ID: s.ID, Clusters: []cluster{}}
		wg.Add(1)
		go func(g *clusterGroup) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			lines, code, err := runCapture(v, []string{"az", "aks", "list", "--subscription", g.ID, "-o", "json"}, 2*time.Minute)
			if err != nil {
				g.Error = err.Error()
				return
			}
			var aks []struct {
				Name           string `json:"name"`
				ResourceGroup  string `json:"resourceGroup"`
				Location       string `json:"location"`
				Version        string `json:"kubernetesVersion"`
				CurrentVersion string `json:"currentKubernetesVersion"`
			}
			if perr := parseJSONOut(lines, &aks); code != 0 || perr != nil {
				g.Error = lastLines(lines, code)
				return
			}
			for _, a := range aks {
				ver := a.CurrentVersion
				if ver == "" {
					ver = a.Version
				}
				g.Clusters = append(g.Clusters, cluster{Provider: "azure-cli", Name: a.Name, Subscription: g.ID,
					ResourceGroup: a.ResourceGroup, Location: a.Location, Version: ver})
			}
		}(&src.Groups[i])
	}
	wg.Wait()
	return src
}

func doClusters(v runner.Vault) clusterSource {
	src := clusterSource{Provider: "digitalocean", Groups: []clusterGroup{}}
	lines, code, err := runCapture(v, []string{"doctl", "kubernetes", "cluster", "list", "-o", "json"}, time.Minute)
	if err != nil {
		src.Error = err.Error()
		return src
	}
	out := strings.ToLower(strings.Join(lines, " "))
	if code != 0 && (strings.Contains(out, "access token") || strings.Contains(out, "auth init") || strings.Contains(out, "unable to authenticate")) {
		src.NotSignedIn = true
		return src
	}
	var list []struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Region  string `json:"region"`
		Version string `json:"version"`
	}
	if perr := parseJSONOut(lines, &list); code != 0 || perr != nil {
		src.Error = lastLines(lines, code)
		return src
	}
	src.SignedIn = true
	g := clusterGroup{Name: "DigitalOcean", Clusters: []cluster{}}
	for _, c := range list {
		g.Clusters = append(g.Clusters, cluster{Provider: "digitalocean", Name: c.Name, ID: c.ID, Location: c.Region, Version: c.Version})
	}
	src.Groups = append(src.Groups, g)
	return src
}

// linodeNotSignedIn tells a missing or rejected Linode token from other
// failures. With no config, linode-cli starts its setup and hits EOF.
func linodeNotSignedIn(out string) bool {
	out = strings.ToLower(out)
	for _, m := range []string{"linode-cli configure", "no default user", "personal access token", "eoferror", "eof when reading",
		"invalid token", "401", "unauthorized", "not configured", "token"} {
		if strings.Contains(out, m) {
			return true
		}
	}
	return false
}

func linodeClusters(v runner.Vault) clusterSource {
	src := clusterSource{Provider: "linode", Groups: []clusterGroup{}}
	lines, code, err := runCapture(v, []string{"linode-cli", "lke", "clusters-list", "--json"}, time.Minute)
	if err != nil {
		src.Error = err.Error()
		return src
	}
	var list []struct {
		ID      json.Number `json:"id"`
		Label   string      `json:"label"`
		Region  string      `json:"region"`
		Version string      `json:"k8s_version"`
	}
	perr := parseJSONOut(lines, &list)
	if code != 0 || perr != nil {
		if linodeNotSignedIn(strings.Join(lines, " ")) {
			src.NotSignedIn = true
		} else {
			src.Error = lastLines(lines, code)
		}
		return src
	}
	src.SignedIn = true
	g := clusterGroup{Name: "Linode", Clusters: []cluster{}}
	for _, c := range list {
		g.Clusters = append(g.Clusters, cluster{Provider: "linode", Name: c.Label, ID: c.ID.String(), Location: c.Region, Version: c.Version})
	}
	src.Groups = append(src.Groups, g)
	return src
}

// linodeAddScript fetches an LKE cluster's kubeconfig inside the vault,
// decodes it and merges it into /root/.kube/config. The kubeconfig (it
// holds the cluster's token) never reaches the output.
const linodeAddScript = `set -eu
umask 077
mkdir -p /root/.kube
f=/root/.kube/.linode-$1.yaml
trap 'rm -f "$f" "$f.b64"' EXIT
linode-cli lke kubeconfig-view "$1" --text --no-headers > "$f.b64"
base64 -d "$f.b64" > "$f"
kubectl config view --kubeconfig "$f" -o name >/dev/null
if [ -f /root/.kube/config ]; then
  KUBECONFIG="/root/.kube/config:$f" kubectl config view --flatten --raw > /root/.kube/config.new
else
  cp "$f" /root/.kube/config.new
fi
mv /root/.kube/config.new /root/.kube/config
sync
echo added
`

func digits(s string) bool {
	if s == "" || len(s) > 20 {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// safeArg keeps a picked value from being read as a flag or holding
// anything a cloud name never does.
func safeArg(s string) bool {
	if s == "" || strings.HasPrefix(s, "-") || len(s) > 256 {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return false
		}
	}
	return true
}

func (e *engine) clusterAdd(req request) response {
	res := response{ID: req.ID}
	e.mu.Lock()
	v, ok := e.vms[req.Vault]
	e.mu.Unlock()
	if !ok {
		res.Error, res.Kind = errLocked.Error(), "locked"
		return res
	}
	providers, _ := providersOf(req.Vault)
	if !has(providers, "kube-context") {
		res.Error, res.Kind = "add Kubernetes to this vault first", "error"
		return res
	}
	if len(req.Clusters) == 0 {
		res.Error, res.Kind = "no clusters picked", "error"
		return res
	}
	added := 0
	// One at a time: every command writes the same kubeconfig.
	for _, c := range req.Clusters {
		var argv []string
		switch c.Provider {
		case "azure-cli":
			if safeArg(c.Subscription) && safeArg(c.ResourceGroup) && safeArg(c.Name) {
				argv = []string{"az", "aks", "get-credentials", "--subscription", c.Subscription, "-g", c.ResourceGroup, "-n", c.Name, "--overwrite-existing"}
			}
		case "digitalocean":
			if safeArg(c.ID) {
				argv = []string{"doctl", "kubernetes", "cluster", "kubeconfig", "save", c.ID}
			}
		case "linode":
			if digits(c.ID) {
				argv = []string{"/bin/sh", "-c", linodeAddScript, "linode-add", c.ID}
			}
		}
		label := c.Name
		if label == "" {
			label = c.ID
		}
		var err error
		switch {
		case argv == nil:
			err = errors.New("not a cluster this vault can add")
		case !has(providers, c.Provider):
			err = fmt.Errorf("the %s plugin isn't in this vault", c.Provider)
		default:
			lines, code, rerr := runCapture(v, argv, 3*time.Minute)
			if rerr == nil && code != 0 {
				rerr = errors.New(lastLines(lines, code))
			}
			err = rerr
			if err == nil && c.Provider == "azure-cli" {
				// Entra ID clusters: sign in with the vault's az login, not a device code.
				runCapture(v, []string{"kubelogin", "convert-kubeconfig", "-l", "azurecli"}, time.Minute)
			}
		}
		d := map[string]string{"event": "cluster added", "provider": c.Provider, "cluster": label}
		if c.Subscription != "" {
			d["subscription"] = c.Subscription
		}
		record(e.log, "vault.kube", req.Vault, err, d)
		if err != nil {
			res.Failed = append(res.Failed, label+": "+err.Error())
		} else {
			added++
		}
	}
	ctxs, err := e.refreshContexts(req.Vault)
	if err != nil {
		res.Error, res.Kind = err.Error(), kindOf(err)
		return res
	}
	res.Contexts, res.Kubeconfig = ctxs, VaultKubeconfigPath(req.Vault)
	res.Pending = e.pendingClusterHosts(req.Vault, v)
	if added == 0 {
		res.Error, res.Kind = "no cluster was added: "+strings.Join(res.Failed, "; "), "error"
		return res
	}
	res.OK = true
	return res
}

// serverHost is a kubeconfig server URL as a network rule (host:port).
func serverHost(server string) string {
	u, err := url.Parse(strings.TrimSpace(server))
	if err != nil || u.Host == "" || u.Scheme != "https" {
		return ""
	}
	h := strings.ToLower(u.Host)
	if u.Port() == "" {
		h += ":443"
	}
	return h
}

func (e *engine) clusterRemove(req request) response {
	res := response{ID: req.ID}
	e.mu.Lock()
	v, ok := e.vms[req.Vault]
	e.mu.Unlock()
	if !ok {
		res.Error, res.Kind = errLocked.Error(), "locked"
		return res
	}
	fail := func(err error) response {
		record(e.log, "vault.kube", req.Vault, err, map[string]string{"event": "cluster removed", "context": req.Context})
		res.Error, res.Kind = err.Error(), "error"
		return res
	}
	// Without --raw, kubectl leaves credentials out of this view.
	lines, code, err := runCapture(v, []string{"kubectl", "config", "view", "-o", "json"}, 30*time.Second)
	if err == nil && code != 0 {
		err = errors.New(lastLines(lines, code))
	}
	if err != nil {
		return fail(err)
	}
	var cfg struct {
		Clusters []struct {
			Name    string `json:"name"`
			Cluster struct {
				Server string `json:"server"`
			} `json:"cluster"`
		} `json:"clusters"`
		Contexts []struct {
			Name    string `json:"name"`
			Context struct {
				Cluster string `json:"cluster"`
				User    string `json:"user"`
			} `json:"context"`
		} `json:"contexts"`
	}
	if err := parseJSONOut(lines, &cfg); err != nil {
		return fail(err)
	}
	var clusterName, userName string
	found := false
	usedC, usedU := map[string]int{}, map[string]int{}
	for _, c := range cfg.Contexts {
		usedC[c.Context.Cluster]++
		usedU[c.Context.User]++
		if c.Name == req.Context {
			found, clusterName, userName = true, c.Context.Cluster, c.Context.User
		}
	}
	if !found || !safeArg(req.Context) {
		return fail(fmt.Errorf("no context %q in this vault", req.Context))
	}
	steps := [][]string{{"kubectl", "config", "delete-context", req.Context}}
	// Keep a cluster or user another context still uses.
	if clusterName != "" && usedC[clusterName] == 1 {
		steps = append(steps, []string{"kubectl", "config", "delete-cluster", clusterName})
	}
	if userName != "" && usedU[userName] == 1 {
		steps = append(steps, []string{"kubectl", "config", "delete-user", userName})
	}
	for _, argv := range steps {
		lines, code, err := runCapture(v, argv, 30*time.Second)
		if err == nil && code != 0 {
			err = errors.New(lastLines(lines, code))
		}
		if err != nil {
			return fail(err)
		}
	}
	d := map[string]string{"event": "cluster removed", "context": req.Context, "cluster": clusterName, "user": userName}
	// Its address leaves the network rules when no other cluster uses it.
	if clusterName != "" && usedC[clusterName] == 1 {
		var gone string
		left := map[string]bool{}
		for _, c := range cfg.Clusters {
			h := serverHost(c.Cluster.Server)
			if c.Name == clusterName {
				gone = h
			} else if h != "" {
				left[h] = true
			}
		}
		if s, ok := statusOf(req.Vault); ok && gone != "" && !left[gone] && has(s.Approved, gone) {
			err := vault.Unapprove(req.Vault, []string{gone})
			if err == nil {
				e.mu.Lock()
				e.reapplyAllow(req.Vault)
				e.mu.Unlock()
				d["address removed"] = gone
			}
			record(e.log, "vault.settings", req.Vault, err, map[string]string{"removed": gone, "why": "its cluster was removed"})
		}
	}
	record(e.log, "vault.kube", req.Vault, nil, d)
	ctxs, err := e.refreshContexts(req.Vault)
	if err != nil {
		res.Error, res.Kind = err.Error(), kindOf(err)
		return res
	}
	res.OK, res.Contexts, res.Kubeconfig = true, ctxs, VaultKubeconfigPath(req.Vault)
	return res
}
