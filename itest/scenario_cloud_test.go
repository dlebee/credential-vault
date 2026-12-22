//go:build fakes

package itest

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/core/wasmhost"
	"github.com/dlebee/credential-vault/spec/protocol"
)

func TestScenarioAzureCLI(t *testing.T) {
	h := NewHarness(t)
	h.CreateAndUnlock()
	h.InstallPlugin("prod", "azure-cli", h.Dist("azure-cli"), nil)

	view := h.View("prod", "azure-cli")
	if !strings.Contains(string(view), "Not signed in to Azure") {
		t.Fatalf("signed-out view %s", view)
	}
	view = h.Click("prod", "azure-cli", "azure-sign-in")
	h.WaitUntil(func() bool {
		v, err := h.Engine.PluginView(context.Background(), "prod", "azure-cli")
		if err != nil {
			return false
		}
		view = v
		if strings.Contains(string(v), inetfake.EntraUserCode) {
			_ = h.Inet.ApproveEntra()
		}
		return strings.Contains(string(v), "Signed in to Azure")
	})
	if !strings.Contains(string(view), "lab@example.com") {
		t.Fatalf("account missing %s", view)
	}

	// No subscription is picked or saved: signing in uses them all, and
	// Kubernetes below finds the clusters of both.
	if strings.Contains(string(view), "Save subscriptions") {
		t.Fatalf("subscription picker still shown %s", view)
	}

	h.InstallPlugin("prod", "kubernetes", h.Dist("kubernetes"), nil)
	view = h.Click("prod", "kubernetes", "add-clusters")
	h.WaitUntil(func() bool {
		v, err := h.Engine.PluginView(context.Background(), "prod", "kubernetes")
		if err == nil {
			view = v
		}
		return err == nil && strings.Contains(string(v), "aks-prod") && strings.Contains(string(v), "aks-staging")
	})

	h.Approve(1)
	view = h.Click("prod", "azure-cli", "add-kubelogin")
	recorded := func() bool {
		recs, err := h.Engine.Installed("prod")
		if err != nil {
			t.Fatal(err)
		}
		for _, rec := range recs {
			if rec.ID == "azure-cli" {
				return slices.Contains(rec.Optional, "kubelogin")
			}
		}
		t.Fatal("azure-cli is not installed")
		return false
	}
	if !recorded() {
		t.Fatalf("kubelogin not recorded: view %s", view)
	}

	h.Approve(1)
	view = h.Click("prod", "azure-cli", "remove-kubelogin")
	if recorded() {
		t.Fatalf("kubelogin still recorded after removing: view %s", view)
	}
}

func TestScenarioKubernetes(t *testing.T) {
	h := NewHarness(t)
	h.CreateAndUnlock()
	h.InstallPlugin("prod", "azure-cli", h.Dist("azure-cli"), nil)
	_ = h.Click("prod", "azure-cli", "azure-sign-in")
	h.WaitUntil(func() bool {
		v, err := h.Engine.PluginView(context.Background(), "prod", "azure-cli")
		if err != nil {
			return false
		}
		if strings.Contains(string(v), inetfake.EntraUserCode) {
			_ = h.Inet.ApproveEntra()
		}
		return strings.Contains(string(v), "Signed in to Azure")
	})

	h.InstallPlugin("prod", "digitalocean", h.Dist("digitalocean"), nil)
	if err := h.Prompt.Script(promptfake.Answer{Value: []byte(inetfake.DefaultDigitalOceanToken)}); err != nil {
		t.Fatal(err)
	}
	_ = h.Click("prod", "digitalocean", "do-sign-in")
	h.WaitUntil(func() bool {
		v, err := h.Engine.PluginView(context.Background(), "prod", "digitalocean")
		return err == nil && strings.Contains(string(v), "lab@example.com") && strings.Contains(string(v), "doks-lab")
	})

	h.InstallPlugin("prod", "linode", h.Dist("linode"), nil)
	if err := h.Prompt.Script(promptfake.Answer{Value: []byte(inetfake.DefaultLinodeToken)}); err != nil {
		t.Fatal(err)
	}
	_ = h.Click("prod", "linode", "linode-signin")
	h.WaitUntil(func() bool {
		v, err := h.Engine.PluginView(context.Background(), "prod", "linode")
		return err == nil && strings.Contains(string(v), inetfake.LinodeAccountEmail) && strings.Contains(string(v), "lke-dev")
	})
	h.InstallPlugin("prod", "kubernetes", h.Dist("kubernetes"), nil)
	_ = h.Click("prod", "kubernetes", "add-clusters")
	var lastKube string
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("last Kubernetes view: %s", lastKube)
		}
	})
	h.WaitUntil(func() bool {
		v, err := h.Engine.PluginView(context.Background(), "prod", "kubernetes")
		lastKube = string(v)
		return err == nil &&
			strings.Contains(string(v), "Azure CLI · Subscription A") &&
			strings.Contains(string(v), "DigitalOcean") &&
			strings.Contains(string(v), "Linode") &&
			strings.Contains(string(v), "aks-prod") &&
			strings.Contains(string(v), "doks-lab") &&
			strings.Contains(string(v), "lke-dev")
	})
	assertKubernetesCloudActivity(t, h)
	// Each relayed call is audited; the notes arrive asynchronously.
	relayedTo := func() map[string]bool {
		got := map[string]bool{}
		for _, e := range h.Audit("prod") {
			if e.Kind == "integration.call" && e.Plugin == "kubernetes" && e.Fields["call"] == "cv/kubernetes/v1/cluster-list" {
				got[e.Fields["to"]] = true
			}
		}
		return got
	}
	h.WaitUntil(func() bool {
		got := relayedTo()
		return got["azure-cli"] && got["digitalocean"] && got["linode"]
	})

	// Pick aks-prod, doks-lab and lke-dev from the one table, then one
	// Touch ID for all three addresses.
	var rows []string
	for _, name := range []string{"aks-prod", "doks-lab", "lke-dev"} {
		i := strings.Index(lastKube, `"cluster":"`+name+`"`)
		if i < 0 {
			t.Fatalf("%s not in the picker", name)
		}
		j := strings.Index(lastKube[i:], `"id":"`)
		row := lastKube[i+j+6:]
		rows = append(rows, row[:strings.Index(row, `"`)])
	}
	_ = h.Event("prod", "kubernetes", protocol.UIParams{Kind: protocol.UISelect, ID: "add-table", Rows: rows})
	h.Approve(1)
	view := h.Event("prod", "kubernetes", protocol.UIParams{Kind: protocol.UIClick, ID: "add-picked"})
	if !strings.Contains(string(view), "Adding 3 clusters") && !strings.Contains(string(view), "aks-prod") {
		t.Fatalf("add view %s", view)
	}
	h.WaitUntil(func() bool {
		v, err := h.Engine.PluginView(context.Background(), "prod", "kubernetes")
		if err != nil {
			return false
		}
		s := string(v)
		return strings.Contains(s, "aks-prod") && strings.Contains(s, "doks-lab") && strings.Contains(s, "lke-dev") && !strings.Contains(s, "Adding 3 clusters")
	})
	assertKubernetesCloudActivity(t, h)

	// Each cluster address names the plugin whose integration listed it,
	// in the Touch ID prompt and on its rule.
	list, err := h.Engine.Rules("prod")
	if err != nil {
		t.Fatal(err)
	}
	vias := map[string]bool{}
	for _, r := range list {
		for _, p := range r.Plugins {
			if p == "kubernetes" && r.Kind == "asked" {
				if len(r.Via) != 1 {
					t.Fatalf("asked rule %s has via %v", r.Host, r.Via)
				}
				vias[r.Via[0]] = true
			}
		}
	}
	if !vias["azure-cli"] || !vias["digitalocean"] || !vias["linode"] {
		t.Fatalf("vias %v", vias)
	}

	cli, addr := h.DialChannel("prod", "kubernetes", "kubectl", true)
	resp, err := cli.Get(addr + "/aks-prod/api/v1/namespaces")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "default") {
		t.Fatalf("channel status %d body %s", resp.StatusCode, body)
	}

	watchEv := readWatchEvent(t, h, addr)
	if watchEv.Type != "ADDED" {
		t.Fatalf("watch event type %q, want ADDED", watchEv.Type)
	}
	if watchEv.Object.Metadata.Name != inetfake.AKSPodName {
		t.Fatalf("watch object %q", watchEv.Object.Metadata.Name)
	}

	assertAKSToken(t, h)
	if err := execUpgrade(t, h, addr); err != nil {
		t.Fatal(err)
	}
}

// assertKubernetesCloudActivity checks the integration path: the cloud
// APIs are called by the provider plugins, never by Kubernetes itself.
func assertKubernetesCloudActivity(t *testing.T, h *Harness) {
	t.Helper()
	snap, err := h.Engine.Activity("prod", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"management.azure.com:443": "azure-cli",
		"api.digitalocean.com:443": "digitalocean",
		"api.linode.com:443":       "linode",
	}
	seen := map[string]bool{}
	for _, rule := range snap.Rules {
		for _, rec := range rule.Records {
			owner, ok := want[rec.Host]
			if !ok {
				continue
			}
			if rec.Plugin == "kubernetes" {
				t.Fatalf("kubernetes called %s itself; the %s plugin should", rec.Host, owner)
			}
			if rec.Plugin == owner {
				seen[rec.Host] = true
			}
		}
	}
	for host, owner := range want {
		if !seen[host] {
			t.Fatalf("no %s call to %s: %+v", owner, host, snap.Rules)
		}
	}
}

func assertAKSToken(t *testing.T, h *Harness) {
	t.Helper()
	cli := h.Inet.Client()
	cli.Timeout = 5 * time.Second
	get := func(token string) int {
		req, err := http.NewRequest(http.MethodGet, "https://"+inetfake.AKSHost+"/api/v1/namespaces", nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := get(""); code != http.StatusUnauthorized {
		t.Fatalf("missing token status %d", code)
	}
	if code := get("wrong-token"); code != http.StatusUnauthorized {
		t.Fatalf("wrong token status %d", code)
	}
	if code := get(inetfake.DefaultAKSToken); code != http.StatusOK {
		t.Fatalf("vault token status %d", code)
	}
}

func readWatchEvent(t *testing.T, h *Harness, addr string) struct {
	Type   string `json:"type"`
	Object struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
	} `json:"object"`
} {
	t.Helper()
	_, ca, cert, key := h.ChannelFiles("prod", "kubernetes", "kubectl")
	pemBytes, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("ca pem")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(addr, "https://")
	conn, err := tls.Dial("tcp", host, &tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	req := "GET /aks-prod/api/v1/namespaces/" + inetfake.AKSNamespace + "/pods?watch=true HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("watch status %d %s", resp.StatusCode, body)
	}
	var watchEv struct {
		Type   string `json:"type"`
		Object struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		} `json:"object"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&watchEv); err != nil {
		t.Fatalf("watch event: %v", err)
	}
	return watchEv
}

func execUpgrade(t *testing.T, h *Harness, addr string) error {
	t.Helper()
	_, ca, cert, key := h.ChannelFiles("prod", "kubernetes", "kubectl")
	pemBytes, err := os.ReadFile(ca)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("ca pem")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return err
	}
	host := strings.TrimPrefix(addr, "https://")
	conn, err := tls.Dial("tcp", host, &tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	req := "GET /aks-prod/api/v1/namespaces/default/pods/lab/exec?command=echo&stdout=true HTTP/1.1\r\n" +
		"Host: " + host + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.Contains(status, "101") {
		rest, _ := io.ReadAll(br)
		t.Fatalf("exec upgrade status %q %s", status, rest)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	payload := []byte("ping-exec\n")
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(br, got); err != nil {
		return err
	}
	if string(got) != string(payload) {
		t.Fatalf("exec echo %q", got)
	}
	return nil
}

func TestScenarioGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed; clone, fetch and push need a real git")
	}
	h := NewHarness(t)
	if h.farm == nil {
		t.Skip("git is not installed; clone, fetch and push need a real git")
	}
	h.CreateAndUnlock()
	h.InstallPlugin("prod", "git", h.Dist("git"), nil)

	// No plugin here signs in to GitHub, so github.com is added by hand,
	// which asks Touch ID: Git declares no hosts of its own.
	h.Approve(1)
	host, _ := protocol.NewStringValue("github.com")
	denied, _ := protocol.NewStringValue("denied")
	_ = h.Event("prod", "git", protocol.UIParams{Kind: protocol.UISubmit, ID: "add-host",
		Values: map[string]protocol.UIValue{"custom-pattern": host, "add-push": denied}})
	view := h.Event("prod", "git", protocol.UIParams{Kind: protocol.UIClick, ID: "edit:github"})
	_ = view
	token, _ := protocol.NewStringValue("paste")
	push, _ := protocol.NewStringValue("denied")
	_ = h.Event("prod", "git", protocol.UIParams{
		Kind: protocol.UISubmit, ID: "edit-host",
		Values: map[string]protocol.UIValue{"host-token": token, "host-push": push},
	})
	// Save closed the editor: open the row again to paste.
	_ = h.Event("prod", "git", protocol.UIParams{Kind: protocol.UIClick, ID: "edit:github"})
	if err := h.Prompt.Script(promptfake.Answer{Value: []byte(inetfake.DefaultGitHubToken)}); err != nil {
		t.Fatal(err)
	}
	view = h.Click("prod", "git", "paste-token")
	if strings.Contains(string(view), inetfake.DefaultGitHubToken) {
		t.Fatal("token leaked into the view")
	}
	exportPath := filepath.Join(h.Root, "exports", "git", "prod.gitconfig")
	h.WaitUntil(func() bool {
		_, err := os.Stat(exportPath)
		return err == nil
	})

	work := t.TempDir()
	git := func(dir string, args ...string) (string, error) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_CONFIG_GLOBAL="+exportPath,
			"GIT_CONFIG_SYSTEM=/dev/null",
			"GIT_AUTHOR_NAME=Lab",
			"GIT_AUTHOR_EMAIL=dev@example.com",
			"GIT_COMMITTER_NAME=Lab",
			"GIT_COMMITTER_EMAIL=dev@example.com",
		)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	cloneDir := filepath.Join(work, "clone")
	if out, err := git(work, "clone", "https://github.com/acme/widgets.git", cloneDir); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	if out, err := git(cloneDir, "fetch", "origin"); err != nil {
		t.Fatalf("fetch: %v\n%s", err, out)
	}

	portBytes, err := os.ReadFile(filepath.Join(h.Root, "channels", "prod", "git", "git", "port"))
	if err != nil {
		t.Fatal(err)
	}
	port := strings.TrimSpace(string(portBytes))
	local := extraHeaderToken(string(h.Export("git", "prod.gitconfig")))
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+port+"/gitlab.com/acme/widgets.git/info/refs?service=git-upload-pack", nil)
	req.Header.Set("X-CV-Token", local)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	miss, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-matching host %d %s", resp.StatusCode, miss)
	}

	req, _ = http.NewRequest(http.MethodGet, "http://127.0.0.1:"+port+"/github.com/acme/widgets.git/info/refs?service=git-receive-pack", nil)
	req.Header.Set("X-CV-Token", local)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	deny, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("push before allow %d %s", resp.StatusCode, deny)
	}

	pushOK, _ := protocol.NewStringValue("allowed")
	_ = h.Event("prod", "git", protocol.UIParams{Kind: protocol.UIClick, ID: "edit:github"})
	_ = h.Event("prod", "git", protocol.UIParams{
		Kind: protocol.UISubmit, ID: "edit-host",
		Values: map[string]protocol.UIValue{"host-token": token, "host-push": pushOK},
	})
	req, _ = http.NewRequest(http.MethodGet, "http://127.0.0.1:"+port+"/github.com/acme/widgets.git/info/refs?service=git-receive-pack", nil)
	req.Header.Set("X-CV-Token", local)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	allowBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("push after allow %d %s", resp.StatusCode, allowBody)
	}
	if err := os.WriteFile(filepath.Join(cloneDir, "MORE"), []byte("more\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := git(cloneDir, "add", "MORE"); err != nil {
		t.Fatalf("add: %v\n%s", err, out)
	}
	if out, err := git(cloneDir, "commit", "-m", "more"); err != nil {
		t.Fatalf("commit: %v\n%s", err, out)
	}
	if out, err := git(cloneDir, "push", "origin", "main"); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}

	h.rejectGit = true
	if out, err := git(cloneDir, "fetch", "origin"); err == nil {
		t.Fatalf("fetch with rejected token succeeded: %s", out)
	} else if !strings.Contains(out, "403") && !strings.Contains(strings.ToLower(out), "denied") && !strings.Contains(out, "rejected") {
		t.Fatalf("401 did not become 403: %v\n%s", err, out)
	}
}

func extraHeaderToken(cfg string) string {
	for _, line := range strings.Split(cfg, "\n") {
		if strings.Contains(line, "X-CV-Token:") {
			_, tok, _ := strings.Cut(line, "X-CV-Token:")
			return strings.TrimSpace(tok)
		}
	}
	return ""
}

func TestScenarioGitHubCLI(t *testing.T) {
	h := NewHarness(t)
	h.CreateAndUnlock()
	h.InstallPlugin("prod", "github-cli", h.Dist("github-cli"), nil)
	view := h.Click("prod", "github-cli", "github-sign-in")
	if !strings.Contains(string(view), inetfake.GitHubUserCode) {
		t.Fatalf("device code view %s", view)
	}
	if err := h.Inet.ApproveGitHub(); err != nil {
		t.Fatal(err)
	}
	h.WaitUntil(func() bool {
		v, err := h.Engine.PluginEvent(context.Background(), "prod", "github-cli", protocol.UIParams{Kind: protocol.UIClick, ID: "github-refresh"})
		if err != nil {
			return false
		}
		view = v
		return strings.Contains(string(v), "Signed in to GitHub")
	})
	if strings.Contains(string(view), inetfake.DefaultGitHubToken) {
		t.Fatal("token leaked")
	}

	h.InstallPlugin("prod", "git", h.Dist("git"), nil)
	// Sources are added on demand: add GitHub CLI's.
	_ = h.Click("prod", "git", "add-host-btn")
	src, _ := protocol.NewStringValue("github-cli")
	_ = h.Event("prod", "git", protocol.UIParams{Kind: protocol.UISubmit, ID: "add-host",
		Values: map[string]protocol.UIValue{"add-source": src}})
	_ = h.Event("prod", "git", protocol.UIParams{Kind: protocol.UIClick, ID: "edit:github"})
	token, _ := protocol.NewStringValue("auto")
	push, _ := protocol.NewStringValue("denied")
	_ = h.Event("prod", "git", protocol.UIParams{
		Kind: protocol.UISubmit, ID: "edit-host",
		Values: map[string]protocol.UIValue{"host-token": token, "host-push": push},
	})
	exportPath := filepath.Join(h.Root, "exports", "git", "prod.gitconfig")
	h.WaitUntil(func() bool {
		_, err := os.Stat(exportPath)
		return err == nil
	})
	portBytes, err := os.ReadFile(filepath.Join(h.Root, "channels", "prod", "git", "git", "port"))
	if err != nil {
		t.Fatal(err)
	}
	local := extraHeaderToken(string(h.Export("git", "prod.gitconfig")))
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strings.TrimSpace(string(portBytes))+"/github.com/acme/widgets.git/info/refs?service=git-upload-pack", nil)
	req.Header.Set("X-CV-Token", local)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("git with gh token status %d %s", resp.StatusCode, body)
	}
}

func TestScenarioCloudTokens(t *testing.T) {
	h := NewHarness(t)
	var hostMu sync.Mutex
	var hostReplies [][]byte
	wasmhost.ObserveHostReplies(func(_ string, response []byte) {
		hostMu.Lock()
		hostReplies = append(hostReplies, append([]byte(nil), response...))
		hostMu.Unlock()
	})
	t.Cleanup(func() { wasmhost.ObserveHostReplies(nil) })

	h.CreateAndUnlock()
	h.InstallPlugin("prod", "digitalocean", h.Dist("digitalocean"), nil)
	if err := h.Prompt.Script(promptfake.Answer{Value: []byte(inetfake.DefaultDigitalOceanToken)}); err != nil {
		t.Fatal(err)
	}
	var wasmIn [][]byte
	view := h.Click("prod", "digitalocean", "do-sign-in")
	wasmIn = append(wasmIn, view)
	assertNoToken(t, h, wasmIn, inetfake.DefaultDigitalOceanToken)
	h.WaitUntil(func() bool {
		v, err := h.Engine.PluginView(context.Background(), "prod", "digitalocean")
		if err != nil {
			return false
		}
		view = v
		wasmIn = append(wasmIn, v)
		return strings.Contains(string(v), "lab@example.com") && strings.Contains(string(v), "doks-lab")
	})
	assertNoToken(t, h, wasmIn, inetfake.DefaultDigitalOceanToken)

	h.InstallPlugin("prod", "linode", h.Dist("linode"), nil)
	if err := h.Prompt.Script(promptfake.Answer{Value: []byte(inetfake.DefaultLinodeToken)}); err != nil {
		t.Fatal(err)
	}
	view = h.Click("prod", "linode", "linode-signin")
	wasmIn = append(wasmIn, view)
	h.WaitUntil(func() bool {
		v, err := h.Engine.PluginView(context.Background(), "prod", "linode")
		if err != nil {
			return false
		}
		view = v
		wasmIn = append(wasmIn, v)
		return strings.Contains(string(v), inetfake.LinodeAccountEmail) && strings.Contains(string(v), "lke-dev")
	})
	assertNoToken(t, h, wasmIn, inetfake.DefaultLinodeToken)
	assertNoToken(t, h, wasmIn, inetfake.DefaultDigitalOceanToken)
	hostMu.Lock()
	replies := append([][]byte(nil), hostReplies...)
	hostMu.Unlock()
	if len(replies) == 0 {
		t.Fatal("host-call observer saw no plugin.wasm responses")
	}
	assertNoTokenInHostReplies(t, replies, inetfake.DefaultLinodeToken)
	assertNoTokenInHostReplies(t, replies, inetfake.DefaultDigitalOceanToken)
}

func assertNoTokenInHostReplies(t *testing.T, replies [][]byte, token string) {
	t.Helper()
	for _, blob := range replies {
		if strings.Contains(string(blob), token) {
			t.Fatal("token leaked into a host-call response delivered to plugin.wasm")
		}
	}
}

func assertNoToken(t *testing.T, h *Harness, wasmIn [][]byte, token string) {
	t.Helper()
	for _, blob := range wasmIn {
		if strings.Contains(string(blob), token) {
			t.Fatal("token leaked into a plugin view")
		}
	}
	for _, line := range h.Engine.Logs() {
		if strings.Contains(line.Message, token) {
			t.Fatalf("token in log %q", line.Message)
		}
	}
	for _, e := range h.Audit("prod") {
		blob, _ := json.Marshal(e)
		if strings.Contains(string(blob), token) {
			t.Fatalf("token in audit %+v", e)
		}
	}
	walkScan(t, h.Root, token)
}

// Removing Azure CLI signs out of Azure: added again, it starts signed out.
func TestScenarioAzureRemoveSignsOut(t *testing.T) {
	h := NewHarness(t)
	h.CreateAndUnlock()
	h.InstallPlugin("prod", "azure-cli", h.Dist("azure-cli"), nil)
	h.Click("prod", "azure-cli", "azure-sign-in")
	h.WaitUntil(func() bool {
		v, err := h.Engine.PluginView(context.Background(), "prod", "azure-cli")
		if err != nil {
			return false
		}
		if strings.Contains(string(v), inetfake.EntraUserCode) {
			_ = h.Inet.ApproveEntra()
		}
		return strings.Contains(string(v), "Signed in to Azure")
	})
	h.Approve(1)
	if err := h.Engine.Remove(context.Background(), "prod", "azure-cli", "Remove Azure CLI from vault prod."); err != nil {
		t.Fatal(err)
	}
	h.InstallPlugin("prod", "azure-cli", h.Dist("azure-cli"), nil)
	view := h.View("prod", "azure-cli")
	if !strings.Contains(string(view), "Not signed in to Azure") {
		t.Fatalf("still signed in after the plugin was removed: %s", view)
	}
}

// Git adds sources on demand: opening its tab adds and asks nothing.
// "Add a git source…" lists the plugins that sign in to git hosts; adding
// Azure CLI asks one Touch ID for dev.azure.com, recorded as added by git,
// provided by azure-cli. Adding GitHub CLI needs no prompt (GitHub CLI
// declares github.com itself).
func TestScenarioGitAddsSourcesOnDemand(t *testing.T) {
	h := NewHarness(t)
	h.CreateAndUnlock()
	h.InstallPlugin("prod", "azure-cli", h.Dist("azure-cli"), nil)
	h.InstallPlugin("prod", "github-cli", h.Dist("github-cli"), nil)
	h.InstallPlugin("prod", "git", h.Dist("git"), nil)

	n := len(h.Rules("prod"))
	view := h.Event("prod", "git", protocol.UIParams{Kind: protocol.UIOpen})
	if len(h.Rules("prod")) != n || strings.Contains(string(view), `"id":"host:azure-devops"`) || strings.Contains(string(view), `"id":"host:github"`) {
		t.Fatalf("opening Git's tab added something: %s", view)
	}
	view = h.Click("prod", "git", "add-host-btn")
	for _, want := range []string{"Azure CLI", "GitHub CLI", "Your own host"} {
		if !strings.Contains(string(view), want) {
			t.Fatalf("source list lacks %s: %s", want, view)
		}
	}
	// Cancel closes the form without adding anything.
	view = h.Click("prod", "git", "cancel-add")
	if strings.Contains(string(view), `"id":"add-host"`) {
		t.Fatalf("Cancel left the form open: %s", view)
	}
	_ = h.Click("prod", "git", "add-host-btn")
	add := func(plugin, push string) json.RawMessage {
		v, _ := protocol.NewStringValue(plugin)
		p, _ := protocol.NewStringValue(push)
		return h.Event("prod", "git", protocol.UIParams{Kind: protocol.UISubmit, ID: "add-host",
			Values: map[string]protocol.UIValue{"add-source": v, "add-push": p}})
	}
	h.Approve(1)
	view = add("azure-cli", "allowed")
	if !strings.Contains(string(view), `"id":"host:azure-devops"`) {
		t.Fatalf("Azure DevOps not added: %s", view)
	}
	// The Push picked when adding is kept.
	if !strings.Contains(string(view), `push allowed","id":"host:azure-devops","label":"Azure DevOps · dev.azure.com, *.visualstudio.com"`) {
		t.Fatalf("push picked at add was ignored: %s", view)
	}
	var devops *rules.Rule
	for _, r := range h.Rules("prod") {
		r := r
		if r.Host == "dev.azure.com:443" {
			devops = &r
		}
	}
	if devops == nil || !slices.Equal(devops.Plugins, []string{"git"}) || !slices.Equal(devops.Via, []string{"azure-cli"}) || devops.Kind != rules.Asked {
		t.Fatalf("dev.azure.com rule %+v", devops)
	}
	_ = h.Click("prod", "git", "add-host-btn")
	view = add("github-cli", "denied") // no Approve: github.com is already allowed
	if !strings.Contains(string(view), `"id":"host:github"`) {
		t.Fatalf("GitHub not added: %s", view)
	}
	for _, r := range h.Rules("prod") {
		if r.Host == "github.com:443" && slices.Contains(r.Plugins, "git") {
			t.Fatalf("github.com asked again for git: %+v", r)
		}
	}

	// Saving a host closes its editor.
	_ = h.Event("prod", "git", protocol.UIParams{Kind: protocol.UIClick, ID: "edit:github"})
	allowed, _ := protocol.NewStringValue("allowed")
	auto, _ := protocol.NewStringValue("auto")
	view = h.Event("prod", "git", protocol.UIParams{Kind: protocol.UISubmit, ID: "edit-host",
		Values: map[string]protocol.UIValue{"host-token": auto, "host-push": allowed}})
	if strings.Contains(string(view), `"id":"edit-host"`) {
		t.Fatalf("editor still open after Save host: %s", view)
	}

	// Removing Azure DevOps gives back dev.azure.com (Git's own ask);
	// removing GitHub leaves github.com, which GitHub CLI declares.
	_ = h.Event("prod", "git", protocol.UIParams{Kind: protocol.UIClick, ID: "edit:azure-devops"})
	view = h.Click("prod", "git", "remove-host")
	if strings.Contains(string(view), `"id":"host:azure-devops"`) {
		t.Fatalf("Azure DevOps still listed: %s", view)
	}
	_ = h.Event("prod", "git", protocol.UIParams{Kind: protocol.UIClick, ID: "edit:github"})
	_ = h.Click("prod", "git", "remove-host")
	var devopsLeft, githubLeft bool
	for _, r := range h.Rules("prod") {
		switch r.Host {
		case "dev.azure.com:443":
			devopsLeft = !r.Blocked
		case "github.com:443":
			githubLeft = !r.Blocked
		}
	}
	if devopsLeft || !githubLeft {
		t.Fatalf("after removing: dev.azure.com kept=%v github.com kept=%v", devopsLeft, githubLeft)
	}
}
