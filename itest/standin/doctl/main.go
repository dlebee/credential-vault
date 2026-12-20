//go:build fakes

// Command doctl is the integration-suite wrapper around the DigitalOcean
// plugin stand-in. It points HOME at the signed-in config kubed cannot see,
// and it answers kubeconfig save from fake ARM-style live API calls.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/itest/standin/cloudhome"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	prepareHome()
	if match(args, "kubernetes", "cluster", "kubeconfig", "save") {
		return kubeconfigSave(args)
	}
	if match(args, "kubernetes", "cluster", "kubeconfig", "show") {
		return kubeconfigShow(args)
	}
	return execBin("doctl-bin", args)
}

func prepareHome() {
	if tokenHome() != "" {
		return
	}
	home := cloudhome.Home()
	if home == "" {
		return
	}
	_ = os.Setenv("HOME", home)
	_ = os.Setenv("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
}

func tokenHome() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		if _, err := os.Stat(filepath.Join(xdg, "doctl", "config.yaml")); err == nil {
			return xdg
		}
	}
	if home := strings.TrimSpace(os.Getenv("HOME")); home != "" {
		if _, err := os.Stat(filepath.Join(home, ".config", "doctl", "config.yaml")); err == nil {
			return home
		}
		if _, err := os.Stat(filepath.Join(home, "doctl", "config.yaml")); err == nil {
			return home
		}
	}
	return ""
}

func kubeconfigSave(args []string) int {
	if len(args) < 5 {
		fmt.Fprintln(os.Stderr, "doctl: missing cluster name")
		return 1
	}
	name := args[4]
	path := strings.TrimSpace(os.Getenv("KUBECONFIG"))
	if path == "" {
		fmt.Fprintln(os.Stderr, "KUBECONFIG empty")
		return 2
	}
	token := readToken()
	if token == "" {
		fmt.Fprintln(os.Stderr, "Error: Unable to initialize DigitalOcean API client: access token is required. (hint: run 'doctl auth init')")
		return 1
	}
	raw, err := apiGET("/v2/kubernetes/clusters", token)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var wrap struct {
		KubernetesClusters []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"kubernetes_clusters"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	id := ""
	for _, c := range wrap.KubernetesClusters {
		if c.Name == name {
			id = c.ID
			break
		}
	}
	if id == "" {
		fmt.Fprintf(os.Stderr, "doctl: cluster %s not found\n", name)
		return 1
	}
	body, err := apiGET("/v2/kubernetes/clusters/"+id+"/kubeconfig", token)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// kubeconfigShow prints one cluster's kubeconfig, by id, like
// doctl kubernetes cluster kubeconfig show <id>.
func kubeconfigShow(args []string) int {
	if len(args) < 5 {
		fmt.Fprintln(os.Stderr, "doctl: missing cluster id")
		return 1
	}
	token := readToken()
	if token == "" {
		fmt.Fprintln(os.Stderr, "Error: Unable to initialize DigitalOcean API client: access token is required. (hint: run 'doctl auth init')")
		return 1
	}
	body, err := apiGET("/v2/kubernetes/clusters/"+args[4]+"/kubeconfig", token)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	_, _ = os.Stdout.Write(body)
	return 0
}

func readToken() string {
	prepareHome()
	paths := []string{}
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		paths = append(paths, filepath.Join(xdg, "doctl", "config.yaml"))
	}
	if home := strings.TrimSpace(os.Getenv("HOME")); home != "" {
		paths = append(paths, filepath.Join(home, "doctl", "config.yaml"), filepath.Join(home, ".config", "doctl", "config.yaml"))
	}
	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "access-token:") {
				continue
			}
			tok := strings.TrimSpace(strings.TrimPrefix(line, "access-token:"))
			return strings.Trim(tok, `"'`)
		}
	}
	return ""
}

func apiGET(path, token string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, "https://api.digitalocean.com"+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return body, nil
}

func httpClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if proxy := strings.TrimSpace(os.Getenv("HTTPS_PROXY")); proxy != "" {
		if u, err := url.Parse(proxy); err == nil {
			tr.Proxy = http.ProxyURL(u)
		}
	}
	if path := strings.TrimSpace(os.Getenv("SSL_CERT_FILE")); path != "" {
		pem, err := os.ReadFile(path)
		if err == nil {
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
			}
		}
	}
	return &http.Client{Transport: tr, Timeout: 15 * time.Second}
}

func execBin(name string, args []string) int {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	bin := filepath.Join(filepath.Dir(exe), name)
	cmd := exec.Command(bin, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = os.Environ()
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode()
		}
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func match(args []string, want ...string) bool {
	if len(args) < len(want) {
		return false
	}
	for i, w := range want {
		if args[i] != w {
			return false
		}
	}
	return true
}
