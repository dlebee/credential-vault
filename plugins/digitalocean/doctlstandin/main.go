// Command doctlstandin is a test stand-in for doctl. It never prints stdin.
// Canned mode answers from lab fixtures. Live mode talks to
// https://api.digitalocean.com using HTTPS_PROXY and SSL_CERT_FILE.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	cannedEmail   = "lab@example.com"
	cannedTeam    = "Lab"
	cannedCluster = "doks-lab"
	cannedRegion  = "nyc1"
	cannedVersion = "1.30.2"
	cannedDoctl   = "2.62.0"
	liveHost      = "https://api.digitalocean.com"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "doctl: missing command")
		return 1
	}
	switch {
	case args[0] == "version":
		fmt.Fprintf(stdout, "doctl version %s\n", cannedDoctl)
		return 0
	case match(args, "auth", "init"):
		return authInit(stdin, stdout, stderr)
	case match(args, "auth", "remove"):
		_ = os.Remove(configPath())
		fmt.Fprintln(stdout, "Notice: Context deleted successfully")
		return 0
	case match(args, "account", "get"):
		return accountGet(stdout, stderr)
	case match(args, "kubernetes", "cluster", "list"):
		return clusterList(stdout, stderr)
	default:
		fmt.Fprintf(stderr, "doctl: unknown command %s\n", strings.Join(args, " "))
		return 1
	}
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

func authInit(stdin io.Reader, stdout, stderr io.Writer) int {
	if !isTerminal(stdin) {
		fmt.Fprintln(stderr, "Error: Unable to read DigitalOcean access token: unknown terminal")
		return 1
	}
	body, err := io.ReadAll(io.LimitReader(stdin, 64<<10))
	if err != nil {
		fmt.Fprintln(stderr, "Error: Unable to initialize DigitalOcean API client: access token is required. (hint: run 'doctl auth init')")
		return 1
	}
	token := strings.TrimSpace(string(body))
	for i := range body {
		body[i] = 0
	}
	if token == "" {
		fmt.Fprintln(stderr, "Error: Unable to initialize DigitalOcean API client: access token is required. (hint: run 'doctl auth init')")
		return 1
	}
	if live() {
		if _, err := apiGET("/v2/account", token); err != nil {
			fmt.Fprintln(stderr, "Error: Unable to authenticate you.")
			return 1
		}
	}
	if err := writeConfig(token); err != nil {
		fmt.Fprintln(stderr, "Error: could not write config")
		return 1
	}
	fmt.Fprintln(stdout, "Validating token...")
	fmt.Fprintln(stdout, "OK")
	return 0
}

func isTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func accountGet(stdout, stderr io.Writer) int {
	token := readToken()
	if token == "" {
		fmt.Fprintln(stderr, "Error: Unable to initialize DigitalOcean API client: access token is required. (hint: run 'doctl auth init')")
		return 1
	}
	if !live() && token == "rejected-token" {
		fmt.Fprintln(stderr, "Error: Unable to authenticate you.")
		return 1
	}
	if live() {
		raw, err := apiGET("/v2/account", token)
		if err != nil {
			fmt.Fprintln(stderr, "Error: Unable to authenticate you.")
			return 1
		}
		var wrap struct {
			Account map[string]any `json:"account"`
		}
		if err := json.Unmarshal(raw, &wrap); err != nil {
			fmt.Fprintln(stderr, "Error: account")
			return 1
		}
		enc := json.NewEncoder(stdout)
		_ = enc.Encode([]map[string]any{wrap.Account})
		return 0
	}
	enc := json.NewEncoder(stdout)
	_ = enc.Encode([]map[string]any{{
		"email": cannedEmail,
		"team":  map[string]string{"name": cannedTeam},
	}})
	return 0
}

func clusterList(stdout, stderr io.Writer) int {
	token := readToken()
	if token == "" {
		fmt.Fprintln(stderr, "Error: Unable to initialize DigitalOcean API client: access token is required. (hint: run 'doctl auth init')")
		return 1
	}
	if !live() && token == "rejected-token" {
		fmt.Fprintln(stderr, "Error: Unable to authenticate you.")
		return 1
	}
	if live() {
		raw, err := apiGET("/v2/kubernetes/clusters", token)
		if err != nil {
			fmt.Fprintln(stderr, "Error: Unable to authenticate you.")
			return 1
		}
		var wrap struct {
			KubernetesClusters []map[string]any `json:"kubernetes_clusters"`
		}
		if err := json.Unmarshal(raw, &wrap); err != nil {
			fmt.Fprintln(stderr, "Error: clusters")
			return 1
		}
		enc := json.NewEncoder(stdout)
		_ = enc.Encode(wrap.KubernetesClusters)
		return 0
	}
	enc := json.NewEncoder(stdout)
	_ = enc.Encode([]map[string]any{{
		"name":    cannedCluster,
		"region":  cannedRegion,
		"version": cannedVersion,
	}})
	return 0
}

func live() bool {
	return strings.TrimSpace(os.Getenv("CV_DOCTL_CANNED")) == ""
}

func configPath() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "doctl", "config.yaml")
	}
	home := os.Getenv("HOME")
	if home == "" {
		home = os.TempDir()
	}
	return filepath.Join(home, ".config", "doctl", "config.yaml")
}

func writeConfig(token string) error {
	path := configPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte("access-token: "+token+"\n"), 0o600)
}

func readToken() string {
	b, err := os.ReadFile(configPath())
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "access-token:") {
			continue
		}
		token := strings.TrimSpace(strings.TrimPrefix(line, "access-token:"))
		token = strings.Trim(token, `"'`)
		return token
	}
	return ""
}

func apiGET(path, token string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, liveHost+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: 15 * time.Second, Transport: transport()}
	resp, err := client.Do(req)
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

func transport() http.RoundTripper {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	path := os.Getenv("SSL_CERT_FILE")
	if path == "" {
		return tr
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return tr
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if pool.AppendCertsFromPEM(pem) {
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return tr
}
