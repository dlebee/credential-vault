// Command standin is a linode-cli stand-in for tests. It never talks to
// the public internet unless CV_LINODE_STANDIN_NET=1, in which case it
// uses HTTPS_PROXY and SSL_CERT_FILE like a real CLI in the vault.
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
	"path/filepath"
	"strings"
	"time"
)

const (
	cannedEmail   = "lab@example.com"
	cannedCluster = "lke-dev"
	cannedRegion  = "us-east"
	cannedVersion = "1.29.4"
	cannedID      = "101"
	toolVersion   = "5.71.0"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-v") {
		fmt.Printf("linode-cli %s\n", toolVersion)
		return 0
	}
	if len(args) >= 2 && args[0] == "configure" && args[1] == "--token" {
		return configure()
	}
	if len(args) >= 2 && args[0] == "account" && args[1] == "view" {
		return account()
	}
	if len(args) >= 2 && args[0] == "lke" && args[1] == "clusters-list" {
		return clusters()
	}
	if len(args) >= 2 && args[0] == "profile" && args[1] == "view" {
		return profile(args[2:])
	}
	if len(args) >= 3 && args[0] == "lke" && args[1] == "kubeconfig-view" && useNet() {
		return kubeconfigView(args[2])
	}
	fmt.Fprintf(os.Stderr, "standin: unsupported args %q\n", strings.Join(args, " "))
	return 2
}

func configure() int {
	body, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	if err != nil {
		fmt.Fprintln(os.Stderr, "standin: read token")
		return 1
	}
	token := strings.TrimSpace(string(body))
	if token == "" {
		fmt.Fprintln(os.Stderr, "standin: empty token")
		return 1
	}
	home := os.Getenv("HOME")
	if home == "" {
		fmt.Fprintln(os.Stderr, "standin: HOME is empty")
		return 1
	}
	dir := filepath.Join(home, ".config")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, "standin: config dir")
		return 1
	}
	text := "[DEFAULT]\ndefault-user = default\n\n[default]\ntoken = " + token + "\n"
	path := filepath.Join(dir, "linode-cli")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "standin: write config")
		return 1
	}
	return 0
}

func account() int {
	token, err := readToken()
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	if useNet() {
		return apiJSON("/v4/account", token, func(raw []byte) error {
			var obj map[string]any
			if err := json.Unmarshal(raw, &obj); err != nil {
				return err
			}
			enc := json.NewEncoder(os.Stdout)
			return enc.Encode([]any{obj})
		})
	}
	if token != wantToken() {
		fmt.Fprintln(os.Stderr, "Invalid Token")
		return 1
	}
	enc := json.NewEncoder(os.Stdout)
	_ = enc.Encode([]map[string]string{{"email": cannedEmail}})
	return 0
}

func clusters() int {
	token, err := readToken()
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	if useNet() {
		return apiJSON("/v4/lke/clusters", token, func(raw []byte) error {
			var wrap struct {
				Data []map[string]any `json:"data"`
			}
			if err := json.Unmarshal(raw, &wrap); err != nil {
				return err
			}
			enc := json.NewEncoder(os.Stdout)
			return enc.Encode(wrap.Data)
		})
	}
	if token != wantToken() {
		fmt.Fprintln(os.Stderr, "Invalid Token")
		return 1
	}
	enc := json.NewEncoder(os.Stdout)
	_ = enc.Encode([]map[string]any{{
		"id":          101,
		"label":       cannedCluster,
		"region":      cannedRegion,
		"k8s_version": cannedVersion,
		"status":      "ready",
	}})
	return 0
}

func kubeconfigView(id string) int {
	token, err := readToken()
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	return apiJSON("/v4/lke/clusters/"+url.PathEscape(id)+"/kubeconfig", token, func(raw []byte) error {
		var obj map[string]any
		if err := json.Unmarshal(raw, &obj); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode([]any{obj})
	})
}

// profile answers "profile view"; with --debug it prints the response
// headers to stderr as linode-cli does ("< X-OAuth-Scopes: ...").
func profile(args []string) int {
	token, err := readToken()
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		return 1
	}
	debug := false
	for _, a := range args {
		debug = debug || a == "--debug"
	}
	scopes := "*"
	if useNet() {
		req, err := http.NewRequest(http.MethodGet, "https://api.linode.com/v4/profile", nil)
		if err != nil {
			return 1
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := httpClient().Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, "standin: api")
			return 1
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fmt.Fprintf(os.Stderr, "Request failed: %d\n", resp.StatusCode)
			return 1
		}
		scopes = resp.Header.Get("X-OAuth-Scopes")
		if debug {
			fmt.Fprintf(os.Stderr, "< HTTP/1.1 200 OK\n< X-OAuth-Scopes: %s\n< Access-Control-Expose-Headers: X-OAuth-Scopes, X-Accepted-OAuth-Scopes, X-Status\n", scopes)
		}
		fmt.Println("[" + string(raw) + "]")
		return 0
	}
	if token != wantToken() {
		fmt.Fprintln(os.Stderr, "Invalid Token")
		return 1
	}
	if debug {
		fmt.Fprintf(os.Stderr, "< X-OAuth-Scopes: %s\n", scopes)
	}
	fmt.Println(`[{"username":"lab"}]`)
	return 0
}

func useNet() bool {
	return os.Getenv("CV_LINODE_STANDIN_NET") == "1" || strings.TrimSpace(os.Getenv("HTTPS_PROXY")) != ""
}

func wantToken() string {
	if t := strings.TrimSpace(os.Getenv("CV_LINODE_STANDIN_TOKEN")); t != "" {
		return t
	}
	return "linode-lab"
}

func readToken() (string, error) {
	home := os.Getenv("HOME")
	if home == "" {
		return "", fmt.Errorf("not configured")
	}
	raw, err := os.ReadFile(filepath.Join(home, ".config", "linode-cli"))
	if err != nil {
		return "", fmt.Errorf("linode-cli configure --token")
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "token") {
			_, val, ok := strings.Cut(line, "=")
			if ok {
				tok := strings.TrimSpace(val)
				if tok != "" {
					return tok, nil
				}
			}
		}
	}
	return "", fmt.Errorf("no default user")
}

func apiJSON(path, token string, write func([]byte) error) int {
	client := httpClient()
	req, err := http.NewRequest(http.MethodGet, "https://api.linode.com"+path, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "standin: request")
		return 1
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "standin: api")
		return 1
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		fmt.Fprintln(os.Stderr, "standin: read")
		return 1
	}
	if resp.StatusCode != http.StatusOK {
		// What linode-cli prints for a failed request: the status, then
		// the API's reasons.
		fmt.Fprintf(os.Stderr, "Request failed: %d\n", resp.StatusCode)
		var body struct {
			Errors []struct {
				Reason string `json:"reason"`
			} `json:"errors"`
		}
		if json.Unmarshal(raw, &body) == nil {
			for _, e := range body.Errors {
				fmt.Fprintln(os.Stderr, e.Reason)
			}
		}
		return 1
	}
	if err := write(raw); err != nil {
		fmt.Fprintln(os.Stderr, "standin: decode")
		return 1
	}
	return 0
}

func httpClient() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if path := os.Getenv("SSL_CERT_FILE"); path != "" {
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
	return &http.Client{Timeout: 15 * time.Second, Transport: tr}
}
