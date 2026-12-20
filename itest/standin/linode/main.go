//go:build fakes

// Command linode-cli is the integration-suite wrapper around the Linode
// plugin stand-in. It points HOME at the signed-in config kubed cannot see,
// and it answers kubeconfig-view from the fake Linode API.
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
	if len(args) >= 2 && args[0] == "lke" && args[1] == "kubeconfig-view" {
		return kubeconfigView(args[2:])
	}
	return execBin("linode-cli-bin", args)
}

func prepareHome() {
	if home := strings.TrimSpace(os.Getenv("HOME")); home != "" {
		if _, err := os.Stat(filepath.Join(home, ".config", "linode-cli")); err == nil {
			return
		}
	}
	home := cloudhome.Home()
	if home == "" {
		return
	}
	_ = os.Setenv("HOME", home)
}

func kubeconfigView(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "standin: missing cluster id")
		return 2
	}
	id := args[0]
	token, err := readToken()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	raw, err := apiGET("/v4/lke/clusters/"+id+"/kubeconfig", token)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var obj struct {
		Kubeconfig string `json:"kubeconfig"`
	}
	if err := json.Unmarshal(raw, &obj); err != nil || obj.Kubeconfig == "" {
		fmt.Fprintln(os.Stderr, "standin: kubeconfig")
		return 1
	}
	enc := json.NewEncoder(os.Stdout)
	_ = enc.Encode([]map[string]string{{"kubeconfig": obj.Kubeconfig}})
	return 0
}

func readToken() (string, error) {
	prepareHome()
	home := strings.TrimSpace(os.Getenv("HOME"))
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

func apiGET(path, token string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, "https://api.linode.com"+path, nil)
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
