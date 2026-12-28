//go:build fakes

// Command az is the integration-suite stand-in for the Azure CLI.
// It talks to fake Entra and fake ARM through HTTPS_PROXY and SSL_CERT_FILE.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/dlebee/credential-vault/itest/standin/cloudhome"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	entraHost = "https://login.microsoftonline.com"
	armHost   = "https://management.azure.com"
	clientID  = "04b07795-8ddb-461a-bbee-02f9e1bf7b46"
	tenant    = "organizations"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "az: missing command")
		return 2
	}
	switch args[0] {
	case "version":
		return printJSON(map[string]string{"azure-cli": "2.94.1"})
	case "login":
		return login()
	case "rest":
		return rest(args[1:])
	case "logout":
		return logout()
	case "account":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "az: missing account subcommand")
			return 2
		}
		switch args[1] {
		case "show":
			return accountShow()
		case "list":
			return accountList()
		case "get-access-token":
			return accountToken(args[2:])
		case "clear":
			return logout()
		default:
			fmt.Fprintf(os.Stderr, "az: unknown account %s\n", args[1])
			return 2
		}
	case "aks":
		return aks(args[1:])
	case "--version":
		fmt.Println("kubelogin version 0.2.22")
		return 0
	default:
		fmt.Fprintf(os.Stderr, "az: unknown command %s\n", strings.Join(args, " "))
		return 2
	}
}

func logout() int {
	for _, dir := range azureDirs() {
		_ = os.Remove(filepath.Join(dir, "session"))
		_ = os.Remove(filepath.Join(dir, "token"))
	}
	return 0
}

func login() int {
	cli := httpClient()
	form := url.Values{
		"client_id": {clientID},
		"scope":     {"https://management.azure.com/.default offline_access openid profile"},
	}
	resp, err := cli.PostForm(entraHost+"/"+tenant+"/oauth2/v2.0/devicecode", form)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var dc struct {
		UserCode        string `json:"user_code"`
		DeviceCode      string `json:"device_code"`
		VerificationURI string `json:"verification_uri"`
		Message         string `json:"message"`
		Interval        int    `json:"interval"`
	}
	if err := json.Unmarshal(body, &dc); err != nil || dc.DeviceCode == "" {
		fmt.Fprintf(os.Stderr, "az login: device code: %s\n", body)
		return 1
	}
	msg := dc.Message
	if msg == "" {
		msg = fmt.Sprintf("To sign in, use a web browser to open the page %s and enter the code %s to authenticate.", dc.VerificationURI, dc.UserCode)
	}
	fmt.Fprintln(os.Stderr, msg)
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		tokForm := url.Values{
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			"client_id":   {clientID},
			"device_code": {dc.DeviceCode},
		}
		tr, err := cli.PostForm(entraHost+"/"+tenant+"/oauth2/v2.0/token", tokForm)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		tb, _ := io.ReadAll(tr.Body)
		tr.Body.Close()
		var tok struct {
			AccessToken string `json:"access_token"`
			Error       string `json:"error"`
		}
		_ = json.Unmarshal(tb, &tok)
		if tok.AccessToken != "" {
			if err := writeAuth(tok.AccessToken); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			fmt.Fprintln(os.Stdout, "[]")
			return 0
		}
		if tok.Error != "" && tok.Error != "authorization_pending" {
			fmt.Fprintf(os.Stderr, "az login: %s\n", tok.Error)
			return 1
		}
		time.Sleep(20 * time.Millisecond)
	}
	fmt.Fprintln(os.Stderr, "az login: timed out")
	return 1
}

func accountShow() int {
	if !signedIn() {
		fmt.Fprintln(os.Stderr, "Please run 'az login' to setup account.")
		return 1
	}
	return printJSON(map[string]any{
		"id":                "sub-a",
		"name":              "Subscription A",
		"state":             "Enabled",
		"tenantId":          "11111111-1111-1111-1111-111111111111",
		"tenantDisplayName": "Lab Tenant",
		"user": map[string]string{
			"name": "lab@example.com",
			"type": "user",
		},
	})
}

func accountList() int {
	if !signedIn() {
		fmt.Fprintln(os.Stderr, "Please run 'az login' to setup account.")
		return 1
	}
	body, code, err := armGET("/subscriptions?api-version=2020-01-01")
	if err != nil || code != 200 {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
		} else {
			fmt.Fprintf(os.Stderr, "az account list: HTTP %d %s\n", code, body)
		}
		return 1
	}
	var wrap struct {
		Value []map[string]any `json:"value"`
	}
	if err := json.Unmarshal(body, &wrap); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	out := make([]map[string]string, 0, len(wrap.Value))
	for _, v := range wrap.Value {
		id, _ := v["subscriptionId"].(string)
		name, _ := v["displayName"].(string)
		state, _ := v["state"].(string)
		out = append(out, map[string]string{"id": id, "name": name, "state": state})
	}
	return printJSON(out)
}

func aks(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "az aks: missing subcommand")
		return 2
	}
	switch args[0] {
	case "list":
		return aksList(args[1:])
	case "get-credentials":
		return aksGet(args[1:])
	default:
		fmt.Fprintf(os.Stderr, "az aks: unknown %s\n", args[0])
		return 2
	}
}

func aksList(args []string) int {
	sub := flagValue(args, "--subscription")
	if sub == "" {
		sub = "sub-a"
	}
	path := "/subscriptions/" + sub + "/providers/Microsoft.ContainerService/managedClusters?api-version=2024-01-01"
	body, code, err := armGET(path)
	if err != nil || code != 200 {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
		} else {
			fmt.Fprintf(os.Stderr, "az aks list: HTTP %d %s\n", code, body)
		}
		return 1
	}
	var wrap struct {
		Value []map[string]any `json:"value"`
	}
	if err := json.Unmarshal(body, &wrap); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	out := make([]map[string]any, 0, len(wrap.Value))
	for _, v := range wrap.Value {
		props, _ := v["properties"].(map[string]any)
		item := map[string]any{
			"name":              v["name"],
			"location":          v["location"],
			"id":                v["id"],
			"resourceGroup":     rgFromID(fmt.Sprint(v["id"])),
			"kubernetesVersion": "",
		}
		if props != nil {
			item["kubernetesVersion"] = props["kubernetesVersion"]
			item["currentKubernetesVersion"] = props["currentKubernetesVersion"]
		}
		out = append(out, item)
	}
	return printJSON(out)
}

func aksGet(args []string) int {
	name := flagValue(args, "--name")
	rg := flagValue(args, "--resource-group")
	file := flagValue(args, "--file")
	sub := flagValue(args, "--subscription")
	if sub == "" {
		sub = "sub-a"
	}
	if name == "" || rg == "" || file == "" {
		fmt.Fprintln(os.Stderr, "az aks get-credentials: missing flags")
		return 2
	}
	path := fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.ContainerService/managedClusters/%s/listClusterUserCredential?api-version=2024-01-01", sub, rg, name)
	body, code, err := armPOST(path)
	if err != nil || code != 200 {
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
		} else {
			fmt.Fprintf(os.Stderr, "az aks get-credentials: HTTP %d %s\n", code, body)
		}
		return 1
	}
	var wrap struct {
		Kubeconfigs []struct {
			Value string `json:"value"`
		} `json:"kubeconfigs"`
	}
	if err := json.Unmarshal(body, &wrap); err != nil || len(wrap.Kubeconfigs) == 0 {
		fmt.Fprintln(os.Stderr, "az aks get-credentials: missing kubeconfig")
		return 1
	}
	raw, err := base64.StdEncoding.DecodeString(wrap.Kubeconfigs[0].Value)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if caPath := strings.TrimSpace(os.Getenv("CV_ITEST_AKS_CA")); caPath != "" {
		pem, err := os.ReadFile(caPath)
		if err == nil {
			raw = rewriteCA(raw, pem)
		}
	}
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func rewriteCA(kube, pem []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(pem)
	lines := strings.Split(string(kube), "\n")
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "certificate-authority-data:") {
			indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
			lines[i] = indent + "certificate-authority-data: " + enc
		}
	}
	return []byte(strings.Join(lines, "\n"))
}

func armGET(path string) ([]byte, int, error) {
	return armDo(http.MethodGet, path)
}

func armPOST(path string) ([]byte, int, error) {
	return armDo(http.MethodPost, path)
}

func armDo(method, path string) ([]byte, int, error) {
	tok, err := readToken()
	if err != nil {
		return nil, 0, fmt.Errorf("not signed in")
	}
	req, err := http.NewRequest(method, armHost+path, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	resp, err := httpClient().Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return body, resp.StatusCode, nil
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
	return &http.Client{Transport: tr, Timeout: 20 * time.Second}
}

func signedIn() bool {
	_, err := readToken()
	return err == nil
}

func configDir() string {
	if d := strings.TrimSpace(os.Getenv("AZURE_CONFIG_DIR")); d != "" {
		_ = os.MkdirAll(d, 0o700)
		return d
	}
	return "."
}

// azureDirs lists config directories the Azure daemon and kubed can both
// see. The Azure daemon sets AZURE_CONFIG_DIR next to its control socket.
// kubed runs az with no such variable, so the stand-in looks only inside
// this guest's run and data directories.
// azureDirs is where the Azure login is: AZURE_CONFIG_DIR when set (the
// Azure daemon), else the Azure CLI plugin's data folder, which is what the
// real az env (AZURE_CONFIG_DIR=$DATA/cli/azure) names for any caller.
func azureDirs() []string {
	if d := strings.TrimSpace(os.Getenv("AZURE_CONFIG_DIR")); d != "" {
		return []string{d}
	}
	if home := cloudhome.Home(); home != "" {
		return []string{filepath.Join(home, ".azure")}
	}
	return nil
}

func writeAuth(token string) error {
	dir := configDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "token"), []byte(token), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "session"), []byte("ok\n"), 0o600); err != nil {
		return err
	}
	return nil
}

func readToken() ([]byte, error) {
	for _, dir := range azureDirs() {
		b, err := os.ReadFile(filepath.Join(dir, "token"))
		if err == nil && len(strings.TrimSpace(string(b))) > 0 {
			return b, nil
		}
	}
	return nil, fmt.Errorf("not signed in")
}

func flagValue(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(a, name+"=") {
			return strings.TrimPrefix(a, name+"=")
		}
	}
	return ""
}

func rgFromID(id string) string {
	parts := strings.Split(id, "/")
	for i, p := range parts {
		if strings.EqualFold(p, "resourceGroups") && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return ""
}

func printJSON(v any) int {
	enc := json.NewEncoder(os.Stdout)
	if err := enc.Encode(v); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// accountToken answers az account get-access-token, only for Azure
// DevOps, the one resource the vault's Git integration asks for.
func accountToken(args []string) int {
	if !signedIn() {
		fmt.Fprintln(os.Stderr, "Please run 'az login' to setup account.")
		return 1
	}
	resource := ""
	for i, a := range args {
		if a == "--resource" && i+1 < len(args) {
			resource = args[i+1]
		}
	}
	if resource != "499b84ac-1321-427f-aa17-267ca6975798" {
		fmt.Fprintf(os.Stderr, "az: get-access-token for %q is not in the stand-in\n", resource)
		return 1
	}
	exp := time.Now().Add(time.Hour)
	return printJSON(map[string]any{
		"accessToken": "az-devops-lab-token",
		"expires_on":  exp.Unix(),
		"tokenType":   "Bearer",
	})
}

// rest answers the two Azure DevOps calls Azure CLI makes to list the
// account's organizations, with Azure DevOps' resource only.
func rest(args []string) int {
	if !signedIn() {
		fmt.Fprintln(os.Stderr, "Please run 'az login' to setup account.")
		return 1
	}
	url, resource := "", ""
	for i, a := range args {
		if i+1 < len(args) && a == "--url" {
			url = args[i+1]
		}
		if i+1 < len(args) && a == "--resource" {
			resource = args[i+1]
		}
	}
	if resource != "499b84ac-1321-427f-aa17-267ca6975798" {
		fmt.Fprintf(os.Stderr, "az rest: resource %q is not in the stand-in\n", resource)
		return 1
	}
	switch {
	case strings.HasPrefix(url, "https://app.vssps.visualstudio.com/_apis/profile/profiles/me"):
		return printJSON(map[string]any{"id": "0b9a8f63-1111-4222-8333-944455556666"})
	case strings.HasPrefix(url, "https://app.vssps.visualstudio.com/_apis/accounts?memberId=0b9a8f63-1111-4222-8333-944455556666"):
		return printJSON(map[string]any{"value": []map[string]string{{"accountName": "Contoso-Lab"}, {"accountName": "fabrikam"}}})
	}
	fmt.Fprintf(os.Stderr, "az rest: %s is not in the stand-in\n", url)
	return 1
}
