// Command azstandin is a test stand-in for the Azure CLI and kubelogin.
// Tests build it and put it on PATH as az (and optionally kubelogin).
// It never talks to the real Azure APIs.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "azstandin: missing command")
		return 2
	}
	switch args[0] {
	case "version":
		return printJSON(map[string]string{"azure-cli": envOr("CV_AZ_STANDIN_VERSION", "2.94.1")})
	case "login":
		return login()
	case "account":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "azstandin: missing account subcommand")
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
			fmt.Fprintf(os.Stderr, "azstandin: unknown account %s\n", args[1])
			return 2
		}
	case "rest":
		return rest(args[1:])
	case "aks":
		return aks(args[1:])
	case "get-token":
		return kubeloginToken(args[1:])
	case "logout":
		return logout()
	case "--version":
		fmt.Println("kubelogin version", envOr("CV_KUBELOGIN_STANDIN_VERSION", "0.2.22"))
		return 0
	default:
		fmt.Fprintf(os.Stderr, "azstandin: unknown command %s\n", strings.Join(args, " "))
		return 2
	}
}

func login() int {
	url := envOr("CV_AZ_STANDIN_URL", "https://microsoft.com/devicelogin")
	code := envOr("CV_AZ_STANDIN_CODE", "LABCODE1")
	fmt.Fprintf(os.Stderr, "To sign in, use a web browser to open the page %s and enter the code %s to authenticate.\n", url, code)
	approve := os.Getenv("CV_AZ_STANDIN_APPROVE")
	if approve == "" {
		approve = filepath.Join(configDir(), "approve")
	}
	// Engine tests cannot set extra env on the daemon, so a missing
	// CV_AZ_STANDIN_HOLD means complete shortly after the code is printed.
	hold := os.Getenv("CV_AZ_STANDIN_HOLD") == "1"
	if !hold {
		time.Sleep(40 * time.Millisecond)
		_ = os.WriteFile(approve, []byte("ok\n"), 0o600)
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(approve); err == nil {
			if err := os.WriteFile(filepath.Join(configDir(), "session"), []byte("ok\n"), 0o600); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			if err := writeProfile(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			fmt.Fprintln(os.Stdout, "[]")
			return 0
		}
		time.Sleep(20 * time.Millisecond)
	}
	fmt.Fprintln(os.Stderr, "azstandin: login timed out")
	return 1
}

// writeProfile is the azureProfile.json az keeps after a sign-in.
func writeProfile() error {
	const tenant = "11111111-1111-1111-1111-111111111111"
	raw, err := json.Marshal(map[string]any{"subscriptions": []map[string]any{{
		"id": "sub-a", "name": "Subscription A", "state": "Enabled", "isDefault": true,
		"tenantId": tenant, "homeTenantId": tenant, "environmentName": "AzureCloud",
		"user": map[string]string{"name": envOr("CV_AZ_STANDIN_ACCOUNT", "lab@example.com"), "type": "user"},
	}}})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(configDir(), "azureProfile.json"), raw, 0o600)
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
		"tenantDisplayName": envOr("CV_AZ_STANDIN_TENANT", "Lab Tenant"),
		"user": map[string]string{
			"name": envOr("CV_AZ_STANDIN_ACCOUNT", "lab@example.com"),
			"type": "user",
		},
	})
}

func accountList() int {
	if !signedIn() {
		fmt.Fprintln(os.Stderr, "Please run 'az login' to setup account.")
		return 1
	}
	return printJSON([]map[string]string{
		{"id": "sub-a", "name": "Subscription A", "state": "Enabled"},
		{"id": "sub-b", "name": "Subscription B", "state": "Enabled"},
	})
}

func logout() int {
	_ = os.Remove(filepath.Join(configDir(), "session"))
	_ = os.Remove(filepath.Join(configDir(), "approve"))
	_ = os.Remove(filepath.Join(configDir(), "azureProfile.json"))
	return 0
}

func signedIn() bool {
	_, err := os.Stat(filepath.Join(configDir(), "session"))
	return err == nil
}

// configDir is az's own: AZURE_CONFIG_DIR when set, else ~/.azure, the
// vault's shared home (what the Azure daemon and kubed both use).
func configDir() string {
	if d := strings.TrimSpace(os.Getenv("AZURE_CONFIG_DIR")); d != "" {
		_ = os.MkdirAll(d, 0o700)
		return d
	}
	if home := strings.TrimSpace(os.Getenv("HOME")); home != "" {
		d := filepath.Join(home, ".azure")
		_ = os.MkdirAll(d, 0o700)
		return d
	}
	return "."
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func printJSON(v any) int {
	enc := json.NewEncoder(os.Stdout)
	if err := enc.Encode(v); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

// accountToken answers az account get-access-token for Azure DevOps, which
// the vault's Git integration asks for, and for AKS, which kubelogin asks
// for.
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
	if resource == aksServerID {
		return printJSON(map[string]any{
			"accessToken": besideMe("aks-token", "aks-lab"),
			"expires_on":  time.Now().Add(time.Hour).Unix(),
			"tokenType":   "Bearer",
		})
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

// aksServerID is the AKS server application, the audience of an AKS token.
const aksServerID = "6dae42f8-4368-4678-94ff-3960e28e3630"

// besideMe reads a file the test put next to the stand-in, or gives
// fallback when there is none.
func besideMe(name, fallback string) string {
	exe, err := os.Executable()
	if err != nil {
		return fallback
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(exe), name))
	if err != nil {
		return fallback
	}
	return strings.TrimSpace(string(raw))
}

func flagValue(args []string, flag string) string {
	for i, a := range args {
		if a == flag && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// aks answers az aks list (one cluster, in the first subscription) and az
// aks get-credentials, which writes the kubeconfig the test put next to
// the stand-in as aks-kubeconfig.yaml.
func aks(args []string) int {
	if !signedIn() {
		fmt.Fprintln(os.Stderr, "Please run 'az login' to setup account.")
		return 1
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "azstandin: missing aks subcommand")
		return 2
	}
	switch args[0] {
	case "list":
		if flagValue(args, "--subscription") != "sub-a" {
			return printJSON([]any{})
		}
		return printJSON([]map[string]string{{
			"name": "aks-prod", "location": "eastus", "resourceGroup": "rg-prod", "kubernetesVersion": "1.33.2",
			"id": "/subscriptions/sub-a/resourceGroups/rg-prod/providers/Microsoft.ContainerService/managedClusters/aks-prod",
		}})
	case "get-credentials":
		kube := besideMe("aks-kubeconfig.yaml", "")
		path := flagValue(args, "--file")
		if kube == "" || path == "" {
			fmt.Fprintln(os.Stderr, "azstandin: no aks-kubeconfig.yaml next to the stand-in, or no --file")
			return 1
		}
		if err := os.WriteFile(path, []byte(kube+"\n"), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(os.Stderr, "azstandin: unknown aks %s\n", args[0])
	return 2
}

// kubeloginToken plays kubelogin get-token, for the one way the vault
// runs it: --login azurecli with the AKS server id. Like kubelogin, it
// asks the az on PATH for the token, in the environment it was given, and
// prints an ExecCredential, with a warning beside it.
func kubeloginToken(args []string) int {
	if flagValue(args, "--login") != "azurecli" || flagValue(args, "--server-id") != aksServerID {
		fmt.Fprintf(os.Stderr, "kubelogin stand-in: unexpected arguments %s\n", strings.Join(args, " "))
		return 2
	}
	for _, a := range args {
		switch a {
		case "--login", "azurecli", "--server-id", aksServerID:
		default:
			fmt.Fprintf(os.Stderr, "kubelogin stand-in: unexpected argument %s\n", a)
			return 2
		}
	}
	out, err := exec.Command("az", "account", "get-access-token", "--resource", aksServerID).Output()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error: failed to get token: az is not signed in, or is not on PATH")
		return 1
	}
	var tok struct {
		AccessToken string `json:"accessToken"`
		ExpiresOn   int64  `json:"expires_on"`
	}
	if err := json.Unmarshal(out, &tok); err != nil || tok.AccessToken == "" {
		fmt.Fprintln(os.Stderr, "Error: az gave no token")
		return 1
	}
	fmt.Fprintln(os.Stderr, "W1227 kubelogin stand-in: a warning on the other output")
	return printJSON(map[string]any{
		"kind":       "ExecCredential",
		"apiVersion": "client.authentication.k8s.io/v1beta1",
		"spec":       map[string]any{"interactive": false},
		"status": map[string]any{
			"expirationTimestamp": time.Unix(tok.ExpiresOn, 0).UTC().Format(time.RFC3339),
			"token":               tok.AccessToken,
		},
	})
}
