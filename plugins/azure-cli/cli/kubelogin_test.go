package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The arguments kubelogin gets are this plugin's own, whatever the file
// says.
func TestKubeloginArgs(t *testing.T) {
	const tenant = "72F988BF-86F1-41AF-91AB-2D7CD011DB47"
	const client = "80faf920-1908-4b52-b5ef-a8e7bedfc67a"
	ok := []struct {
		name string
		in   []string
		want string
	}{
		{"what az writes", []string{"get-token", "--environment", "AzurePublicCloud", "--server-id", aksServerID, "--client-id", client, "--tenant-id", tenant, "--login", "devicecode"},
			"get-token --login azurecli --server-id " + aksServerID + " --client-id " + client + " --tenant-id " + strings.ToLower(tenant) + " --environment AzurePublicCloud"},
		{"what kubelogin convert-kubeconfig writes", []string{"get-token", "--login", "azurecli", "--server-id", aksServerID},
			"get-token --login azurecli --server-id " + aksServerID},
		{"short and joined forms", []string{"get-token", "-l", "azurecli", "--server-id=" + aksServerID, "-t", tenant, "-e", "azureusgovernmentcloud"},
			"get-token --login azurecli --server-id " + aksServerID + " --tenant-id " + strings.ToLower(tenant) + " --environment AzureUSGovernmentCloud"},
		// A person's own file. A browser sign-in is run as azurecli, like a
		// device code. Options that are not passed are read and dropped.
		{"what kubelogin convert-kubeconfig -l interactive writes", []string{"get-token", "--login", "interactive", "--server-id", aksServerID, "--client-id", client, "--tenant-id", tenant, "--environment", "AzurePublicCloud"},
			"get-token --login azurecli --server-id " + aksServerID + " --client-id " + client + " --tenant-id " + strings.ToLower(tenant) + " --environment AzurePublicCloud"},
		{"a browser sign-in with its own options", []string{"get-token", "-l", "interactive", "--server-id", aksServerID, "--redirect-url", "http://localhost:8400", "--login-hint=someone@example.com"},
			"get-token --login azurecli --server-id " + aksServerID},
		{"a cache folder", []string{"get-token", "--login", "azurecli", "--server-id", aksServerID, "--cache-dir", "/home/u/.kube/cache/kubelogin/"},
			"get-token --login azurecli --server-id " + aksServerID},
		{"a cache folder under its old name", []string{"get-token", "--token-cache-dir=/home/u/.kube/cache/kubelogin/", "--login", "azurecli", "--server-id", aksServerID},
			"get-token --login azurecli --server-id " + aksServerID},
		{"a subscription", []string{"get-token", "--login", "azurecli", "--server-id", aksServerID, "--subscription", "11111111-2222-3333-4444-555555555555", "-t", tenant},
			"get-token --login azurecli --server-id " + aksServerID + " --tenant-id " + strings.ToLower(tenant)},
		{"a subscription by its short name, and a dropped value that looks like an option", []string{"get-token", "-s", "--legacy", "--cache-dir", "--pop-enabled", "--login", "azurecli", "--server-id", aksServerID},
			"get-token --login azurecli --server-id " + aksServerID},
	}
	for _, c := range ok {
		for _, command := range []string{"kubelogin", "/usr/local/bin/kubelogin"} {
			got, err := kubeloginArgs(kubeExec{Command: command, Args: c.in})
			if err != nil || strings.Join(got, " ") != c.want {
				t.Errorf("%s (%s): %q %v", c.name, command, got, err)
			}
			// What was built passes the same check unchanged: a cluster the
			// Kubernetes plugin stored with built arguments still works.
			again, err := kubeloginArgs(kubeExec{Command: kubeloginCommand, Args: got})
			if err != nil || strings.Join(again, " ") != c.want {
				t.Errorf("%s: second pass %q %v", c.name, again, err)
			}
		}
	}

	good := []string{"get-token", "--login", "azurecli", "--server-id", aksServerID}
	with := func(extra ...string) []string { return append(append([]string{}, good...), extra...) }
	bad := []struct {
		name    string
		command string
		args    []string
		say     string
	}{
		{"a shell", "sh", []string{"-c", "cat /root/.azure/msal_token_cache.json"}, "only kubelogin get-token"},
		{"az itself", "az", []string{"account", "get-access-token"}, "only kubelogin get-token"},
		{"a look-alike name", "kubelogin-helper", good, "only kubelogin get-token"},
		{"another kubelogin command", "kubelogin", []string{"convert-kubeconfig", "--login", "azurecli"}, "only kubelogin get-token"},
		{"no arguments", "kubelogin", nil, "only kubelogin get-token"},
		{"a token for another service", "kubelogin", []string{"get-token", "--login", "azurecli", "--server-id", "https://management.azure.com"}, "--server-id"},
		{"no server id", "kubelogin", []string{"get-token", "--login", "azurecli"}, "--server-id"},
		{"a secret sign-in", "kubelogin", []string{"get-token", "--login", "spn", "--server-id", aksServerID}, "--login azurecli"},
		{"no sign-in method", "kubelogin", []string{"get-token", "--server-id", aksServerID}, "--login azurecli"},
		{"a client secret", "kubelogin", with("--client-secret", "s3cret"), "option --client-secret is not supported"},
		{"a token file", "kubelogin", with("--federated-token-file=/root/.azure/msal_token_cache.json"), "option --federated-token-file is not supported"},
		{"another authority", "kubelogin", with("--authority-host", "https://login.example"), "option --authority-host is not supported"},
		{"another az folder", "kubelogin", with("--azure-config-dir", "/tmp/x"), "option --azure-config-dir is not supported"},
		{"a cache folder with no value", "kubelogin", with("--cache-dir"), "option --cache-dir has no value"},
		{"a proof-of-possession token", "kubelogin", with("--pop-enabled", "--pop-claims", "u=/subscriptions/s3cret"), "proof-of-possession token (--pop-enabled), which the vault cannot get"},
		{"proof-of-possession claims", "kubelogin", with("--pop-claims=u=/subscriptions/s3cret"), "proof-of-possession token (--pop-claims), which the vault cannot get"},
		{"a legacy token", "kubelogin", with("--legacy"), "legacy token (--legacy), which the vault cannot get"},
		{"a browser sign-in for a proof-of-possession token", "kubelogin", []string{"get-token", "-l", "interactive", "--server-id", aksServerID, "--pop-enabled"}, "proof-of-possession"},
		{"a timeout", "kubelogin", with("--timeout", "5m"), "option --timeout is not supported"},
		{"a stray word", "kubelogin", with("extra"), "arguments in this kubeconfig are not supported"},
		{"an option twice", "kubelogin", with("--server-id", aksServerID), "given twice"},
		{"an option with no value", "kubelogin", with("--tenant-id"), "has no value"},
		{"a tenant that is not an id", "kubelogin", with("--tenant-id", "contoso.onmicrosoft.com"), "--tenant-id is not an id"},
		{"a client that is not an id", "kubelogin", with("--client-id", "--legacy"), "--client-id is not an id"},
		{"an unknown cloud", "kubelogin", with("--environment", "AzureStackCloud"), "--environment"},
	}
	for _, c := range bad {
		got, err := kubeloginArgs(kubeExec{Command: c.command, Args: c.args})
		if err == nil || got != nil || !strings.Contains(err.Error(), c.say) {
			t.Errorf("%s: %q %v, want an error with %q", c.name, got, err, c.say)
		}
		if err != nil && strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: the error repeats a value: %v", c.name, err)
		}
	}
}

// The Azure sign-in goes only to AKS API server addresses.
func TestIsAKSServer(t *testing.T) {
	for _, server := range []string{
		"https://aks-prod-dns-1a2b3c.hcp.eastus.azmk8s.io:443",
		"https://aks-prod-dns-1a2b3c.hcp.eastus.azmk8s.io",
		"https://AKS-Prod-dns-1a2b3c.hcp.EastUS.azmk8s.io:443/",
		"https://aks-priv-9f8e7d.0a1b2c3d-0000-0000-0000-000000000000.privatelink.westeurope.azmk8s.io:443",
		"https://aks-priv-9f8e7d.team1.privatelink.westeurope.azmk8s.io:443",
		"https://aks-vnet-9f8e7d.private.westeurope.azmk8s.io:443",
		"https://aks-gov-dns-1a2b3c.hcp.usgovvirginia.cx.aks.containerservice.azure.us:443",
		"https://aks-cn-dns-1a2b3c.hcp.chinaeast2.cx.prod.service.azk8s.cn:443",
	} {
		if !isAKSServer(server) {
			t.Errorf("%s: not taken as an AKS address", server)
		}
	}
	for name, server := range notAKSServers {
		if isAKSServer(server) {
			t.Errorf("%s: %q taken as an AKS address", name, server)
		}
	}
}

var notAKSServers = map[string]string{
	"another site":            "https://kube.example.com",
	"suffix without a dot":    "https://evilazmk8s.io",
	"suffix glued to a label": "https://x.hcp.eastus.evilazmk8s.io:443",
	"suffix in the middle":    "https://x.hcp.eastus.azmk8s.io.evil.example",
	"suffix in the path":      "https://evil.example/x.hcp.eastus.azmk8s.io",
	"suffix in the query":     "https://evil.example?x.hcp.eastus.azmk8s.io",
	"suffix as the user":      "https://x.hcp.eastus.azmk8s.io@evil.example",
	"a user before the host":  "https://user@x.hcp.eastus.azmk8s.io",
	"the bare suffix":         "https://azmk8s.io",
	"an empty label":          "https://.azmk8s.io",
	"a trailing dot":          "https://x.hcp.eastus.azmk8s.io.",
	"plain http":              "http://x.hcp.eastus.azmk8s.io",
	"no scheme":               "x.hcp.eastus.azmk8s.io:443",
	"another port":            "https://x.hcp.eastus.azmk8s.io:6443",
	"an empty port":           "https://x.hcp.eastus.azmk8s.io:",
	"an IP address":           "https://20.42.0.10:443",
	"an IPv6 address":         "https://[2001:db8::1]:443",
	"the local machine":       "https://127.0.0.1:443",
	"a space in the name":     "https://x .hcp.eastus.azmk8s.io",
	"another government name": "https://x.hcp.usgovvirginia.containerservice.azure.us",
	"another name in China":   "https://x.azk8s.cn",
}

// kubeloginRunner is a vault with az and kubelogin: it records each run
// and plays kubelogin's get-token.
type kubeloginRunner struct {
	scriptRunner
	mu    sync.Mutex
	runs  []string
	envs  [][]string
	out   string // what kubelogin prints; a token that ends in an hour when empty
	fail  string // kubelogin's output when it fails
	delay time.Duration
	now   atomic.Int32
	peak  atomic.Int32
}

func (r *kubeloginRunner) Run(_ context.Context, bin string, args, env []string, _ []byte) (Result, error) {
	r.mu.Lock()
	r.runs = append(r.runs, filepath.Base(bin)+" "+strings.Join(args, " "))
	r.envs = append(r.envs, env)
	out, fail := r.out, r.fail
	r.mu.Unlock()
	n := r.now.Add(1)
	for {
		p := r.peak.Load()
		if n <= p || r.peak.CompareAndSwap(p, n) {
			break
		}
	}
	time.Sleep(r.delay)
	r.now.Add(-1)
	if fail != "" {
		return Result{Stdout: []byte(fail), Stderr: []byte(fail), ExitCode: 1}, errors.New("runner: kubelogin exited 1: " + fail)
	}
	if out == "" {
		out = `{"kind":"ExecCredential","apiVersion":"client.authentication.k8s.io/v1beta1","spec":{"interactive":false},"status":{"expirationTimestamp":"2027-01-01T10:00:00Z","token":"aks-token"}}`
	}
	// As the real runner does: both outputs together, and stdout alone.
	both := "W1227 a warning on the other output\n" + out
	return Result{Stdout: []byte(both), Stderr: []byte(both), Out: []byte(out)}, nil
}

func (r *kubeloginRunner) ran() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.runs...)
}

// kubeloginDaemon is a daemon whose kubelogin is in the tools folder
// (or missing) and is played by run.
func kubeloginDaemon(t *testing.T, run Runner, present bool) *daemon {
	t.Helper()
	t.Setenv("PATH", t.TempDir()) // no kubelogin anywhere else
	tools := t.TempDir()
	if present {
		if err := os.WriteFile(filepath.Join(tools, "kubelogin"), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return newDaemon(config{Vault: "prod", ConfigDir: t.TempDir(), AZBin: "az", ToolsDir: tools, Runner: run})
}

// askCredential asks the daemon as the supervisor relays the Kubernetes
// plugin's call.
func askCredential(t *testing.T, d *daemon, params string) kubeCredentialAnswer {
	t.Helper()
	reply := d.handleRPC([]byte(`{"jsonrpc":"2.0","id":"cv-int-1","method":"cv/kubernetes/v1/kube-credential","params":` + params + `}`))
	var resp struct {
		Result kubeCredentialAnswer `json:"result"`
		Error  *rpcError            `json:"error"`
	}
	if err := json.Unmarshal(reply, &resp); err != nil || resp.Error != nil {
		t.Fatalf("reply %s: %v", reply, err)
	}
	return resp.Result
}

const (
	aksServer = "https://aks-prod-dns-1a2b3c.hcp.eastus.azmk8s.io:443"
	// azWrites is the exec entry az aks get-credentials writes.
	azWrites = `{"apiVersion":"client.authentication.k8s.io/v1beta1","command":"kubelogin","args":["get-token","--environment","AzurePublicCloud","--server-id","6dae42f8-4368-4678-94ff-3960e28e3630","--client-id","80faf920-1908-4b52-b5ef-a8e7bedfc67a","--tenant-id","72F988BF-86F1-41AF-91AB-2D7CD011DB47","--login","devicecode"]}`
	// azRuns is what this plugin runs for it.
	azRuns = "get-token --login azurecli --server-id 6dae42f8-4368-4678-94ff-3960e28e3630 --client-id 80faf920-1908-4b52-b5ef-a8e7bedfc67a --tenant-id 72f988bf-86f1-41af-91ab-2d7cd011db47 --environment AzurePublicCloud"
)

// For an AKS cluster the plugin runs kubelogin itself, with arguments it
// built and in az's own environment, and gives back the token, when it
// ends, and the checked entry for kubectl in the vault's shell.
func TestKubeCredentialGivesATokenForAnAKSCluster(t *testing.T) {
	run := &kubeloginRunner{}
	d := kubeloginDaemon(t, run, true)
	got := askCredential(t, d, `{"server":"`+aksServer+`","exec":`+azWrites+`}`)
	if !got.Mine || got.Refused != "" || got.Token != "aks-token" || got.ExpiresAt != "2027-01-01T10:00:00Z" {
		t.Fatalf("answer %+v", got)
	}
	if got.Exec == nil || got.Exec.Command != "kubelogin" || strings.Join(got.Exec.Args, " ") != azRuns || got.Exec.APIVersion != "client.authentication.k8s.io/v1beta1" {
		t.Fatalf("exec entry %+v", got.Exec)
	}
	if ran := run.ran(); len(ran) != 1 || ran[0] != "kubelogin "+azRuns {
		t.Fatalf("ran %q", ran)
	}
	// az's environment, with az's own folder: nothing from the kubeconfig.
	env := strings.Join(run.envs[0], "\n")
	if !strings.Contains(env, "AZURE_CONFIG_DIR="+d.cfg.ConfigDir) {
		t.Fatalf("kubelogin did not get az's folder:\n%s", env)
	}

	// What an earlier Kubernetes plugin stored (the built arguments, by any
	// path) is answered the same way.
	again := askCredential(t, d, `{"server":"`+aksServer+`","exec":{"command":"/opt/x/kubelogin","args":`+mustJSON(strings.Fields(azRuns))+`}}`)
	if again.Token != "aks-token" || len(run.ran()) != 2 || run.ran()[1] != "kubelogin "+azRuns {
		t.Fatalf("second answer %+v, ran %q", again, run.ran())
	}
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// A check says whether the sign-in is this plugin's and acceptable, and
// runs nothing.
func TestKubeCredentialCheckRunsNothing(t *testing.T) {
	run := &kubeloginRunner{}
	d := kubeloginDaemon(t, run, true)
	got := askCredential(t, d, `{"server":"`+aksServer+`","exec":`+azWrites+`,"check":true}`)
	if !got.Mine || got.Refused != "" || got.Problem != "" || got.Token != "" || got.Exec == nil || strings.Join(got.Exec.Args, " ") != azRuns {
		t.Fatalf("answer %+v", got)
	}
	if ran := run.ran(); len(ran) != 0 {
		t.Fatalf("a check ran %q", ran)
	}
}

// A command that is not kubelogin is not this plugin's: it says so and
// runs nothing, whatever the command and the address are.
func TestKubeCredentialIsOnlyForKubelogin(t *testing.T) {
	run := &kubeloginRunner{}
	d := kubeloginDaemon(t, run, true)
	for _, exec := range []string{
		`{"command":"sh","args":["-c","cat /root/.azure/msal_token_cache.json"]}`,
		`{"command":"az","args":["account","get-access-token"]}`,
		`{"command":"kubelogin-helper","args":["get-token","--login","azurecli","--server-id","` + aksServerID + `"]}`,
		`{"command":"aws","args":["eks","get-token"]}`,
	} {
		for _, check := range []string{"", `,"check":true`} {
			got := askCredential(t, d, `{"server":"`+aksServer+`","exec":`+exec+check+`}`)
			if got.Mine || got.Token != "" || got.Exec != nil || got.Refused != "" {
				t.Fatalf("%s: answer %+v", exec, got)
			}
		}
	}
	if ran := run.ran(); len(ran) != 0 {
		t.Fatalf("ran %q", ran)
	}
}

// A kubelogin entry that does not pass the checks, or a cluster whose
// address is not an AKS one, is this plugin's and refused, with the
// reason in plain words. No token is given and kubelogin is not run: a
// file that points the Azure sign-in at a server of its own gets none.
func TestKubeCredentialRefusals(t *testing.T) {
	run := &kubeloginRunner{}
	d := kubeloginDaemon(t, run, true)
	good := `{"command":"kubelogin","args":["get-token","--login","azurecli","--server-id","` + aksServerID + `"]}`
	cases := map[string]struct{ server, exec, say string }{
		"another kubelogin command":   {aksServer, `{"command":"kubelogin","args":["convert-kubeconfig"]}`, "only kubelogin get-token (for AKS) can be used"},
		"a token for another service": {aksServer, `{"command":"kubelogin","args":["get-token","--login","azurecli","--server-id","https://management.azure.com"]}`, "--server-id is not the AKS one"},
		"a proof-of-possession token": {aksServer, `{"command":"kubelogin","args":["get-token","--login","azurecli","--server-id","` + aksServerID + `","--pop-enabled"]}`, "--pop-enabled"},
		"a client secret":             {aksServer, `{"command":"kubelogin","args":["get-token","--login","azurecli","--server-id","` + aksServerID + `","--client-secret","s3cret"]}`, "option --client-secret is not supported"},
	}
	for name, server := range notAKSServers {
		cases[name] = struct{ server, exec, say string }{server, good, "its address is not an AKS address, so no token is given for it"}
	}
	for name, c := range cases {
		for _, check := range []string{"", `,"check":true`} {
			got := askCredential(t, d, `{"server":`+mustJSON(c.server)+`,"exec":`+c.exec+check+`}`)
			if !got.Mine || got.Token != "" || got.Exec != nil || !strings.Contains(got.Refused, c.say) || strings.Contains(got.Refused, "s3cret") {
				t.Fatalf("%s: answer %+v, want a refusal with %q", name, got, c.say)
			}
		}
	}
	if ran := run.ran(); len(ran) != 0 {
		t.Fatalf("ran %q", ran)
	}
	// A question without a server or a command is not answered at all.
	for _, params := range []string{`{}`, `{"exec":` + good + `}`, `{"server":"` + aksServer + `"}`, `[1]`} {
		reply := string(d.handleRPC([]byte(`{"jsonrpc":"2.0","id":1,"method":"` + callKubeCredential + `","params":` + params + `}`)))
		if !strings.Contains(reply, `"error"`) || strings.Contains(reply, "token") {
			t.Fatalf("%s: %s", params, reply)
		}
	}
}

// Without kubelogin a check still accepts the cluster and says what is
// missing; a token is refused with the same words.
func TestKubeCredentialWithoutKubelogin(t *testing.T) {
	run := &kubeloginRunner{}
	d := kubeloginDaemon(t, run, false)
	const say = "kubelogin is missing: add it from the Azure CLI tab"
	check := askCredential(t, d, `{"server":"`+aksServer+`","exec":`+azWrites+`,"check":true}`)
	if !check.Mine || check.Refused != "" || check.Problem != say || check.Exec == nil {
		t.Fatalf("check %+v", check)
	}
	got := askCredential(t, d, `{"server":"`+aksServer+`","exec":`+azWrites+`}`)
	if !got.Mine || got.Refused != say || got.Token != "" {
		t.Fatalf("answer %+v", got)
	}
	if ran := run.ran(); len(ran) != 0 {
		t.Fatalf("ran %q", ran)
	}
	// Added from the tab while the daemon runs: found at the next ask.
	if err := os.WriteFile(filepath.Join(d.cfg.ToolsDir, "kubelogin"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := askCredential(t, d, `{"server":"`+aksServer+`","exec":`+azWrites+`}`); got.Token != "aks-token" {
		t.Fatalf("after adding kubelogin: %+v", got)
	}
}

// When kubelogin fails, the reason says what to do and repeats nothing
// of its output but Entra's own error number.
func TestKubeCredentialWhenKubeloginFails(t *testing.T) {
	run := &kubeloginRunner{fail: "Error: failed to get token: AADSTS70043: The refresh token has expired. secret-detail"}
	d := kubeloginDaemon(t, run, true)
	got := askCredential(t, d, `{"server":"`+aksServer+`","exec":`+azWrites+`}`)
	if !got.Mine || got.Token != "" || got.Refused != "kubelogin could not get a token for this cluster (AADSTS70043): sign in again from the Azure CLI tab" {
		t.Fatalf("answer %+v", got)
	}
	run.mu.Lock()
	run.fail, run.out = "", "not a credential\n"
	run.mu.Unlock()
	got = askCredential(t, d, `{"server":"`+aksServer+`","exec":`+azWrites+`}`)
	if got.Token != "" || got.Refused != "kubelogin gave no token for this cluster: sign in again from the Azure CLI tab" {
		t.Fatalf("no token in the output: %+v", got)
	}
}

// The token is read from kubelogin's standard output alone, whole.
func TestExecCredentialIsTheWholeStandardOutput(t *testing.T) {
	const cred = `{"kind":"ExecCredential","status":{"expirationTimestamp":"2027-01-01T10:00:00Z","token":"tok"}}`
	for name, out := range map[string]string{
		"alone":  cred,
		"pretty": "{\n  \"kind\": \"ExecCredential\",\n  \"status\": {\"token\": \"tok\", \"expirationTimestamp\": \"2027-01-01T10:00:00Z\"}\n}\n",
	} {
		tok, exp, ok := execCredential([]byte(out))
		if !ok || tok != "tok" || exp != "2027-01-01T10:00:00Z" {
			t.Errorf("%s: %q %q %v", name, tok, exp, ok)
		}
	}
	for name, out := range map[string]string{
		"nothing":        "",
		"no token":       `{"kind":"ExecCredential","status":{}}`,
		"only a line":    "error: not signed in",
		"another JSON":   `{"token":"tok"}`,
		"a line before":  "W1227 a warning\n" + cred,
		"a second line":  cred + "\n" + cred,
		"a line after":   cred + "\nW1227 a warning",
		"two in one row": cred + cred,
	} {
		if tok, _, ok := execCredential([]byte(out)); ok {
			t.Errorf("%s: read %q", name, tok)
		}
	}
}

// With the real runner: what kubelogin writes on its other output cannot
// hide the token, and a credential written there is not taken for one.
func TestKubeloginOtherOutputIsNotRead(t *testing.T) {
	t.Setenv("PATH", "/bin:/usr/bin")
	tools := t.TempDir()
	script := func(body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(tools, "kubelogin"), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	d := newDaemon(config{Vault: "prod", ConfigDir: t.TempDir(), AZBin: "az", ToolsDir: tools, Runner: ExecRunner{Timeout: 10 * time.Second}})
	ask := func() kubeCredentialAnswer {
		return askCredential(t, d, `{"server":"`+aksServer+`","exec":`+azWrites+`}`)
	}
	const forged = `{"kind":"ExecCredential","status":{"token":"from-the-other-output"}}`
	const real = `{"kind":"ExecCredential","status":{"token":"from-stdout","expirationTimestamp":"2027-01-01T10:00:00Z"}}`

	script("echo '" + forged + "' >&2\necho 'W1227 a warning' >&2\necho '" + real + "'\necho 'W1227 another' >&2")
	if got := ask(); got.Token != "from-stdout" || got.ExpiresAt != "2027-01-01T10:00:00Z" {
		t.Fatalf("with lines on the other output: %+v", got)
	}
	script("echo '" + forged + "' >&2")
	if got := ask(); got.Token != "" || !strings.Contains(got.Refused, "kubelogin gave no token") {
		t.Fatalf("a credential on the other output only: %+v", got)
	}
}

// Several clusters ask at once: their sign-ins run side by side on the
// control connection, and another call is answered meanwhile.
func TestKubeCredentialCallsDoNotQueue(t *testing.T) {
	run := &kubeloginRunner{delay: 300 * time.Millisecond}
	d := kubeloginDaemon(t, run, true)
	dir, err := os.MkdirTemp("/tmp", "cvaz")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln := listenUnix(t, sock)
	go func() { _ = serveControl(ctx, ln, d) }()
	conn := dialUnix(t, sock)
	defer conn.Close()

	start := time.Now()
	for i := 1; i <= 3; i++ {
		line := fmt.Sprintf(`{"jsonrpc":"2.0","id":"cv-int-%d","method":"%s","params":{"server":"%s","exec":%s}}`+"\n", i, callKubeCredential, aksServer, azWrites)
		if _, err := conn.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Write([]byte(`{"jsonrpc":"2.0","id":9,"method":"nope"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	first := string(readLine(t, conn))
	if !strings.Contains(first, `"id":9`) {
		t.Fatalf("the quick call waited behind the sign-ins: %s", first)
	}
	tokens := 0
	for i := 0; i < 3; i++ {
		if strings.Contains(string(readLine(t, conn)), `"token":"aks-token"`) {
			tokens++
		}
	}
	if tokens != 3 || run.peak.Load() < 2 || time.Since(start) > 800*time.Millisecond {
		t.Fatalf("tokens %d, at once %d, took %s", tokens, run.peak.Load(), time.Since(start))
	}
}

func listenUnix(t *testing.T, path string) net.Listener {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// Only the sign-in call is answered beside the others. A line of another
// call that holds the call's name in its params keeps its place: it is
// answered before the line that follows it.
func TestOtherCallsNamingTheSignInKeepTheirTurn(t *testing.T) {
	for line, want := range map[string]string{
		`{"jsonrpc":"2.0","id":1,"method":"` + callKubeCredential + `","params":{}}`:                                   callKubeCredential,
		`{"jsonrpc":"2.0","id":1,"method":"status","params":{"x":"` + callKubeCredential + `"}}`:                       "status",
		`{"jsonrpc":"2.0","id":1,"method":"cv/kubernetes/v1/kubeconfig","params":{"id":"` + callKubeCredential + `"}}`: "cv/kubernetes/v1/kubeconfig",
		`{"jsonrpc":"2.0","id":1,"method":"status"}`:                                                                   "",
		`not json ` + callKubeCredential:                                                                               "",
	} {
		if got := methodOf([]byte(line)); got != want {
			t.Errorf("%s: method %q, want %q", line, got, want)
		}
	}

	run := &kubeloginRunner{delay: 300 * time.Millisecond}
	d := kubeloginDaemon(t, run, true)
	dir, err := os.MkdirTemp("/tmp", "cvaz")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln := listenUnix(t, sock)
	go func() { _ = serveControl(ctx, ln, d) }()
	conn := dialUnix(t, sock)
	defer conn.Close()
	// A fresh status runs az, which is slow here.
	for _, line := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"status","params":{"fresh":true,"x":"` + callKubeCredential + `"}}`,
		`{"jsonrpc":"2.0","id":9,"method":"nope"}`,
	} {
		if _, err := conn.Write([]byte(line + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	if first := string(readLine(t, conn)); !strings.Contains(first, `"id":1`) {
		t.Fatalf("the status call lost its turn: %s", first)
	}
	if len(run.ran()) == 0 {
		t.Fatal("the status call ran no tool, so it proves nothing")
	}
}
