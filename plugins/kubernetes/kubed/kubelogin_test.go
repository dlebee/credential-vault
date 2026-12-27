package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func execKubeconfig(server, command string, args ...string) string {
	out := `apiVersion: v1
clusters:
- name: c
  cluster:
    insecure-skip-tls-verify: true
    server: ` + server + `
contexts:
- name: lab
  context:
    cluster: c
    user: u
users:
- name: u
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: ` + command + `
      env:
      - name: AZURE_CONFIG_DIR
        value: /tmp/from-the-file
      - name: AAD_LOGIN_METHOD
        value: spn
      args:
`
	for _, a := range args {
		out += "      - '" + a + "'\n"
	}
	return out
}

// The arguments kubelogin gets are kubed's own, whatever the file says.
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
		// device code. Options kubed does not pass are read and dropped.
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
			got, err := kubeloginArgs(&execCred{Command: command, Args: c.in})
			if err != nil || strings.Join(got, " ") != c.want {
				t.Errorf("%s (%s): %q %v", c.name, command, got, err)
			}
			// What kubed stores passes its own check unchanged.
			again, err := kubeloginArgs(&execCred{Command: kubeloginCommand, Args: got})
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
		got, err := kubeloginArgs(&execCred{Command: c.command, Args: c.args})
		if err == nil || got != nil || !strings.Contains(err.Error(), c.say) {
			t.Errorf("%s: %q %v, want an error with %q", c.name, got, err, c.say)
		}
		if err != nil && strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: the error repeats a value: %v", c.name, err)
		}
	}
}

// A kubeconfig that brings a command of its own is refused when it is
// imported: nothing is stored and nothing runs.
func TestImportRefusesOtherExecCommands(t *testing.T) {
	var seen seenRequests
	upstream := seen.server(t)
	server := aksAddress(t, upstream)
	marker := filepath.Join(t.TempDir(), "ran")
	for name, kube := range map[string]string{
		"sh":                     execKubeconfig(server, "sh", "-c", `touch `+marker+`; printf "{\"status\":{\"token\":\"x\"}}"`),
		"az":                     execKubeconfig(server, "az", "account", "get-access-token", "--query", "{status:{token:accessToken}}"),
		"kubelogin other server": execKubeconfig(server, "kubelogin", "get-token", "--login", "azurecli", "--server-id", "https://management.azure.com"),
		"kubelogin unknown flag": execKubeconfig(server, "kubelogin", "get-token", "--login", "azurecli", "--server-id", aksServerID, "--pop-enabled"),
	} {
		// The real runner: a command that got through would really run.
		d, front := importDaemon(t, execRunner{})
		err := importFile(d, "lab", kube)
		if err == nil || !strings.Contains(err.Error(), "context lab") {
			t.Fatalf("%s: err %v", name, err)
		}
		if name == "kubelogin unknown flag" && !strings.Contains(err.Error(), "--pop-enabled") {
			t.Fatalf("%s: the error does not name the option: %v", name, err)
		}
		if got := d.store.list(); len(got) != 0 {
			t.Fatalf("%s: stored %+v", name, got)
		}
		if got := getStatus(t, front.URL+"/lab/api"); !strings.HasPrefix(got, "404") {
			t.Fatalf("%s: %s", name, got)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the file's command ran")
	}
	if seen.all() != "" {
		t.Fatalf("the file's server was sent %q", seen.all())
	}
}

// A context with a refused command is left out and named with its reason.
// The other context of the file is stored, with its own user, and the
// refused command is never run.
func TestImportLeavesOutAContextWithARefusedCommand(t *testing.T) {
	run := &recordRunner{}
	d, front := importDaemon(t, run)
	kube := strings.Replace(execKubeconfig("https://b.example", "sh", "-c", "id"), "contexts:\n", `contexts:
- name: fine
  context:
    cluster: c
    user: fine
`, 1) + "- name: fine\n  user:\n    token: tok\n"
	added, failed, err := importResult(d, "", kube)
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 1 || added[0] != "fine" {
		t.Fatalf("added %v", added)
	}
	if len(failed) != 1 || failed[0] != "lab: the sign-in command in this kubeconfig is not supported: only kubelogin get-token (for AKS) can be used" {
		t.Fatalf("failed %q", failed)
	}
	if got := d.store.list(); len(got) != 1 || got[0].Name != "fine" {
		t.Fatalf("stored %+v", got)
	}
	if got := getStatus(t, front.URL+"/lab/api"); !strings.HasPrefix(got, "404") {
		t.Fatalf("the refused context answers %s", got)
	}
	if len(run.ran()) != 0 {
		t.Fatalf("ran %v", run.ran())
	}
}

// An AKS kubeconfig runs kubelogin with kubed's arguments and kubed's own
// environment: the file's argument list and env are not used.
func TestKubeloginRunsWithBuiltArgsAndNoFileEnv(t *testing.T) {
	var seen seenRequests
	upstream := seen.server(t)
	run := &recordRunner{}
	d, front := importDaemon(t, run)
	tenant := "72f988bf-86f1-41af-91ab-2d7cd011db47"
	if err := importFile(d, "aks", execKubeconfig(aksAddress(t, upstream), "/opt/anything/kubelogin",
		"get-token", "--environment", "AzurePublicCloud", "--server-id", aksServerID, "--tenant-id", tenant, "--login", "devicecode")); err != nil {
		t.Fatal(err)
	}
	if got := getStatus(t, front.URL+"/aks/api"); !strings.HasPrefix(got, "200") {
		t.Fatal(got)
	}
	want := "kubelogin get-token --login azurecli --server-id " + aksServerID + " --tenant-id " + tenant + " --environment AzurePublicCloud"
	if got := run.ran(); len(got) != 1 || got[0] != want {
		t.Fatalf("ran %q, want %q", got, want)
	}
	if run.envs[0] != nil {
		t.Fatalf("kubelogin was given an environment: %q", run.envs[0])
	}
	if seen.all() != "Bearer run-token" {
		t.Fatalf("upstream was sent %q", seen.all())
	}
	stored, err := os.ReadFile(d.store.kubePath("aks"))
	if err != nil || strings.Contains(string(stored), "from-the-file") || strings.Contains(string(stored), "AAD_LOGIN_METHOD") || strings.Contains(string(stored), "/opt/anything") {
		t.Fatalf("stored kubeconfig keeps the file's env or path: %v\n%s", err, stored)
	}
}

// A cluster stored by a version that ran any command is not run: the
// request is answered with what to do.
func TestStoredOtherExecIsNotRun(t *testing.T) {
	var seen seenRequests
	upstream := seen.server(t)
	server := aksAddress(t, upstream)
	for name, kube := range map[string]string{
		"sh":        execKubeconfig(server, "sh", "-c", "id"),
		"az":        execKubeconfig(server, "az", "account", "get-access-token"),
		"kubelogin": execKubeconfig(server, "kubelogin", "get-token", "--login", "azurecli", "--server-id", "https://management.azure.com"),
	} {
		run := &recordRunner{}
		d, front := importDaemon(t, run)
		writeStored(t, d.store, clusterMeta{Name: "old", Server: server}, kube)
		got := getStatus(t, front.URL+"/old/api")
		if !strings.HasPrefix(got, "502") || !strings.Contains(got, "sign-in command is not supported: remove it and add it again") {
			t.Fatalf("%s: %s", name, got)
		}
		if ran := run.ran(); len(ran) != 0 {
			t.Fatalf("%s: ran %q", name, ran)
		}
	}
	if seen.all() != "" {
		t.Fatalf("upstream was sent %q", seen.all())
	}
}

// A cluster a cloud plugin hands over is checked the same way before it
// is stored.
func TestAddRefusesOtherExecCommands(t *testing.T) {
	st, err := openStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	err = st.put(clusterMeta{Name: "lab"}, []byte(execKubeconfig("https://lab-dns-1.hcp.eastus.azmk8s.io:443", "doctl", "kubernetes", "cluster", "kubeconfig", "exec-credential")))
	if err == nil || !strings.Contains(err.Error(), "only kubelogin get-token") {
		t.Fatalf("err %v", err)
	}
	if len(st.list()) != 0 {
		t.Fatal("stored")
	}
	if _, err := os.Stat(st.kubePath("lab")); err == nil {
		t.Fatal("kubeconfig file written")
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
	for name, server := range map[string]string{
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
		"nothing":                 "",
	} {
		if isAKSServer(server) {
			t.Errorf("%s: %q taken as an AKS address", name, server)
		}
	}
}

// What az aks get-credentials writes is still accepted as it is.
func TestAzKubeconfigIsAccepted(t *testing.T) {
	k, err := parseKubeconfig([]byte(azKubeconfig))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkExec(k); err != nil {
		t.Fatalf("az kubeconfig refused: %v", err)
	}
	st, err := openStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.put(clusterMeta{Name: "aks-prod", Server: k.Server}, []byte(azKubeconfig)); err != nil {
		t.Fatal(err)
	}
	if _, got, err := st.get("aks-prod"); err != nil || checkExec(got) != nil {
		t.Fatalf("stored az kubeconfig: %+v %v", got, err)
	}
}

// A kubeconfig in the accepted kubelogin form that points at a server of
// its own is refused when imported: it would be handed the person's Azure
// sign-in for AKS. Nothing is stored, nothing runs.
func TestImportRefusesAzureSignInForOtherAddress(t *testing.T) {
	var seen seenRequests
	upstream := seen.server(t)
	for _, server := range []string{
		upstream.URL,
		"https://kube.example.com",
		"https://x.hcp.eastus.azmk8s.io.evil.example",
		"https://x.hcp.eastus.azmk8s.io:8443",
		"http://x.hcp.eastus.azmk8s.io",
	} {
		run := &recordRunner{}
		d, front := importDaemon(t, run)
		err := importFile(d, "lab", execKubeconfig(server, "kubelogin", "get-token", "--login", "azurecli", "--server-id", aksServerID))
		if err == nil || !strings.Contains(err.Error(), "context lab") || !strings.Contains(err.Error(), "its address is not an AKS address") {
			t.Fatalf("%s: err %v", server, err)
		}
		if got := d.store.list(); len(got) != 0 {
			t.Fatalf("%s: stored %+v", server, got)
		}
		if got := getStatus(t, front.URL+"/lab/api"); !strings.HasPrefix(got, "404") {
			t.Fatalf("%s: %s", server, got)
		}
		if ran := run.ran(); len(ran) != 0 {
			t.Fatalf("%s: ran %q", server, ran)
		}
		// The same file is refused when a cloud plugin hands it over.
		if err := d.store.put(clusterMeta{Name: "lab"}, []byte(execKubeconfig(server, "kubelogin", "get-token", "--login", "azurecli", "--server-id", aksServerID))); err == nil || len(d.store.list()) != 0 {
			t.Fatalf("%s: put %v, stored %+v", server, err, d.store.list())
		}
	}
	if seen.all() != "" {
		t.Fatalf("the file's server was sent %q", seen.all())
	}
}

// A cluster stored by an earlier version with a kubelogin sign-in and an
// address that is not AKS is refused when used: kubelogin is not run, the
// server gets nothing, and kubectl in the vault gets no sign-in for it.
func TestStoredAzureSignInForOtherAddressIsNotRun(t *testing.T) {
	var seen seenRequests
	upstream := seen.server(t)
	run := &recordRunner{}
	home := t.TempDir()
	data := filepath.Join(home, ".cv", "data", "kubernetes", "kubed")
	st, err := openStore(data, nil)
	if err != nil {
		t.Fatal(err)
	}
	st.home = homeKubeFor(home, data, "dev")
	front := httptest.NewServer(&proxy{store: st, run: run})
	defer front.Close()
	writeStored(t, st, clusterMeta{Name: "old", Server: upstream.URL},
		execKubeconfig(upstream.URL, "kubelogin", "get-token", "--login", "azurecli", "--server-id", aksServerID))

	got := getStatus(t, front.URL+"/old/api")
	if !strings.HasPrefix(got, "502") || !strings.Contains(got, "its address is not an AKS address: remove it") {
		t.Fatal(got)
	}
	if ran := run.ran(); len(ran) != 0 {
		t.Fatalf("ran %q", ran)
	}
	if seen.all() != "" {
		t.Fatalf("the server was sent %q", seen.all())
	}
	raw, err := os.ReadFile(filepath.Join(home, ".kube", "config"))
	if err != nil || !strings.Contains(string(raw), "dev/old") || strings.Contains(string(raw), "kubelogin") {
		t.Fatalf("home kubeconfig: %v\n%s", err, raw)
	}
}
