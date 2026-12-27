package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// What the Azure CLI plugin exports for a signed-in vault, as its daemon
// writes it (plugins/azure-cli/cli/macfiles.go).
const (
	azTestPort  = "41020"
	azTestCache = `{"Account":{"c906aa28-aed1-508d-aee2-7d470219d181.11111111-1111-1111-1111-111111111111-login.microsoftonline.com-11111111-1111-1111-1111-111111111111":{"authority_type":"MSSTS","environment":"login.microsoftonline.com","home_account_id":"c906aa28-aed1-508d-aee2-7d470219d181.11111111-1111-1111-1111-111111111111","local_account_id":"c906aa28-aed1-508d-aee2-7d470219d181","realm":"11111111-1111-1111-1111-111111111111","username":"lab@example.com"}},"AppMetadata":{"appmetadata-login.microsoftonline.com-04b07795-8ddb-461a-bbee-02f9e1bf7b46":{"client_id":"04b07795-8ddb-461a-bbee-02f9e1bf7b46","environment":"login.microsoftonline.com","family_id":"1"}},"RefreshToken":{"c906aa28-aed1-508d-aee2-7d470219d181.11111111-1111-1111-1111-111111111111-login.microsoftonline.com-refreshtoken-1--":{"client_id":"04b07795-8ddb-461a-bbee-02f9e1bf7b46","credential_type":"RefreshToken","environment":"login.microsoftonline.com","family_id":"1","home_account_id":"c906aa28-aed1-508d-aee2-7d470219d181.11111111-1111-1111-1111-111111111111","secret":"cv-placeholder-uBjBHVcb-ISkp2tsUYWQwsZ13h_kRdGTNTk63zklGak","target":""}}}`
)

// azTestProfile is an exported azureProfile.json with one subscription.
func azTestProfile(subscription string) string {
	return `{"installationId":"ade6be50-8201-5e7c-b7fa-b240a68dfbc7","subscriptions":[{"id":"22222222-2222-2222-2222-222222222222","name":"` + subscription + `","state":"Enabled","user":{"name":"lab@example.com","type":"user"},"isDefault":true,"tenantId":"11111111-1111-1111-1111-111111111111","tenantDefaultDomain":"example.onmicrosoft.com","tenantDisplayName":"Example \u003cLab\u003e \u0026 Co","environmentName":"AzureCloud","homeTenantId":"11111111-1111-1111-1111-111111111111","managedByTenants":[{"tenantId":"66666666-6666-6666-6666-666666666666"}]}]}`
}

// azTestExport writes what the plugin exports for vault, and the port the
// app opened for its az channel. files replaces or adds exported files.
func azTestExport(t *testing.T, root, vault string, files map[string]string) {
	t.Helper()
	all := map[string]string{"proxy": "http://127.0.0.1:" + azTestPort + "\n", "ca.pem": "ca", "azureProfile.json": azTestProfile("profile of " + vault), "msal_token_cache.json": azTestCache}
	for k, v := range files {
		all[k] = v
	}
	all[filepath.Join("..", "..", "..", "..", "channels", vault, "azure-cli", "az", "port")] = azTestPort + "\n"
	for k, v := range all {
		path := filepath.Join(azExports(root, vault), k)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func azTestPrepare(t *testing.T, root string, environ []string, args ...string) (*azEnviron, error) {
	t.Helper()
	home := t.TempDir()
	env := azEnv(append([]string{azHomeEnv + "=" + home}, environ...))
	return env, azPrepare(root, "dev", env, args)
}

// The plugin's own export is accepted as it is, and az gets the same bytes.
func TestAZTakesThePluginsExport(t *testing.T) {
	root := t.TempDir()
	azTestExport(t, root, "dev", nil)
	env, err := azTestPrepare(t, root, nil, "group", "list")
	if err != nil {
		t.Fatal(err)
	}
	if got := env.get("HTTPS_PROXY"); got != "http://127.0.0.1:"+azTestPort {
		t.Errorf("HTTPS_PROXY=%s", got)
	}
	dir := env.get("AZURE_CONFIG_DIR")
	for name, want := range map[string]string{"azureProfile.json": azTestProfile("profile of dev"), "msal_token_cache.json": azTestCache} {
		if got, _ := os.ReadFile(filepath.Join(dir, name)); string(got) != want {
			t.Errorf("%s:\n%s\nwant\n%s", name, got, want)
		}
	}
}

// az is sent to 127.0.0.1 and the port the app opened, or nowhere.
func TestAZRefusesAnotherAddress(t *testing.T) {
	for name, proxy := range map[string]string{
		"another host after @":     "http://127.0.0.1:x@other.example:80",
		"token and another host":   "http://127.0.0.1:DUMMY-TOKEN@localhost:" + azTestPort,
		"a user":                   "http://user@127.0.0.1:" + azTestPort,
		"a user and password":      "http://127.0.0.1:" + azTestPort + "@127.0.0.1:" + azTestPort,
		"another host":             "http://127.0.0.1.other.example:" + azTestPort,
		"localhost":                "http://localhost:" + azTestPort,
		"another address":          "http://127.0.0.2:" + azTestPort,
		"every address":            "http://0.0.0.0:" + azTestPort,
		"IPv6":                     "http://[::1]:" + azTestPort,
		"https":                    "https://127.0.0.1:" + azTestPort,
		"socks":                    "socks5://127.0.0.1:" + azTestPort,
		"capitals":                 "HTTP://127.0.0.1:" + azTestPort,
		"no scheme":                "127.0.0.1:" + azTestPort,
		"no port":                  "http://127.0.0.1",
		"empty port":               "http://127.0.0.1:",
		"port 0":                   "http://127.0.0.1:0",
		"port too large":           "http://127.0.0.1:65536",
		"port with a sign":         "http://127.0.0.1:+" + azTestPort,
		"port with a leading zero": "http://127.0.0.1:0" + azTestPort,
		"port in letters":          "http://127.0.0.1:http",
		"a path":                   "http://127.0.0.1:" + azTestPort + "/",
		"a longer path":            "http://127.0.0.1:" + azTestPort + "/x",
		"a query":                  "http://127.0.0.1:" + azTestPort + "?x=1",
		"a fragment":               "http://127.0.0.1:" + azTestPort + "#x",
		"a space before":           " http://127.0.0.1:" + azTestPort,
		"a space after":            "http://127.0.0.1:" + azTestPort + " ",
		"a space inside":           "http://127.0.0.1: " + azTestPort,
		"a tab":                    "http://127.0.0.1:" + azTestPort + "\t",
		"a carriage return":        "http://127.0.0.1:" + azTestPort + "\r",
		"a second line":            "http://127.0.0.1:" + azTestPort + "\nhttp://other.example",
		"two line ends":            "http://127.0.0.1:" + azTestPort + "\n\n",
		"a NUL":                    "http://127.0.0.1:" + azTestPort + "\x00",
		"very long":                "http://127.0.0.1:" + azTestPort + strings.Repeat("0", 1<<16),
	} {
		root := t.TempDir()
		azTestExport(t, root, "dev", map[string]string{"proxy": proxy + "\n"})
		env, err := azTestPrepare(t, root, nil, "group", "list")
		if err == nil || !strings.Contains(err.Error(), "vault dev: its address for az is not on ") {
			t.Errorf("%s: %v", name, err)
		}
		if env.get("HTTPS_PROXY") != "" || env.get("AZURE_CONFIG_DIR") != "" {
			t.Errorf("%s: az was pointed somewhere: %v", name, env.list())
		}
	}
	// Another port on this computer than the one the app opened.
	for name, port := range map[string]string{"another port": "41021\n", "no port file": "", "not a number": "x\n", "spaces": " " + azTestPort + "\n", "two lines": azTestPort + "\n1\n"} {
		root := t.TempDir()
		azTestExport(t, root, "dev", nil)
		file := filepath.Join(root, "channels", "dev", "azure-cli", "az", "port")
		if err := os.WriteFile(file, []byte(port), 0o600); err != nil {
			t.Fatal(err)
		}
		if port == "" {
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := azTestPrepare(t, root, nil, "group", "list"); err == nil || !strings.Contains(err.Error(), "not the one Credential Vault opened") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A profile that is not of the plugin's form is not given to az.
func TestAZRefusesAnotherProfile(t *testing.T) {
	good := azTestProfile("Lab")
	for name, profile := range map[string]string{
		"not JSON":                "profile",
		"a list":                  "[]",
		"null":                    "null",
		"no subscription":         `{"installationId":"ade6be50-8201-5e7c-b7fa-b240a68dfbc7","subscriptions":[]}`,
		"no installation":         strings.Replace(good, `"installationId":"ade6be50-8201-5e7c-b7fa-b240a68dfbc7",`, "", 1),
		"another field":           strings.Replace(good, `{"installationId"`, `{"more":1,"installationId"`, 1),
		"another field of a sub":  strings.Replace(good, `"state":"Enabled"`, `"state":"Enabled","more":"x"`, 1),
		"another field of a user": strings.Replace(good, `"type":"user"`, `"type":"user","more":"x"`, 1),
		"a service principal":     strings.Replace(good, `"type":"user"`, `"type":"servicePrincipal"`, 1),
		"another cloud":           strings.Replace(good, `"AzureCloud"`, `"AzureChinaCloud"`, 1),
		"no user":                 strings.Replace(good, `"name":"lab@example.com"`, `"name":""`, 1),
		"a number for a name":     strings.Replace(good, `"name":"Lab"`, `"name":7`, 1),
		"more after it":           good + "{}",
		"a byte order mark":       "\ufeff" + good,
		"too large":               strings.Replace(good, `"name":"Lab"`, `"name":"`+strings.Repeat("a", azMaxProfile)+`"`, 1),
	} {
		root := t.TempDir()
		azTestExport(t, root, "dev", map[string]string{"azureProfile.json": profile})
		env, err := azTestPrepare(t, root, nil, "group", "list")
		if err == nil || !strings.Contains(err.Error(), "vault dev: az cannot use its azureProfile.json") {
			t.Errorf("%s: %v", name, err)
		}
		if env.get("AZURE_CONFIG_DIR") != "" {
			t.Errorf("%s: az got a folder", name)
		}
	}
	// A subscription without managedByTenants, and one more line end, are fine.
	root := t.TempDir()
	azTestExport(t, root, "dev", map[string]string{"azureProfile.json": strings.Replace(good, `,"managedByTenants":[{"tenantId":"66666666-6666-6666-6666-666666666666"}]`, "", 1) + "\n"})
	if _, err := azTestPrepare(t, root, nil, "group", "list"); err != nil {
		t.Error(err)
	}
}

// The token cache az gets holds placeholders, never a token.
func TestAZRefusesATokenInTheCache(t *testing.T) {
	const placeholder = `"secret":"cv-placeholder-uBjBHVcb-ISkp2tsUYWQwsZ13h_kRdGTNTk63zklGak"`
	jwt := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9." + strings.Repeat("QUJD", 60) + ".c2lnbmF0dXJl"
	if !strings.Contains(azTestCache, placeholder) {
		t.Fatal("the fixture has no placeholder")
	}
	with := func(old, new string) string { return strings.Replace(azTestCache, old, new, 1) }
	for name, cache := range map[string]string{
		"empty":                      "",
		"not JSON":                   "cache",
		"an empty object":            "{}",
		"a refresh token":            with(placeholder, `"secret":"1.AXkA`+strings.Repeat("r", 200)+`"`),
		"a short secret":             with(placeholder, `"secret":"hunter2"`),
		"a placeholder and more":     with(placeholder, `"secret":"cv-placeholder-uBjBHVcb-ISkp2tsUYWQwsZ13h_kRdGTNTk63zklGak.more"`),
		"a placeholder too short":    with(placeholder, `"secret":"cv-placeholder-"`),
		"no secret":                  with(placeholder+`,`, ""),
		"a secret spelled otherwise": with(placeholder, placeholder+`,"Secret":"hunter2"`),
		"a secret in an account":     with(`"authority_type":"MSSTS"`, `"authority_type":"MSSTS",`+placeholder),
		"a token under another name": with(`"username":"lab@example.com"`, `"username":"`+jwt+`"`),
		"a token as an entry's name": with(`"appmetadata-login.microsoftonline.com-04b07795-8ddb-461a-bbee-02f9e1bf7b46"`, `"`+jwt+`"`),
		"an access token":            with(`{"Account"`, `{"AccessToken":{"a":{"credential_type":"AccessToken","secret":"`+jwt+`"}},"Account"`),
		"an id token":                with(`{"Account"`, `{"IdToken":{"a":{"credential_type":"IdToken","secret":"x"}},"Account"`),
		"another part":               with(`{"Account"`, `{"More":{},"Account"`),
		"another kind of credential": with(`"credential_type":"RefreshToken"`, `"credential_type":"AccessToken"`),
		"a value that is not text":   with(`"family_id":"1"`, `"family_id":1`),
		"a value that is an object":  with(`"target":""`, `"target":{"secret":"x"}`),
		"a line end in a value":      with(`"target":""`, `"target":"a\nb"`),
		"no account":                 with(`"Account":{`, `"Account":{},"AppMetadata":{`),
		"more after it":              azTestCache + "{}",
		"too large":                  with(`"target":""`, `"target":"`+strings.Repeat("a", azMaxCache)+`"`),
	} {
		root := t.TempDir()
		azTestExport(t, root, "dev", map[string]string{"msal_token_cache.json": cache})
		env, err := azTestPrepare(t, root, nil, "group", "list")
		if err == nil || !strings.Contains(err.Error(), "vault dev: az cannot use its msal_token_cache.json") {
			t.Errorf("%s: %v", name, err)
		}
		if dir := filepath.Join(root, "az-mac", "dev"); env.get("AZURE_CONFIG_DIR") != "" || azTestHas(dir) {
			t.Errorf("%s: az got a folder", name)
		}
	}
}

// az gets the cache written again from what was understood: of a name given
// twice, only the value az itself would read.
func TestAZCacheIsWrittenAgain(t *testing.T) {
	const placeholder = `"secret":"cv-placeholder-uBjBHVcb-ISkp2tsUYWQwsZ13h_kRdGTNTk63zklGak"`
	token := "1.AXkA" + strings.Repeat("r", 200)
	root := t.TempDir()
	azTestExport(t, root, "dev", map[string]string{"msal_token_cache.json": strings.Replace(azTestCache, placeholder, `"secret":"`+token+`",`+placeholder, 1) + "\n"})
	env, err := azTestPrepare(t, root, nil, "group", "list")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(env.get("AZURE_CONFIG_DIR"), "msal_token_cache.json")); string(got) != azTestCache {
		t.Errorf("cache:\n%s", got)
	}
}

func azTestHas(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// A link in place of an exported file is not followed.
func TestAZRefusesALinkedExport(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need a right of their own on Windows")
	}
	for _, name := range []string{"proxy", "azureProfile.json", "msal_token_cache.json"} {
		root := t.TempDir()
		azTestExport(t, root, "dev", nil)
		file := filepath.Join(azExports(root, "dev"), name)
		elsewhere := filepath.Join(t.TempDir(), name)
		if err := os.Rename(file, elsewhere); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(elsewhere, file); err != nil {
			t.Fatal(err)
		}
		if _, err := azTestPrepare(t, root, nil, "group", "list"); err == nil {
			t.Errorf("%s: a link was followed", name)
		}
	}
}

// Behind the vault az does not install a program unasked: no extension
// without a question, no Bicep at the first .bicep file. What the person
// asks for by name is left to az.
func TestAZDoesNotFetchUnasked(t *testing.T) {
	const dynamic, bicep = "AZURE_EXTENSION_USE_DYNAMIC_INSTALL", "AZURE_BICEP_USE_BINARY_FROM_PATH"
	bicepFile := "bicep"
	if runtime.GOOS == "windows" {
		bicepFile = "bicep.exe"
	}
	for name, c := range map[string]struct {
		environ, args          []string
		config                 string
		installed              bool
		wantDynamic, wantBicep string
	}{
		"nothing set":                    {args: []string{"deployment", "group", "create", "-f", "main.bicep"}, wantDynamic: "yes_prompt", wantBicep: "true"},
		"bicep build":                    {args: []string{"bicep", "build", "--file", "main.bicep"}, wantDynamic: "yes_prompt", wantBicep: "true"},
		"own no":                         {environ: []string{dynamic + "=no"}, wantDynamic: "no", wantBicep: "true"},
		"own NO":                         {environ: []string{dynamic + "=No"}, wantDynamic: "no", wantBicep: "true"},
		"own yes_prompt":                 {environ: []string{dynamic + "=yes_prompt"}, wantDynamic: "yes_prompt", wantBicep: "true"},
		"own yes_without_prompt":         {environ: []string{dynamic + "=yes_without_prompt"}, wantDynamic: "yes_prompt", wantBicep: "true"},
		"own nonsense":                   {environ: []string{dynamic + "=1"}, wantDynamic: "yes_prompt", wantBicep: "true"},
		"config no":                      {config: "[extension]\nuse_dynamic_install = no\n", wantDynamic: "no", wantBicep: "true"},
		"config yes_without_prompt":      {config: "[core]\noutput = table\n[extension]\nuse_dynamic_install=yes_without_prompt\n", wantDynamic: "yes_prompt", wantBicep: "true"},
		"config no, own without prompt":  {environ: []string{dynamic + "=yes_without_prompt"}, config: "[extension]\nuse_dynamic_install = no\n", wantDynamic: "yes_prompt", wantBicep: "true"},
		"config of another section":      {config: "[core]\nuse_dynamic_install = no\n", wantDynamic: "yes_prompt", wantBicep: "true"},
		"own bicep false":                {environ: []string{bicep + "=false"}, wantDynamic: "yes_prompt", wantBicep: "true"},
		"own bicep if_found_in_ci":       {environ: []string{bicep + "=if_found_in_ci"}, wantDynamic: "yes_prompt", wantBicep: "true"},
		"az bicep install":               {args: []string{"bicep", "install"}, wantDynamic: "yes_prompt", wantBicep: ""},
		"az bicep install, own true":     {environ: []string{bicep + "=true"}, args: []string{"bicep", "install", "--version", "v0.30.0"}, wantDynamic: "yes_prompt", wantBicep: "true"},
		"az bicep upgrade":               {args: []string{"bicep", "upgrade"}, wantDynamic: "yes_prompt", wantBicep: ""},
		"az bicep uninstall":             {args: []string{"bicep", "uninstall"}, wantDynamic: "yes_prompt", wantBicep: "true"},
		"bicep installed through az":     {args: []string{"bicep", "build", "--file", "main.bicep"}, installed: true, wantDynamic: "yes_prompt", wantBicep: ""},
		"installed, own false":           {environ: []string{bicep + "=false"}, installed: true, wantDynamic: "yes_prompt", wantBicep: "false"},
		"az extension add is left to az": {args: []string{"extension", "add", "--name", "x"}, wantDynamic: "yes_prompt", wantBicep: "true"},
	} {
		root, home := t.TempDir(), t.TempDir()
		azTestExport(t, root, "dev", nil)
		env := azEnv(append([]string{azHomeEnv + "=" + home}, c.environ...))
		if c.config != "" {
			if err := os.MkdirAll(filepath.Join(home, ".azure"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(home, ".azure", "config"), []byte(c.config), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if c.installed {
			bin := filepath.Join(azFolder(root, home, "dev"), "bin")
			if err := os.MkdirAll(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(bin, bicepFile), []byte("bicep"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := azPrepare(root, "dev", env, c.args); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := env.get(dynamic); got != c.wantDynamic {
			t.Errorf("%s: %s=%q, want %q", name, dynamic, got, c.wantDynamic)
		}
		if got := env.get(bicep); got != c.wantBicep {
			t.Errorf("%s: %s=%q, want %q", name, bicep, got, c.wantBicep)
		}
	}
}

// A Bicep the person installed through their own az is in their az folder.
// Behind the vault az still finds it: nothing is downloaded and nothing has
// to be installed a second time.
func TestAZFindsThePersonsOwnBicep(t *testing.T) {
	const bicep = "AZURE_BICEP_USE_BINARY_FROM_PATH"
	bicepFile := "bicep"
	if runtime.GOOS == "windows" {
		bicepFile = "bicep.exe"
	}
	build := []string{"bicep", "build", "--file", "main.bicep"}
	other := t.TempDir() // a folder that was on PATH already
	sep := string(filepath.ListSeparator)
	for name, c := range map[string]struct {
		environ, args []string
		config        string
		mode          os.FileMode // of the person's bicep; 0 for none
		folder        bool        // a folder is where their bicep would be
		elsewhere     bool        // AZURE_CONFIG_DIR names their az folder
		installed     bool        // the vault's az folder has a Bicep too
		wantBicep     string
		wantPath      string // first, last or "" for unchanged
		wantConfig    string // in the config az gets
	}{
		"own copy":                      {mode: 0o755, wantBicep: "true", wantPath: "first"},
		"own copy, config as az writes": {mode: 0o755, config: "[bicep]\nuse_binary_from_path = false\n", wantBicep: "true", wantPath: "first"},
		"own copy, own false":           {mode: 0o755, environ: []string{bicep + "=False"}, wantBicep: "true", wantPath: "first"},
		"own copy, own nonsense":        {mode: 0o755, environ: []string{bicep + "=maybe"}, wantBicep: "true", wantPath: "first"},
		"own copy, another az folder":   {mode: 0o755, elsewhere: true, wantBicep: "true", wantPath: "first"},
		"own copy, own true":            {mode: 0o755, environ: []string{bicep + "=True"}, wantBicep: "True"},
		"own copy, config true":         {mode: 0o755, config: "[bicep]\nuse_binary_from_path = yes\n", wantBicep: "", wantConfig: "use_binary_from_path = yes"},
		"own copy on a build server":    {mode: 0o755, environ: []string{"TF_BUILD=True"}, wantBicep: "true", wantPath: "last"},
		"own copy, build server, false": {mode: 0o755, environ: []string{"GITHUB_ACTIONS=true"}, config: "[bicep]\nuse_binary_from_path = false\n", wantBicep: "true", wantPath: "first"},
		"own copy and the vault's":      {mode: 0o755, installed: true, wantBicep: ""},
		"own copy, az bicep upgrade":    {mode: 0o755, args: []string{"bicep", "upgrade"}, wantBicep: ""},
		"no own copy":                   {wantBicep: "true"},
		"a folder of that name":         {folder: true, wantBicep: "true"},
		"own copy that cannot run":      {mode: 0o644, wantBicep: "true"},
	} {
		if c.mode == 0o644 && runtime.GOOS == "windows" {
			continue
		}
		root, home := t.TempDir(), t.TempDir()
		azTestExport(t, root, "dev", nil)
		mine := filepath.Join(home, ".azure")
		environ := append([]string{azHomeEnv + "=" + home, "PATH=" + other}, c.environ...)
		if c.elsewhere {
			mine = filepath.Join(home, "elsewhere")
			environ = append(environ, "AZURE_CONFIG_DIR="+mine)
		}
		env := azEnv(environ)
		if err := os.MkdirAll(filepath.Join(mine, "bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		if c.config != "" {
			if err := os.WriteFile(filepath.Join(mine, "config"), []byte(c.config), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var err error
		switch {
		case c.folder:
			err = os.Mkdir(filepath.Join(mine, "bin", bicepFile), 0o755)
		case c.mode != 0:
			err = os.WriteFile(filepath.Join(mine, "bin", bicepFile), []byte("bicep"), c.mode)
		}
		if err != nil {
			t.Fatal(err)
		}
		vaults := azFolder(root, home, "dev")
		if c.installed {
			if err := os.MkdirAll(filepath.Join(vaults, "bin"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(vaults, "bin", bicepFile), []byte("bicep"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		args := c.args
		if args == nil {
			args = build
		}
		if err := azPrepare(root, "dev", env, args); err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := env.get("AZURE_CONFIG_DIR"); got != vaults {
			t.Errorf("%s: az's folder is %q", name, got)
		}
		if got := env.get(bicep); got != c.wantBicep {
			t.Errorf("%s: %s=%q, want %q", name, bicep, got, c.wantBicep)
		}
		if raw, _ := os.ReadFile(filepath.Join(vaults, "config")); !strings.Contains(string(raw), c.wantConfig) {
			t.Errorf("%s: az's config is %q", name, raw)
		}
		want := map[string]string{
			"":      other,
			"first": filepath.Join(mine, "bin") + sep + other,
			"last":  other + sep + filepath.Join(mine, "bin"),
		}[c.wantPath]
		if got := env.get("PATH"); got != want {
			t.Errorf("%s: PATH=%q, want %q", name, got, want)
		}
	}
}

func TestAZWantsBicep(t *testing.T) {
	for args, want := range map[string]bool{
		"deployment group create -g rg -f main.bicep":        true,
		"deployment sub what-if -l westeurope -f Main.BICEP": true,
		"deployment group create -g rg -p main.bicepparam":   true,
		"deployment group create --template-file=main.bicep": true,
		"stack group create -n s -g rg -f main.bicep":        true,
		"ts create -n spec -g rg -v 1 -f main.bicep":         true,
		"bicep build --file main.bicep":                      true,
		"bicep build --file main.bicep --help":               false,
		"deployment group create -g rg -f main.json":         false,
		"deployment group list -g rg":                        false,
		"storage blob upload -f main.bicep -c c -n main":     false,
		"bicep version": false,
		"":              false,
	} {
		if got := azWantsBicep(strings.Fields(args)); got != want {
			t.Errorf("az %s: %v", args, got)
		}
	}
}
