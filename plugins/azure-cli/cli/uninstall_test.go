package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Removing the plugin signs out every account az has in the vault, with the
// Mac's own az standing in for the vault's. The tab's Sign out ends one.
func TestUninstallSignsOutEveryAccount(t *testing.T) {
	az, err := exec.LookPath("az")
	if err != nil {
		t.Skip("az is not installed on this machine")
	}
	// The lab answers az's questions about the sign-in host: nothing leaves.
	l := newMacLab(t, ok)
	account := func(name string) (account, refresh string) {
		id := name + ".t"
		return fmt.Sprintf(`"%s-login.microsoftonline.com-%s":{"home_account_id":%q,"environment":"login.microsoftonline.com","realm":%q,"local_account_id":%q,"username":"%s@example.com","authority_type":"MSSTS"}`, id, labTenant, id, labTenant, name, name),
			fmt.Sprintf(`"%s-login.microsoftonline.com-refreshtoken-%s--":{"credential_type":"RefreshToken","secret":"made-up-%s","home_account_id":%q,"environment":"login.microsoftonline.com","client_id":%q,"target":""}`, id, azClientID, name, id, azClientID)
	}
	one, oneToken := account("lab")
	two, twoToken := account("other")
	for method, left := range map[string]string{"logout": "made-up-other", "uninstall": ""} {
		home := t.TempDir()
		dir := filepath.Join(home, ".azure")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		cache := filepath.Join(dir, "msal_token_cache.json")
		for name, body := range map[string]string{
			"azureProfile.json":     profileJSON(),
			"msal_token_cache.json": `{"Account":{` + one + `,` + two + `},"RefreshToken":{` + oneToken + `,` + twoToken + `}}`,
			"config":                "[core]\nencrypt_token_cache = false\ncollect_telemetry = false\n",
			"ca.pem":                string(l.id.caPEM),
		} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		d := newDaemon(config{Vault: "lab", ConfigDir: dir, DataDir: t.TempDir(), AZBin: az, Runner: ExecRunner{Timeout: time.Minute, MaxOutput: defaultMaxOutput}})
		ca := filepath.Join(dir, "ca.pem")
		d.az.env = []string{"HOME=" + home, "AZURE_CONFIG_DIR=" + dir, "PATH=" + os.Getenv("PATH"), "HTTPS_PROXY=" + l.addr, "REQUESTS_CA_BUNDLE=" + ca, "SSL_CERT_FILE=" + ca}
		if reply := string(d.handleRPC([]byte(`{"jsonrpc":"2.0","id":1,"method":"` + method + `"}`))); strings.Contains(reply, `"error":{`) {
			t.Fatalf("%s: %s", method, reply)
		}
		raw, err := os.ReadFile(cache)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "made-up-lab") || strings.Contains(string(raw), "made-up-other") != (left != "") {
			t.Errorf("%s left %s", method, raw)
		}
		profile, _ := os.ReadFile(filepath.Join(dir, "azureProfile.json"))
		if strings.Contains(string(profile), "lab@example.com") || strings.Contains(string(profile), "other@example.com") != (left != "") {
			t.Errorf("%s left %s", method, profile)
		}
	}
}

// commandRunner notes what the vault's az was run with.
type commandRunner struct {
	scriptRunner
	ran []string
}

func (r *commandRunner) Run(ctx context.Context, bin string, args, env []string, stdin []byte) (Result, error) {
	r.ran = append(r.ran, strings.Join(args, " "))
	return r.scriptRunner.Run(ctx, bin, args, env, stdin)
}

// The same without an az on this machine: the command is the one for every
// account.
func TestUninstallCommand(t *testing.T) {
	t.Parallel()
	r := &commandRunner{}
	d := newDaemon(config{Vault: "lab", ConfigDir: t.TempDir(), DataDir: t.TempDir(), Runner: r})
	if reply := string(d.handleRPC([]byte(`{"jsonrpc":"2.0","id":1,"method":"uninstall"}`))); !strings.Contains(reply, `"signedOut":true`) {
		t.Fatal(reply)
	}
	if got := strings.Join(r.ran, "; "); got != "account clear" {
		t.Errorf("az ran: %s", got)
	}
}
