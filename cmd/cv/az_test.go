//go:build !windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/appsock"
)

// azMac is a Mac with the wrapper switched on: <root>/bin/az leads to this
// helper, and the person's own az is a script that says what it was given.
type azMac struct {
	root, home, own string
	env             []string
}

func newAZMac(t *testing.T, vaults ...appsock.Vault) *azMac {
	t.Helper()
	root := startFakeApp(t, &fakeApp{status: appsock.Status{Version: "test", Vaults: vaults}})
	m := &azMac{root: root, home: t.TempDir(), own: t.TempDir()}
	helper := filepath.Join(t.TempDir(), "cv")
	if out, err := exec.Command("go", "build", "-o", helper, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	if err := os.Mkdir(filepath.Join(root, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(helper, filepath.Join(root, "bin", "az")); err != nil {
		t.Fatal(err)
	}
	m.ownAZ(t, "#!/bin/sh\necho \"own az: $*\"\nenv\nexit 7\n")
	m.env = []string{"HOME=" + m.home, "PATH=" + filepath.Join(root, "bin") + ":" + m.own + ":/usr/bin:/bin"}
	return m
}

func (m *azMac) ownAZ(t *testing.T, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(m.own, "az"), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// export is what the plugin writes for one vault.
func (m *azMac) export(t *testing.T, vault string, files map[string]string) {
	t.Helper()
	azTestExport(t, m.root, vault, files)
}

func (m *azMac) az(t *testing.T, extra []string, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command("/bin/sh", append([]string{"-c", `az "$@"`, "sh"}, args...)...)
	cmd.Env = append(append([]string(nil), m.env...), extra...)
	done := time.AfterFunc(30*time.Second, func() { _ = cmd.Process.Kill() })
	defer done.Stop()
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Fatal(err)
	}
	return string(out), cmd.ProcessState.ExitCode()
}

func vaultState(name, state string) appsock.Vault {
	return appsock.Vault{Name: name, State: state}
}

func TestAZPicksTheVault(t *testing.T) {
	m := newAZMac(t, vaultState("dev", "open"), vaultState("prod", "open"), vaultState("old", "locked"), vaultState("git", "open"))
	ownRun := func(out string, code int) bool {
		return code == 7 && strings.Contains(out, "own az: group list") && !strings.Contains(out, "AZURE_CONFIG_DIR=") && !strings.Contains(out, "PROXY=")
	}
	if out, code := m.az(t, nil, "group", "list"); !ownRun(out, code) {
		t.Fatalf("no vault serves az: %d\n%s", code, out)
	}
	m.export(t, "old", nil)
	if out, code := m.az(t, nil, "group", "list"); !ownRun(out, code) {
		t.Fatalf("only a locked vault: %d\n%s", code, out)
	}
	m.export(t, "dev", nil)
	out, code := m.az(t, nil, "group", "list")
	if code != 7 || !strings.Contains(out, "own az: group list") {
		t.Fatalf("one open vault: %d\n%s", code, out)
	}
	exp, dir := azExports(m.root, "dev"), filepath.Join(m.root, "az-mac", "dev")
	for _, want := range []string{
		"AZURE_CONFIG_DIR=" + dir, "AZURE_EXTENSION_DIR=" + filepath.Join(m.home, ".azure", "cliextensions"),
		"HTTPS_PROXY=http://127.0.0.1:41020", "https_proxy=http://127.0.0.1:41020", "REQUESTS_CA_BUNDLE=" + exp + "/ca.pem",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("az did not get %s", want)
		}
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "azureProfile.json")); string(raw) != azTestProfile("profile of dev") {
		t.Errorf("profile %q", raw)
	}
	if _, err := os.Lstat(filepath.Join(m.home, ".azure")); err == nil {
		t.Error("made ~/.azure")
	}

	m.export(t, "prod", nil)
	// Of two open vaults the first in the app's list, which has the person's order.
	if out, code := m.az(t, nil, "group", "list"); code != 7 || !strings.Contains(out, "AZURE_CONFIG_DIR="+filepath.Join(m.root, "az-mac", "dev")) {
		t.Fatalf("two open vaults: %d\n%s", code, out)
	}
	if out, code := m.az(t, []string{"CV_VAULT=prod"}, "group", "list"); code != 7 || !strings.Contains(out, "AZURE_CONFIG_DIR="+filepath.Join(m.root, "az-mac", "prod")) {
		t.Fatalf("CV_VAULT=prod: %d\n%s", code, out)
	}
	for name, says := range map[string]string{"old": "vault old is locked", "git": "does not serve az", "nope": "no such vault"} {
		if out, code := m.az(t, []string{"CV_VAULT=" + name}, "group", "list"); code != 1 || !strings.Contains(out, says) || strings.Contains(out, "own az:") {
			t.Errorf("CV_VAULT=%s: %d\n%s", name, code, out)
		}
	}
	// A folder the person chose is the person's choice.
	if out, code := m.az(t, []string{"AZURE_CONFIG_DIR=/elsewhere"}, "group", "list"); code != 7 || !strings.Contains(out, "AZURE_CONFIG_DIR=/elsewhere\n") || strings.Contains(out, "PROXY=") {
		t.Errorf("AZURE_CONFIG_DIR: %d\n%s", code, out)
	}
}

func TestAZRefusals(t *testing.T) {
	m := newAZMac(t, vaultState("dev", "open"))
	m.export(t, "dev", nil)
	for _, args := range [][]string{{"login"}, {"logout"}, {"account", "clear"}} {
		if out, code := m.az(t, nil, args...); code != 1 || strings.Contains(out, "own az:") || !strings.Contains(out, "Azure CLI tab") {
			t.Errorf("az %v: %d\n%s", args, code, out)
		}
	}
	m.export(t, "dev", map[string]string{"azureProfile.json": "", "msal_token_cache.json": ""})
	if out, code := m.az(t, nil, "group", "list"); code != 1 || !strings.Contains(out, "vault dev is not signed in to Azure") {
		t.Errorf("signed out: %d\n%s", code, out)
	}
	if err := os.Remove(filepath.Join(m.own, "az")); err != nil {
		t.Fatal(err)
	}
	if out, code := m.az(t, nil, "group", "list"); code != 1 || !strings.Contains(out, "brew install azure-cli") {
		t.Errorf("no az: %d\n%s", code, out)
	}
}

// Without the app there is no open vault, and az is the person's.
func TestAZWithoutTheApp(t *testing.T) {
	m := newAZMac(t, vaultState("dev", "open"))
	m.export(t, "dev", nil)
	if err := os.Remove(filepath.Join(m.root, "run", "app.sock")); err != nil {
		t.Fatal(err)
	}
	if out, code := m.az(t, nil, "group", "list"); code != 7 || strings.Contains(out, "AZURE_CONFIG_DIR=") {
		t.Errorf("%d\n%s", code, out)
	}
	if out, code := m.az(t, []string{"CV_VAULT=dev"}, "group", "list"); code != 1 || !strings.Contains(out, "did not answer") {
		t.Errorf("CV_VAULT: %d\n%s", code, out)
	}
}

// An az of the person's that starts az again, and a second link to the
// helper on PATH, both end at the person's az.
func TestAZNeverComesBack(t *testing.T) {
	m := newAZMac(t, vaultState("dev", "open"))
	second := t.TempDir()
	if err := os.Symlink(filepath.Join(m.root, "bin", "az"), filepath.Join(second, "az")); err != nil {
		t.Fatal(err)
	}
	real := t.TempDir()
	if err := os.WriteFile(filepath.Join(real, "az"), []byte("#!/bin/sh\necho real az\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The first own az is a script that looks az up on PATH after itself.
	m.ownAZ(t, "#!/bin/sh\necho script\nPATH=\"${PATH#*"+filepath.Base(m.own)+":}\" exec az \"$@\"\n")
	m.env = []string{"HOME=" + m.home, "PATH=" + strings.Join([]string{filepath.Join(m.root, "bin"), second, m.own, filepath.Join(m.root, "bin"), second, real, "/usr/bin", "/bin"}, ":")}
	for _, serve := range []bool{false, true} {
		if serve {
			m.export(t, "dev", nil)
		}
		if out, code := m.az(t, nil, "version"); code != 0 || out != "script\nreal az\n" {
			t.Errorf("vault %v: %d\n%s", serve, code, out)
		}
	}
}

// What az changed in its folder stays until the vault's side changes.
func TestAZFolderKeepsAZsChanges(t *testing.T) {
	m := newAZMac(t, vaultState("dev", "open"))
	m.export(t, "dev", nil)
	profile := filepath.Join(m.root, "az-mac", "dev", "azureProfile.json")
	m.az(t, nil, "version")
	if err := os.WriteFile(profile, []byte(azTestProfile("another default")), 0o600); err != nil {
		t.Fatal(err)
	}
	m.az(t, nil, "version")
	if raw, _ := os.ReadFile(profile); string(raw) != azTestProfile("another default") {
		t.Errorf("az's change was lost: %q", raw)
	}
	m.export(t, "dev", map[string]string{"azureProfile.json": azTestProfile("new subscriptions")})
	m.az(t, nil, "version")
	if raw, _ := os.ReadFile(profile); string(raw) != azTestProfile("new subscriptions") {
		t.Errorf("the vault's change was missed: %q", raw)
	}
}

// A Bicep in the person's own az folder is the one az runs behind the
// vault. Where there is none, the person is told how to add one, and only
// for a command that needs it.
func TestAZRunsThePersonsOwnBicep(t *testing.T) {
	m := newAZMac(t, vaultState("dev", "open"))
	m.export(t, "dev", nil)
	m.ownAZ(t, "#!/bin/sh\necho \"from PATH: $AZURE_BICEP_USE_BINARY_FROM_PATH\"\nbicep --version\n")
	const hint = "Add one with: az bicep install"
	deploy := []string{"deployment", "group", "create", "-g", "rg", "-f", "main.bicep"}

	out, _ := m.az(t, nil, deploy...)
	if !strings.Contains(out, "credential-vault: vault dev: its az has no Bicep") || !strings.Contains(out, hint) {
		t.Errorf("no Bicep anywhere: %s", out)
	}
	if out, _ := m.az(t, nil, "group", "list"); strings.Contains(out, hint) {
		t.Errorf("a command without a .bicep file: %s", out)
	}
	if out, _ := m.az(t, []string{"AZURE_BICEP_USE_BINARY_FROM_PATH=true"}, deploy...); strings.Contains(out, hint) {
		t.Errorf("the person's own setting: %s", out)
	}

	bin := filepath.Join(m.home, ".azure", "bin")
	if err := os.MkdirAll(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "bicep"), []byte("#!/bin/sh\necho \"my own bicep $*\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(m.home, ".azure", "config"), []byte("[bicep]\nuse_binary_from_path = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, _ = m.az(t, nil, deploy...)
	if !strings.Contains(out, "from PATH: true") || !strings.Contains(out, "my own bicep --version") || strings.Contains(out, hint) {
		t.Errorf("own Bicep: %s", out)
	}
	if _, err := os.Lstat(filepath.Join(m.root, "az-mac", "dev", "bin")); err == nil {
		t.Error("the vault's az folder got a bin folder")
	}
}
