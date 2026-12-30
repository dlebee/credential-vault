//go:build !windows

package supervisor

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func newUninstallSup(t *testing.T) (*Supervisor, string) {
	t.Helper()
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	sup, err := New(Config{Vault: "prod", Dir: filepath.Join(dir, "run"), DataDir: filepath.Join(dir, "data"), Home: home})
	if err != nil {
		t.Fatal(err)
	}
	return sup, home
}

func put(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func there(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// Each plugin's sign-in goes, and the settings beside it and the other
// plugins' sign-ins stay.
func TestUninstallDeletesTheSignIn(t *testing.T) {
	signIns := map[string][]string{
		"azure-cli":    {".azure/azureProfile.json", ".azure/msal_token_cache.json", ".azure/service_principal_entries.json", ".azure/azuredevops/personalAccessTokens"},
		"github-cli":   {".config/gh/hosts.yml"},
		"digitalocean": {".config/doctl/config.yaml", ".config/doctl/cache/exec-credential/c1.json"},
		"linode":       {".config/linode-cli"},
		"kubernetes":   {".kube/cache/kubelogin/token.json"},
		"kevaso":       {".kevaso/config.d/credential-vault.yaml", ".kevaso/tokens/lab", ".kevaso/contexts/lab/client.key"},
		"kevaso-admin": {".kevaso/clusters.d/credential-vault.yaml"},
	}
	settings := []string{".azure/config", ".azure/cliextensions/x/METADATA", ".azure/azuredevops/config", ".config/gh/config.yml", ".config/other", ".kevaso/config.yaml", ".kevaso/clusters/mine/local.yaml", ".ssh/config"}
	for id := range signIns {
		t.Run(id, func(t *testing.T) {
			sup, home := newUninstallSup(t)
			for _, files := range signIns {
				for _, name := range files {
					put(t, filepath.Join(home, name), "x")
				}
			}
			for _, name := range settings {
				put(t, filepath.Join(home, name), "x")
			}
			data := filepath.Join(sup.dataDir, id, "cli", "state")
			put(t, data, "x")
			removed, err := sup.Uninstall(id)
			if err != nil || !removed {
				t.Fatalf("uninstall: %v %v", removed, err)
			}
			if there(data) {
				t.Error("the plugin's data folder is still there")
			}
			for other, files := range signIns {
				for _, name := range files {
					if there(filepath.Join(home, name)) == (other == id) {
						t.Errorf("%s of %s: there %v", name, other, other == id)
					}
				}
			}
			for _, name := range settings {
				if !there(filepath.Join(home, name)) {
					t.Errorf("%s was deleted", name)
				}
			}
			if removed, err := sup.Uninstall(id); err != nil || removed {
				t.Fatalf("again: %v %v", removed, err)
			}
		})
	}
}

// The kubeconfig in the home goes when the Kubernetes plugin wrote it, also
// after kubectl changed it, and stays when it is the person's own.
func TestUninstallKubeconfig(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		stay bool
	}{
		"written by the plugin": {"# Written by credential-vault's Kubernetes plugin from the clusters in this vault.\nkind: Config\n", false},
		"changed by kubectl":    {"apiVersion: v1\ncontexts:\n- context:\n    cluster: prod/one\n  name: prod/one\n", false},
		"the person's":          {"apiVersion: v1\ncontexts:\n- context:\n    cluster: one\n  name: one\n", true},
	} {
		sup, home := newUninstallSup(t)
		path := filepath.Join(home, ".kube", "config")
		put(t, path, tc.body)
		if _, err := sup.Uninstall("kubernetes"); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if there(path) != tc.stay {
			t.Errorf("%s: there %v", name, !tc.stay)
		}
	}
}

// A link that leads out of the home is not followed, and what could not be
// deleted is an error; the rest is still deleted.
func TestUninstallFollowsNoLinkOutOfTheHome(t *testing.T) {
	sup, home := newUninstallSup(t)
	outside := t.TempDir()
	put(t, filepath.Join(outside, "config.yaml"), "x")
	if err := os.MkdirAll(filepath.Join(home, ".config"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(home, ".config", "doctl")); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(sup.dataDir, "digitalocean", "cli", "state")
	put(t, data, "x")
	if _, err := sup.Uninstall("digitalocean"); err == nil {
		t.Fatal("a sign-in that could not be deleted was not reported")
	}
	if !there(filepath.Join(outside, "config.yaml")) {
		t.Fatal("a file outside the home was deleted")
	}
	if there(data) {
		t.Fatal("the data folder stayed")
	}
}

// UninstallOthers clears what plugins that are not listed left, known sign-in
// or only a data folder, and leaves the listed ones alone.
func TestUninstallOthers(t *testing.T) {
	sup, home := newUninstallSup(t)
	put(t, filepath.Join(home, ".azure", "azureProfile.json"), "x")
	put(t, filepath.Join(home, ".config", "gh", "hosts.yml"), "x")
	put(t, filepath.Join(sup.dataDir, "git", "proxy", "tokens"), "x")
	put(t, filepath.Join(sup.dataDir, "wrangler", "cli", "login"), "x")
	gone, err := sup.UninstallOthers([]string{"azure-cli", "git"})
	if err != nil || !slices.Equal(gone, []string{"github-cli", "wrangler"}) {
		t.Fatalf("cleared %q %v", gone, err)
	}
	if !there(filepath.Join(home, ".azure", "azureProfile.json")) || !there(filepath.Join(sup.dataDir, "git", "proxy", "tokens")) {
		t.Fatal("an installed plugin lost its files")
	}
}

// Kevaso Admin's cluster folders go with it when its daemon could not take them
// back. One with a credential, or that the plugin did not name, stays, and a
// name is one folder's.
func TestUninstallKevasoAdminFolders(t *testing.T) {
	sup, home := newUninstallSup(t)
	dir := filepath.Join(home, ".kevaso")
	put(t, filepath.Join(dir, "clusters.d", "credential-vault.yaml"),
		"clusters:\n  home.lab: {dir: /elsewhere}\n  notes: {}\n  mine: {}\n  broken: {}\n  ../up: {}\n  ..: {}\n  linked: {}\n")
	for _, name := range []string{"home.lab", "notes", "mine", "broken", "other", "../up", ".."} {
		put(t, filepath.Join(dir, "clusters", name, "cluster.yaml"), "x")
		put(t, filepath.Join(dir, "clusters", name, "kvo-admin.yaml"), "x")
	}
	put(t, filepath.Join(dir, "clusters", "home.lab", "local.yaml"), "{}\n")
	put(t, filepath.Join(dir, "clusters", "notes", "local.yaml"), "sshKey: work\n")
	put(t, filepath.Join(dir, "clusters", "mine", "local.yaml"), "certificate: admin.crt\nkey: admin.key\n")
	put(t, filepath.Join(dir, "clusters", "broken", "local.yaml"), "[")
	outside := t.TempDir()
	put(t, filepath.Join(outside, "cluster.yaml"), "x")
	if err := os.Symlink(outside, filepath.Join(dir, "clusters", "linked")); err != nil {
		t.Fatal(err)
	}
	if removed, err := sup.Uninstall("kevaso-admin"); err != nil || !removed {
		t.Fatalf("uninstall: %v %v", removed, err)
	}
	for name, stays := range map[string]bool{
		"clusters.d/credential-vault.yaml": false, "clusters/home.lab": false,
		"clusters/notes/cluster.yaml": false, "clusters/notes/kvo-admin.yaml": false, "clusters/notes/local.yaml": true,
		"clusters/mine/cluster.yaml": true, "clusters/broken/cluster.yaml": true, "clusters/other/cluster.yaml": true,
		"up/cluster.yaml": true, "cluster.yaml": true,
	} {
		if there(filepath.Join(dir, name)) != stays {
			t.Errorf("%s: there %v", name, !stays)
		}
	}
	if !there(filepath.Join(outside, "cluster.yaml")) {
		t.Error("a file outside the home was deleted")
	}
}
