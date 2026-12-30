package supervisor

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"syscall"

	"gopkg.in/yaml.v3"
)

// signInFiles is what each plugin's tool keeps of a sign-in in the vault's
// shared home, outside the plugin's own data folder. Only sign-in state is
// listed: settings the person made (az's config, gh's config.yml, az
// extensions) stay. The list is fixed here and never comes from a plugin.
//
// Plugins that use another one's sign-in are not listed for it: Kubernetes
// uses az's and Git uses gh's, and removing Azure CLI or GitHub CLI ends
// it for them too.
var signInFiles = map[string][]string{
	"azure-cli": {
		".azure/azureProfile.json",              // the accounts and subscriptions
		".azure/msal_token_cache.json",          // access and refresh tokens
		".azure/msal_token_cache.bin",           // the same, encrypted
		".azure/msal_http_cache.bin",            // the sign-in library's answers
		".azure/service_principal_entries.json", // service principals' secrets
		".azure/service_principal_entries.bin",  // the same, encrypted
		".azure/accessTokens.json",              // tokens of az before 2.30
		".azure/aksServicePrincipal.json",       // a secret az aks made
		".azure/azuredevops/personalAccessTokens",
	},
	"github-cli": {
		".config/gh/hosts.yml", // accounts and their tokens
	},
	"digitalocean": {
		".config/doctl/config.yaml", // the API token
		".config/doctl/config.yaml.tmp",
		".config/doctl/cache/exec-credential", // cluster tokens
	},
	"linode": {
		".config/linode-cli", // the API token
		".config/linode-cli.tmp",
		".linode-cli", // where older versions keep it
	},
	"kubernetes": {
		homeKubeconfig, // only when it holds this plugin's clusters
		homeKubeconfig + ".tmp",
		".kube/cache/kubelogin", // tokens of kubelogin's own sign-ins
	},
	"kevaso": {
		".kevaso/config.d/credential-vault.yaml", // the plugin's contexts for kvo
		".kevaso/tokens",                         // of a kvo login in the shell
		".kevaso/contexts",                       // certificates and keys, the same way
	},
	"kevaso-admin": {
		kvoadmClusters, // where kvoadm finds the plugin, and the cluster folders it names
	},
}

// kvoadmClusters is where Kevaso Admin names the cluster folders it made for
// kvoadm in the vault's shell.
const kvoadmClusters = ".kevaso/clusters.d/credential-vault.yaml"

// kvoadmNameRE is a cluster's name there: one part of a path, and never "..".
var kvoadmNameRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,38}[a-z0-9])?$`)

// homeKubeconfig is where the Kubernetes plugin merges its clusters, with
// their credentials, for kubectl in the vault's shell.
const homeKubeconfig = ".kube/config"

// homeKubeHeader starts the file the Kubernetes plugin writes there.
const homeKubeHeader = "# Written by credential-vault's Kubernetes plugin"

// Uninstall is RemovePlugin for a plugin that leaves the vault: it also
// deletes the sign-in the plugin's tool keeps in the shared home. Every
// part is tried, whatever another one answered. removed reports whether
// anything was there to delete.
func (s *Supervisor) Uninstall(plugin string) (removed bool, err error) {
	if err := s.StopPlugin(plugin); err != nil {
		return false, err
	}
	data := filepath.Join(s.dataDir, plugin)
	if _, serr := os.Lstat(data); serr == nil {
		removed = true
	}
	err = s.RemovePlugin(plugin)
	syncDir(os.Open(s.dataDir))
	gone, serr := s.removeSignIn(plugin)
	return removed || gone, errors.Join(err, serr)
}

// UninstallOthers is Uninstall for every plugin that left something in the
// vault and is not in keep. It returns the ids it deleted something of.
func (s *Supervisor) UninstallOthers(keep []string) ([]string, error) {
	if s == nil {
		return nil, errors.New("supervisor: nil supervisor")
	}
	ids := map[string]bool{}
	for id := range signInFiles {
		ids[id] = true
	}
	ents, err := os.ReadDir(s.dataDir)
	if err != nil {
		return nil, fmt.Errorf("supervisor: data directory: %w", err)
	}
	for _, ent := range ents {
		if ent.IsDir() && validName(ent.Name()) {
			ids[ent.Name()] = true
		}
	}
	var gone []string
	var errs []error
	for id := range ids {
		if slices.Contains(keep, id) {
			continue
		}
		removed, err := s.Uninstall(id)
		if removed {
			gone = append(gone, id)
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	sort.Strings(gone)
	return gone, errors.Join(errs...)
}

// removeSignIn deletes plugin's sign-in files from the home. The home is
// opened as a root: a link that leads out of it is not followed, and the
// files behind it are reported as not deleted.
func (s *Supervisor) removeSignIn(plugin string) (removed bool, err error) {
	files := signInFiles[plugin]
	if len(files) == 0 {
		return false, nil
	}
	home, err := os.OpenRoot(s.home)
	if err != nil {
		return false, fmt.Errorf("supervisor: home: %w", err)
	}
	defer home.Close()
	var errs []error
	for _, name := range files {
		_, err := home.Lstat(name)
		if err == nil && name == homeKubeconfig {
			var ours bool
			if ours, err = s.ownKubeconfig(home); err == nil && !ours {
				continue
			}
		}
		if err == nil && name == kvoadmClusters {
			// First what it names: without it nothing knows these folders.
			err = dropClusterFolders(home)
		}
		if err == nil {
			if err = home.RemoveAll(name); err == nil {
				removed = true
				// On the disk before the app is told: a lock may stop the
				// machine at any moment.
				syncDir(home.Open(path.Dir(name)))
			}
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			errs = append(errs, fmt.Errorf("supervisor: sign-in of %s: %w", plugin, err))
		}
	}
	return removed, errors.Join(errs...)
}

// dropClusterFolders deletes what Kevaso Admin made in the cluster folders that
// its file names, as its daemon does at a sign-out (guest/kvod/shell.go): that
// one does not run when the plugin was removed from a locked vault. A folder
// with a credential of its own is the person's and stays.
func dropClusterFolders(home *os.Root) error {
	raw, err := home.ReadFile(kvoadmClusters)
	if err != nil {
		return err
	}
	var made struct{ Clusters map[string]any }
	if yaml.Unmarshal(raw, &made) != nil {
		return nil // it names none
	}
	var errs []error
	for name := range made.Clusters {
		if !kvoadmNameRE.MatchString(name) {
			continue
		}
		folder := path.Join(".kevaso/clusters", name)
		local := map[string]any{}
		raw, err := home.ReadFile(path.Join(folder, "local.yaml"))
		if err != nil && !errors.Is(err, fs.ErrNotExist) || yaml.Unmarshal(raw, &local) != nil || local["certificate"] != nil || local["key"] != nil {
			continue
		}
		files := []string{"cluster.yaml", "kvo-admin.yaml"}
		if len(local) == 0 {
			files = append(files, "local.yaml")
		}
		for _, file := range files {
			if err := home.Remove(path.Join(folder, file)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		}
		_ = home.Remove(folder) // stays with anything else in it
	}
	syncDir(home.Open(".kevaso/clusters"))
	return errors.Join(errs...)
}

// ownKubeconfig reports whether the kubeconfig in the home is the one the
// Kubernetes plugin writes. kubectl drops the header when it changes the
// file; the plugin's contexts are still named after the vault.
func (s *Supervisor) ownKubeconfig(home *os.Root) (bool, error) {
	raw, err := home.ReadFile(homeKubeconfig)
	if err != nil {
		return false, err
	}
	return bytes.HasPrefix(raw, []byte(homeKubeHeader)) || bytes.Contains(raw, []byte("name: "+s.vault+"/")), nil
}

// syncDir writes a folder's removals to the disk, as far as the system
// can: not every one syncs folders.
func syncDir(dir *os.File, err error) {
	if err != nil {
		return
	}
	_ = dir.Sync()
	_ = dir.Close()
}
