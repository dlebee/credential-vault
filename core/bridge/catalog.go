package bridge

// CatalogEntry is one plugin the catalog screen can offer.
type CatalogEntry struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Repository  string `json:"repository"`
	Path        string `json:"path,omitempty"`
	Official    bool   `json:"official"`
}

// Catalog lists plugins the UI may plan from a repository.
type Catalog interface {
	List() []CatalogEntry
}

// OfficialRepository is the repository reserved for every catalog plugin id.
const OfficialRepository = "github.com/dlebee/credential-vault"

// OfficialCatalog is the built-in list of plugins this app supports.
// Hello is omitted: it is a development plugin and is never listed.
// The ids below are reserved for OfficialRepository even before the
// first install; the installer refuses the same id from any other repository.
type OfficialCatalog struct{}

// List implements [Catalog].
func (OfficialCatalog) List() []CatalogEntry {
	return []CatalogEntry{
		{ID: "kubernetes", Name: "Kubernetes", Description: "kubectl with your clusters from every cloud plugin in the vault, one kubeconfig on your Mac", Repository: "github.com/dlebee/credential-vault", Path: "plugins/kubernetes", Official: true},
		{ID: "azure-cli", Name: "Azure CLI", Description: "az signed in inside the vault; kubelogin optional for AKS", Repository: "github.com/dlebee/credential-vault", Path: "plugins/azure-cli", Official: true},
		{ID: "github-cli", Name: "GitHub CLI", Description: "gh signed in with a device code; the token stays in the vault", Repository: "github.com/dlebee/credential-vault", Path: "plugins/github-cli", Official: true},
		{ID: "git", Name: "Git", Description: "git over HTTPS with tokens only for your hosts, and commit signing", Repository: "github.com/dlebee/credential-vault", Path: "plugins/git", Official: true},
		{ID: "digitalocean", Name: "DigitalOcean", Description: "doctl, your account and DOKS clusters", Repository: "github.com/dlebee/credential-vault", Path: "plugins/digitalocean", Official: true},
		{ID: "linode", Name: "Linode", Description: "linode-cli, your account and LKE clusters", Repository: "github.com/dlebee/credential-vault", Path: "plugins/linode", Official: true},
		{ID: "wrangler", Name: "Wrangler", Description: "Cloudflare's wrangler on your computer; its login stays in the vault", Repository: "github.com/dlebee/credential-vault", Path: "plugins/wrangler", Official: true},
		{ID: "ssh", Name: "SSH", Description: "SSH keys that stay in the vault, for ssh, git and scp on your computer", Repository: "github.com/dlebee/credential-vault", Path: "plugins/ssh", Official: true},
		{ID: "kevaso", Name: "Kevaso", Description: "kvo on your computer and in the vault's shell; its sign-ins stay in the vault", Repository: "github.com/dlebee/credential-vault", Path: "plugins/kevaso", Official: true},
		{ID: "kevaso-admin", Name: "Kevaso Admin", Description: "kvoadm on your computer and in the vault's shell; its administrator sign-ins stay in the vault", Repository: "github.com/dlebee/credential-vault", Path: "plugins/kevaso-admin", Official: true},
	}
}

// StaticCatalog is a fixed list, for tests.
type StaticCatalog []CatalogEntry

// List implements [Catalog].
func (s StaticCatalog) List() []CatalogEntry {
	return append([]CatalogEntry(nil), s...)
}
