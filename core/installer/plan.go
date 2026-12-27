package installer

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/core/resolver"
	"github.com/dlebee/credential-vault/spec/manifest"
)

// Source is where Plan reads one plugin release.
//
// Set Folder to install from a development directory. The plan's Developer
// field is then true, and Client must be nil. Otherwise the release is read
// from Client, or from the Releases client given to Open when Client is nil.
// Repo is the repository the manifest must name. Tag empty means the newest
// release; a set Tag is that release only.
type Source struct {
	// Repo is the repository identity. The manifest's repository must be
	// github.com/<Owner>/<Name> and its path must equal Path.
	Repo releases.Repo
	// Client lists and downloads Repo. Nil uses the installer's Releases
	// client. Tests pass a GitHub client pointed at a local server.
	Client releases.Source
	// Folder is a development directory laid out like a release.
	// When set, Developer is true on the plan.
	Folder *releases.LocalFolder
	// Tag is the release tag. Empty means Latest.
	Tag string
}

// InstallPlan is what the Add-to-a-vault screen shows, plus the verified
// files Apply writes. Apply takes the plan Plan or Update returned.
// Copying the value shares that plan; Apply may succeed only once.
type InstallPlan struct {
	// Vault is the vault this plan installs into.
	Vault string
	// Developer is true when the release came from a local folder.
	Developer bool
	// ID is the plugin id.
	ID string
	// Name is the plugin's display name.
	Name string
	// Version is the release version, without a leading v.
	Version string
	// Author is the display name of who made the plugin.
	Author string
	// Repository is github.com/owner/repo from the manifest.
	Repository string
	// Path is the plugin folder inside the repository. Empty when the
	// repository holds this plugin alone.
	Path string
	// Tag is the release tag.
	Tag string
	// Description is the catalog line. Empty when the manifest omitted it.
	Description string
	// License is the SPDX identifier. Empty when the manifest omitted it.
	License string
	// Tools are the required tools, resolved to a version and a source.
	// Optional tools are listed separately and are not in this slice.
	Tools []PlannedTool
	// Optional are tools the user adds from the plugin tab.
	Optional []OptionalTool
	// Daemons are the programs the vault will run, sorted by name.
	Daemons []PlannedDaemon
	// Hosts are the static network rules expanded with the values Plan
	// was given, in expansion order.
	Hosts []string
	// Dynamic is true when the plugin may ask for more hosts later.
	Dynamic bool
	// Variables are the values the screen offers, sorted by name.
	Variables []PlannedVariable
	// Exports are the export file names expanded for this vault.
	// The install screen lists each file so it can say the plugin
	// writes files the user may feed to other tools.
	Exports []string
	// Replaces is the installed version this plan updates. Empty for a
	// new install.
	Replaces string
	// NewHosts and NewTools count the network addresses and tools an
	// update adds to what is installed. Zero for a new install.
	NewHosts int
	NewTools int
	// NewHostNames are the addresses NewHosts counts, sorted, so the
	// approval can name them.
	NewHostNames []string
	// Diff is everything an update adds to what is installed, for the
	// approval and the screen. Empty for a new install.
	Diff UpdateDiff
	// InstalledChanged is true for an update when the installed
	// cvplugin.yaml or tool lock is not the one that was installed (it was
	// changed on this computer). Nothing in it is believed: NewHosts,
	// NewTools and Diff then hold everything the release asks for, and the
	// approval says so.
	InstalledChanged bool

	body *planBody
}

// PlannedTool is one required tool, locked to a version.
// Locked returns the manifest and the tool lock this plan installs, so
// the caller can fetch every file before Apply asks for Touch ID. Both
// are nil or empty for a zero plan.
func (p InstallPlan) Locked() (*manifest.Manifest, resolver.Lock) {
	if p.body == nil {
		return nil, resolver.Lock{}
	}
	return p.body.manifest, p.body.lock
}

type PlannedTool struct {
	// Name is the tool, such as "kubectl".
	Name string
	// Version is the exact version that will be locked.
	Version string
	// Source is who vouched for the digest: "dl.k8s.io",
	// "github:owner/repo", "pypi:name", or "pin".
	Source string
	// Range is the manifest constraint.
	Range string
	// URL is where the file will be downloaded.
	URL string
	// SHA256 is the lowercase hex digest, without a sha256: prefix.
	SHA256 string
}

// OptionalTool is a tool the user adds later from the plugin tab.
type OptionalTool struct {
	// Name is the tool.
	Name string
	// Range is the manifest constraint.
	Range string
	// Description is the one line shown for the tool.
	Description string
	// Suggest is another plugin id. Empty when the manifest omitted it.
	// It changes the tab's hint and never installs the tool.
	Suggest string
}

// PlannedDaemon is one program the vault will run.
type PlannedDaemon struct {
	// Name is the daemon.
	Name string
	// Channels are the pipes from the Mac, sorted by name.
	Channels []PlannedChannel
}

// PlannedChannel is one local port or socket.
type PlannedChannel struct {
	// Name is the channel.
	Name string
	// Type is tcp or unix.
	Type string
	// TLS is true when a tcp channel uses the app's certificate.
	TLS bool
}

// PlannedVariable is one value the install screen offers.
type PlannedVariable struct {
	// Name is the variable.
	Name string
	// Description is the label on the form.
	Description string
	// Type is host, text, or number.
	Type string
	// List is true when the variable holds several values.
	List bool
	// Choices are the values the form offers.
	Choices []string
	// Custom is true when the user may type a value that is not a choice.
	Custom bool
	// Pattern is the regular expression on a text or number value.
	// Empty when the manifest omitted it.
	Pattern string
	// Values are the values Plan expanded with. Empty when none were given.
	Values []string
}

// planBody is the verified release Apply writes. It is not copied out.
type planBody struct {
	ins       *Installer
	files     map[string][]byte
	sums      []byte
	manifest  *manifest.Manifest
	lock      resolver.Lock
	vars      map[string][]string
	developer bool
	folder    string
	repo      releases.Repo
	repoID    int64
	tag       string
	replaces  string
	// installed is what an update's plan found when it compared the
	// installed copy with its record.
	installed installedCopy
	applied   bool
}

// Plan fetches a release and returns what the install screen shows.
//
// It downloads the release (Latest when source.Tag is empty, otherwise
// that tag), checks it against SHA256SUMS, parses and validates
// cvplugin.yaml, checks the tag, checks that the manifest's repository
// equals the source repository, checks that each manifest asset digest
// equals the file, resolves required tools, and expands rules and exports
// with vars. It does not prompt and does not write.
//
// vars maps each declared variable to the values to expand with. A
// variable used by a rule or an export must have a value. A plugin that
// is already in the vault returns ErrInstalled; use Update.
func (ins *Installer) Plan(ctx context.Context, src Source, vault string, vars map[string][]string) (InstallPlan, error) {
	return ins.plan(ctx, src, vault, vars, false)
}

func (ins *Installer) plan(ctx context.Context, src Source, vault string, vars map[string][]string, allowInstalled bool) (InstallPlan, error) {
	if err := ins.ready(); err != nil {
		return InstallPlan{}, err
	}
	if err := ctxErr(ctx); err != nil {
		return InstallPlan{}, err
	}
	if err := checkVault(vault); err != nil {
		return InstallPlan{}, err
	}
	if src.Folder != nil && src.Client != nil {
		return InstallPlan{}, fmt.Errorf("installer: set a repository client or a local folder, not both")
	}
	if src.Folder == nil && src.Client == nil && ins.releases == nil {
		return InstallPlan{}, fmt.Errorf("installer: no release client")
	}

	developer := src.Folder != nil
	client := src.Client
	folder := ""
	if developer {
		if err := ins.checkFolder(ctx, allowInstalled); err != nil {
			return InstallPlan{}, err
		}
		client = src.Folder
		abs, err := filepath.Abs(src.Folder.Dir)
		if err != nil {
			return InstallPlan{}, fmt.Errorf("installer: local folder: %w", err)
		}
		folder = abs
	} else if client == nil {
		client = ins.releases
	}

	var (
		rel releases.Release
		err error
	)
	if src.Tag == "" {
		rel, err = client.Latest(ctx, src.Repo)
	} else {
		rel, err = client.Get(ctx, src.Repo, src.Tag)
	}
	if err != nil {
		return InstallPlan{}, fmt.Errorf("installer: fetch: %w", err)
	}
	if !developer && !rel.Immutable {
		return InstallPlan{}, fmt.Errorf("installer: %s: %w", rel.Tag, ErrMutable)
	}

	files, sums, err := download(ctx, client, rel)
	if err != nil {
		return InstallPlan{}, err
	}
	if err := releases.VerifyFiles(sums, files); err != nil {
		return InstallPlan{}, fmt.Errorf("installer: verify: %w", err)
	}
	raw, ok := files["cvplugin.yaml"]
	if !ok {
		return InstallPlan{}, fmt.Errorf("installer: cvplugin.yaml: %w", releases.ErrMissing)
	}
	m, err := manifest.Parse(raw)
	if err != nil {
		return InstallPlan{}, fmt.Errorf("installer: cvplugin.yaml: %w", err)
	}
	if err := m.CheckTag(rel.Tag); err != nil {
		return InstallPlan{}, fmt.Errorf("installer: %w", err)
	}
	if err := matchRepo(m, src.Repo); err != nil {
		return InstallPlan{}, err
	}
	if err := checkMinApp(m, ins.app); err != nil {
		return InstallPlan{}, err
	}
	if err := ins.checkPublisher(m.ID, m.Repository); err != nil {
		return InstallPlan{}, err
	}
	if want, ok := reservedRepo(m.ID); ok && developer && ins.releaseBuild() {
		return InstallPlan{}, fmt.Errorf("installer: plugin id %s is reserved for releases of %s and cannot be installed from a folder: %w", m.ID, want, ErrPublisher)
	}
	if err := matchAssets(m, files); err != nil {
		return InstallPlan{}, err
	}
	if err := ins.checkDaemons(m); err != nil {
		return InstallPlan{}, err
	}

	if !allowInstalled {
		_, found, err := ins.lookup(vault, m.ID)
		if err != nil {
			return InstallPlan{}, err
		}
		if found {
			return InstallPlan{}, fmt.Errorf("installer: %s %s: %w", vault, m.ID, ErrInstalled)
		}
	}

	lock, err := resolver.Resolve(ctx, m, ins.arch, ins.lockOptions(nil))
	if err != nil {
		return InstallPlan{}, fmt.Errorf("installer: tools: %w", err)
	}
	if allowInstalled {
		// An update keeps the values recorded at install, minus any the
		// new version no longer declares (Git dropped its hosts list).
		vars = declaredVars(m, vars)
	}
	hosts, err := m.ExpandStaticRules(vars)
	if err != nil {
		return InstallPlan{}, fmt.Errorf("installer: rules: %w", err)
	}
	exports, err := m.ExpandExports(vault, m.ID, vars)
	if err != nil {
		return InstallPlan{}, fmt.Errorf("installer: exports: %w", err)
	}

	plan := InstallPlan{
		Vault:       vault,
		Developer:   developer,
		ID:          m.ID,
		Name:        m.Name,
		Version:     m.Version,
		Author:      m.Author,
		Repository:  m.Repository,
		Path:        m.Path,
		Tag:         rel.Tag,
		Description: m.Description,
		License:     m.License,
		Tools:       plannedTools(lock),
		Optional:    plannedOptional(m),
		Daemons:     plannedDaemons(m),
		Hosts:       nonNil(hosts),
		Dynamic:     dynamicOf(m),
		Variables:   plannedVariables(m, vars),
		Exports:     nonNil(exports),
		body: &planBody{
			ins:       ins,
			files:     files,
			sums:      sums,
			manifest:  m,
			lock:      lock,
			vars:      copyVars(vars),
			developer: developer,
			folder:    folder,
			repo:      src.Repo,
			repoID:    rel.RepoID,
			tag:       rel.Tag,
		},
	}
	return plan, nil
}

func matchRepo(m *manifest.Manifest, repo releases.Repo) error {
	want := "github.com/" + repo.Owner + "/" + repo.Name
	if !strings.EqualFold(m.Repository, want) || m.Path != repo.Path {
		return fmt.Errorf("installer: manifest repository %s path %q, source %s path %q: %w",
			m.Repository, m.Path, want, repo.Path, ErrRepository)
	}
	return nil
}

func matchAssets(m *manifest.Manifest, files map[string][]byte) error {
	seen := map[string]bool{}
	names := make([]string, 0, len(m.Assets))
	for name := range m.Assets {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		body, ok := files[name]
		if !ok {
			return fmt.Errorf("installer: asset %s: %w", name, releases.ErrMissing)
		}
		if err := digestEqual(m.Assets[name], body); err != nil {
			return fmt.Errorf("installer: asset %s: %w", name, err)
		}
		seen[name] = true
	}
	extra := make([]string, 0)
	for name := range files {
		if name == "cvplugin.yaml" || seen[name] {
			continue
		}
		extra = append(extra, name)
	}
	sort.Strings(extra)
	if len(extra) > 0 {
		return fmt.Errorf("installer: %s is not in the manifest assets: %w", extra[0], ErrDigest)
	}
	return nil
}

func digestEqual(digest string, file []byte) error {
	if digest == releases.PlaceholderDigest || strings.Contains(digest, "\u2026") {
		return releases.ErrPlaceholder
	}
	hexPart, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(hexPart) != 64 {
		return fmt.Errorf("%w: %q", ErrDigest, digest)
	}
	want, err := hex.DecodeString(hexPart)
	if err != nil {
		return fmt.Errorf("%w: %q", ErrDigest, digest)
	}
	sum := sha256.Sum256(file)
	if subtle.ConstantTimeCompare(want, sum[:]) != 1 {
		return fmt.Errorf("%w: got %s want %s", ErrDigest, hex.EncodeToString(sum[:]), strings.ToLower(hexPart))
	}
	return nil
}

func (ins *Installer) checkDaemons(m *manifest.Manifest) error {
	names := make([]string, 0, len(m.Daemons))
	for name := range m.Daemons {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		asset := name + "-linux-" + ins.arch
		if _, ok := m.Assets[asset]; !ok {
			return fmt.Errorf("installer: daemon %s: no %s asset for %s", name, asset, ins.arch)
		}
	}
	return nil
}

func download(ctx context.Context, client releases.Source, rel releases.Release) (map[string][]byte, []byte, error) {
	files := map[string][]byte{}
	var sums []byte
	sawSums := false
	for _, asset := range rel.Assets {
		body, err := readAsset(ctx, client, asset)
		if err != nil {
			return nil, nil, err
		}
		if asset.Name == releases.SumsName {
			sums = body
			sawSums = true
			continue
		}
		if _, dup := files[asset.Name]; dup {
			return nil, nil, fmt.Errorf("installer: asset %s listed twice", asset.Name)
		}
		files[asset.Name] = body
	}
	if !sawSums {
		return nil, nil, fmt.Errorf("installer: %s: %w", releases.SumsName, releases.ErrMissing)
	}
	return files, sums, nil
}

func readAsset(ctx context.Context, client releases.Source, asset releases.Asset) ([]byte, error) {
	if asset.Size < 0 {
		return nil, fmt.Errorf("installer: %s: negative size", asset.Name)
	}
	if asset.Size > releases.MaxAssetBytes {
		return nil, fmt.Errorf("installer: %s: %w", asset.Name, releases.ErrTooLarge)
	}
	rc, err := client.Open(ctx, asset)
	if err != nil {
		return nil, fmt.Errorf("installer: download %s: %w", asset.Name, err)
	}
	defer rc.Close()
	buf, err := io.ReadAll(io.LimitReader(rc, releases.MaxAssetBytes+1))
	if err != nil {
		return nil, fmt.Errorf("installer: download %s: %w", asset.Name, err)
	}
	if int64(len(buf)) > releases.MaxAssetBytes {
		return nil, fmt.Errorf("installer: %s: %w", asset.Name, releases.ErrTooLarge)
	}
	if int64(len(buf)) != asset.Size {
		return nil, fmt.Errorf("installer: %s: size %d, asset says %d", asset.Name, len(buf), asset.Size)
	}
	return buf, nil
}

func plannedTools(lock resolver.Lock) []PlannedTool {
	out := make([]PlannedTool, 0, len(lock.Tools))
	for _, tool := range lock.Tools {
		if tool.Optional {
			continue
		}
		out = append(out, PlannedTool{
			Name:    tool.Name,
			Version: tool.Version,
			Source:  tool.VerifiedBy,
			Range:   tool.Range,
			URL:     tool.URL,
			SHA256:  tool.SHA256,
		})
	}
	return out
}

func plannedOptional(m *manifest.Manifest) []OptionalTool {
	names := make([]string, 0)
	for name, tool := range m.Tools {
		if tool.Optional {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out := make([]OptionalTool, 0, len(names))
	for _, name := range names {
		tool := m.Tools[name]
		out = append(out, OptionalTool{
			Name:        name,
			Range:       tool.Version,
			Description: tool.Description,
			Suggest:     tool.Suggest,
		})
	}
	return out
}

func plannedDaemons(m *manifest.Manifest) []PlannedDaemon {
	names := make([]string, 0, len(m.Daemons))
	for name := range m.Daemons {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]PlannedDaemon, 0, len(names))
	for _, name := range names {
		d := m.Daemons[name]
		chans := make([]string, 0, len(d.Channels))
		for c := range d.Channels {
			chans = append(chans, c)
		}
		sort.Strings(chans)
		item := PlannedDaemon{Name: name, Channels: make([]PlannedChannel, 0, len(chans))}
		for _, c := range chans {
			ch := d.Channels[c]
			item.Channels = append(item.Channels, PlannedChannel{Name: c, Type: ch.Type, TLS: ch.TLS})
		}
		out = append(out, item)
	}
	return out
}

func plannedVariables(m *manifest.Manifest, vars map[string][]string) []PlannedVariable {
	names := make([]string, 0, len(m.Variables))
	for name := range m.Variables {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]PlannedVariable, 0, len(names))
	for _, name := range names {
		spec := m.Variables[name]
		item := PlannedVariable{
			Name:        name,
			Description: spec.Description,
			Type:        spec.Type,
			List:        spec.List,
			Choices:     append([]string(nil), spec.Choices...),
			Custom:      spec.Custom,
			Pattern:     spec.Pattern,
			Values:      []string{},
		}
		if item.Choices == nil {
			item.Choices = []string{}
		}
		if vals, ok := vars[name]; ok {
			item.Values = append([]string(nil), vals...)
		}
		out = append(out, item)
	}
	return out
}

// sameTools reports whether the required tools in got match the plan lock.
// Optional tools are compared only when both locks include them.
func sameRequired(plan, got resolver.Lock) error {
	var required []resolver.Locked
	for _, tool := range got.Tools {
		if !tool.Optional {
			required = append(required, tool)
		}
	}
	delta, err := resolver.Diff(plan, resolver.Lock{Plugin: plan.Plugin, Version: plan.Version, Arch: plan.Arch, Tools: required})
	if err != nil {
		return err
	}
	if len(delta.Added) > 0 || len(delta.Removed) > 0 || len(delta.Changed) > 0 {
		return fmt.Errorf("installer: tools changed since the plan; plan again")
	}
	return nil
}

func includeOptional(m *manifest.Manifest, names []string) map[string]bool {
	include := map[string]bool{}
	for _, name := range names {
		tool, ok := m.Tools[name]
		if !ok || !tool.Optional {
			continue
		}
		include[name] = true
	}
	return include
}

func optionalNames(lock resolver.Lock) []string {
	var names []string
	for _, tool := range lock.Tools {
		if tool.Optional {
			names = append(names, tool.Name)
		}
	}
	slices.Sort(names)
	if names == nil {
		return []string{}
	}
	return names
}

// declaredVars keeps only the variables m declares.
func declaredVars(m *manifest.Manifest, vars map[string][]string) map[string][]string {
	out := map[string][]string{}
	for k, v := range vars {
		if _, ok := m.Variables[k]; ok {
			out[k] = v
		}
	}
	return out
}

// checkMinApp refuses a release whose manifest needs a newer app than app.
// A development build ("dev"), an empty version, and an app version that
// is not a semver skip the check.
func checkMinApp(m *manifest.Manifest, app string) error {
	if m == nil || m.MinApp == "" || app == "" || app == "dev" {
		return nil
	}
	cmp, err := toolsrc.Compare(app, m.MinApp)
	if err != nil || cmp >= 0 {
		return nil
	}
	return &AppTooOldError{Plugin: m.Name, Version: m.Version, MinApp: m.MinApp, App: strings.TrimPrefix(app, "v")}
}

// AppTooOldError is returned by Plan and Update when a release's minApp is
// newer than the running app. errors.Is(err, ErrAppTooOld) is true.
type AppTooOldError struct {
	// Plugin is the plugin's display name, such as Git.
	Plugin string
	// Version is the release that was refused.
	Version string
	// MinApp is the release's minApp.
	MinApp string
	// App is the running app's version.
	App string
}

func (e *AppTooOldError) Error() string {
	return fmt.Sprintf("installer: %s %s needs Credential Vault %s or newer; this is %s. Update Credential Vault first.",
		e.Plugin, e.Version, e.MinApp, e.App)
}

// Is reports ErrAppTooOld.
func (e *AppTooOldError) Is(target error) bool { return target == ErrAppTooOld }
