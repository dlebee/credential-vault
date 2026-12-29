package installer

import (
	"context"
	"fmt"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/dlebee/credential-vault/core/device"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/core/resolver"
	"github.com/dlebee/credential-vault/spec/manifest"
)

// UpdateDiff is what an update adds on top of the installed plugin.
//
// Asks is true when the update adds a host, a tool, a daemon, a channel,
// an export, a runtime, or a call between plugins, makes a channel easier
// to reach, turns dynamic rules on, or takes a tool from another source.
// A newer build of a tool that was already locked, from the same source,
// is ChangedTools and does not by itself count as something new.
// Removed hosts and tools are applied but are not "new".
type UpdateDiff struct {
	// NewHosts are static hosts the new release adds, sorted.
	NewHosts []string
	// NewTools are tools the new lock adds, sorted by name.
	NewTools []resolver.Locked
	// NewToolSources says where each of NewTools comes from, sorted by
	// name.
	NewToolSources []ToolSource
	// ChangedTools are tools whose locked file moved, sorted by name.
	ChangedTools []resolver.ToolChange
	// NewSources are tools that were already locked and now come from
	// somewhere else, sorted by name.
	NewSources []ToolSource
	// DynamicOn is true when the installed plugin could not ask for
	// hosts and the new release sets networkRules.dynamic.
	DynamicOn bool
	// NewDaemons are daemon names the new release adds, sorted.
	NewDaemons []string
	// NewExports are export names the new release adds, sorted.
	NewExports []string
	// NewChannels are the "daemon/channel" pairs the new release adds,
	// those of a new daemon included, sorted.
	NewChannels []string
	// OpenedChannels are "daemon/channel" pairs that were installed and
	// that the new release makes easier to reach: a socket that becomes a
	// TCP port, or a TCP port that stops using TLS. Sorted.
	OpenedChannels []string
	// ChannelKinds says what each of NewChannels and OpenedChannels is in
	// the new release: "TCP port with TLS", "TCP port without TLS", or
	// "socket".
	ChannelKinds map[string]string
	// NewRuntimes are shared runtimes the new release adds, sorted.
	NewRuntimes []string
	// NewAccepts are calls the new release lets other plugins answer for
	// this one, as <namespace>/v<N>/<call>, sorted.
	NewAccepts []string
	// NewProvides are calls the new release answers for other plugins,
	// as <plugin id>: <namespace>/v<N>/<call>, sorted.
	NewProvides []string
}

// ToolSource is where an update takes a tool from.
type ToolSource struct {
	// Name is the tool.
	Name string
	// Source is who vouches for the file, as in PlannedTool.
	Source string
	// URL is the address of a pinned file. Empty for every other source.
	URL string
}

// Also says in counts what the update adds apart from addresses and
// tools, as a sentence of the approval without its full stop. It is empty
// when there is nothing more to say. It holds none of the plugin's words.
func (d UpdateDiff) Also() string {
	var adds, says []string
	if n := len(d.NewDaemons); n > 0 {
		adds = append(adds, countOf(n, "program", "programs")+" in the vault")
	}
	if n := len(d.NewExports); n > 0 {
		adds = append(adds, countOf(n, "file", "files")+" on "+device.This)
	}
	if n := len(d.NewChannels); n > 0 {
		adds = append(adds, countOf(n, "local port or socket", "local ports or sockets"))
	}
	if n := len(d.NewRuntimes); n > 0 {
		adds = append(adds, countOf(n, "runtime", "runtimes"))
	}
	if n := len(d.NewAccepts) + len(d.NewProvides); n > 0 {
		adds = append(adds, countOf(n, "call between plugins", "calls between plugins"))
	}
	if len(adds) > 0 {
		says = append(says, "adds "+listOf(adds))
	}
	if n := len(d.OpenedChannels); n > 0 {
		says = append(says, "makes "+countOf(n, "local port or socket", "local ports or sockets")+" easier to reach")
	}
	if n := len(d.NewSources); n > 0 {
		says = append(says, "gets "+countOf(n, "tool", "tools")+" from another source")
	}
	if d.DynamicOn {
		says = append(says, "may ask for more addresses later")
	}
	if len(says) == 0 {
		return ""
	}
	return "It also " + listOf(says)
}

// AlsoShort says what Also says in fewer words, for an approval that Also
// would make longer than an approval may be. Every kind keeps its count.
func (d UpdateDiff) AlsoShort() string {
	var parts []string
	add := func(n int, one, many, then string) {
		if n > 0 {
			parts = append(parts, countOf(n, one, many)+then)
		}
	}
	add(len(d.NewDaemons), "program", "programs", "")
	add(len(d.NewExports), "file", "files", "")
	add(len(d.NewChannels), "port or socket", "ports or sockets", "")
	add(len(d.NewRuntimes), "runtime", "runtimes", "")
	add(len(d.NewAccepts)+len(d.NewProvides), "call between plugins", "calls between plugins", "")
	add(len(d.OpenedChannels), "port or socket", "ports or sockets", " easier to reach")
	add(len(d.NewSources), "tool", "tools", " from another source")
	if d.DynamicOn {
		parts = append(parts, "more addresses later")
	}
	if len(parts) == 0 {
		return ""
	}
	return "Also new: " + strings.Join(parts, ", ")
}

func countOf(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// listOf joins parts as "a", "a and b", or "a, b and c".
func listOf(parts []string) string {
	last := len(parts) - 1
	if last < 1 {
		return strings.Join(parts, "")
	}
	return strings.Join(parts[:last], ", ") + " and " + parts[last]
}

// And is what d and more add together, without the kinds of channels: two
// plugins may each have a channel of the same name.
func (d UpdateDiff) And(more UpdateDiff) UpdateDiff {
	return UpdateDiff{
		NewHosts:       slices.Concat(d.NewHosts, more.NewHosts),
		NewTools:       slices.Concat(d.NewTools, more.NewTools),
		ChangedTools:   slices.Concat(d.ChangedTools, more.ChangedTools),
		NewToolSources: slices.Concat(d.NewToolSources, more.NewToolSources),
		NewDaemons:     slices.Concat(d.NewDaemons, more.NewDaemons),
		NewExports:     slices.Concat(d.NewExports, more.NewExports),
		NewChannels:    slices.Concat(d.NewChannels, more.NewChannels),
		OpenedChannels: slices.Concat(d.OpenedChannels, more.OpenedChannels),
		NewSources:     slices.Concat(d.NewSources, more.NewSources),
		NewRuntimes:    slices.Concat(d.NewRuntimes, more.NewRuntimes),
		NewAccepts:     slices.Concat(d.NewAccepts, more.NewAccepts),
		NewProvides:    slices.Concat(d.NewProvides, more.NewProvides),
		DynamicOn:      d.DynamicOn || more.DynamicOn,
	}
}

// Asks reports whether the update asks for something the installed
// plugin did not have. QuietUpdates may skip the prompt only when this
// is false.
func (d UpdateDiff) Asks() bool {
	return len(d.NewHosts) > 0 || len(d.NewTools) > 0 || d.DynamicOn ||
		len(d.NewDaemons) > 0 || len(d.NewExports) > 0 || len(d.NewChannels) > 0 ||
		len(d.NewSources) > 0 || len(d.OpenedChannels) > 0 || len(d.NewRuntimes) > 0 ||
		len(d.NewAccepts) > 0 || len(d.NewProvides) > 0
}

// Update is the result of planning the newest release of an installed plugin.
type Update struct {
	// Plan is the new release, ready for Apply when NeedsApproval is true.
	// When Applied is true, the plan has already been written.
	Plan InstallPlan
	// Diff is what the new release adds.
	Diff UpdateDiff
	// NeedsApproval is true when the caller must call Apply.
	// An update that asks for something new always needs approval.
	// An update that asks for nothing new needs approval unless
	// QuietUpdates is set. An update of a plugin whose installed copy was
	// changed always needs approval.
	NeedsApproval bool
	// Applied is true when the update was written without a prompt.
	Applied bool
}

// Newest returns the version of the newest release of an installed plugin.
// It reads only the list of releases. A plugin installed from a folder has
// no releases to compare with: Newest returns "" for it.
func (ins *Installer) Newest(ctx context.Context, vault, id string) (string, error) {
	if err := ins.ready(); err != nil {
		return "", err
	}
	if err := checkVault(vault); err != nil {
		return "", err
	}
	if err := checkID(id); err != nil {
		return "", err
	}
	rec, found, err := ins.lookup(vault, id)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("installer: %s %s: %w", vault, id, ErrNotInstalled)
	}
	if rec.Developer {
		return "", nil
	}
	src, err := ins.sourceFor(rec)
	if err != nil {
		return "", err
	}
	rel, err := src.Client.Latest(ctx, src.Repo)
	if err != nil {
		return "", fmt.Errorf("installer: fetch: %w", err)
	}
	// Tags are v1.2.3, or plugins/git/v1.2.3 for a plugin in a folder.
	return strings.TrimPrefix(path.Base(rel.Tag), "v"), nil
}

// Update plans the newest release of an installed plugin and diffs it
// against the installed one.
//
// The newest release is Latest from the source recorded at install: the
// repository, or the development folder. A release that is not newer and
// changes nothing returns ErrCurrent. A release older than the installed
// version returns ErrOlder.
//
// When the diff asks for nothing new and QuietUpdates is set, Update
// writes the release and returns Applied. Otherwise it returns the plan
// with NeedsApproval set, and the caller shows the diff and calls Apply.
// Cancelling that prompt leaves the installed version in place.
func (ins *Installer) Update(ctx context.Context, vault, id string) (Update, error) {
	if err := ins.ready(); err != nil {
		return Update{}, err
	}
	if err := ctxErr(ctx); err != nil {
		return Update{}, err
	}
	if err := checkVault(vault); err != nil {
		return Update{}, err
	}
	if err := checkID(id); err != nil {
		return Update{}, err
	}

	// The installed manifest and lock decide what counts as new in the
	// approval. A copy that was changed on this computer is not believed:
	// everything the release asks for then counts as new.
	oldManifest, oldLock, rec, installed, err := ins.loadInstalledForUpdate(vault, id)
	if err != nil {
		return Update{}, err
	}
	if rec.Arch != ins.arch {
		return Update{}, fmt.Errorf("installer: %s is installed for %s, this installer is %s", id, rec.Arch, ins.arch)
	}

	src, err := ins.sourceFor(rec)
	if err != nil {
		return Update{}, err
	}
	plan, err := ins.plan(ctx, src, vault, rec.Variables, true)
	if err != nil {
		return Update{}, err
	}
	if plan.ID != id {
		return Update{}, fmt.Errorf("installer: release id %s, installed id %s", plan.ID, id)
	}
	if rec.RepoID != 0 && plan.body.repoID != 0 && rec.RepoID != plan.body.repoID {
		return Update{}, fmt.Errorf("installer: repository id %d, installed id %d: %w", plan.body.repoID, rec.RepoID, releases.ErrRepoID)
	}

	cmp, err := toolsrc.Compare(plan.Version, rec.Version)
	if err != nil {
		return Update{}, fmt.Errorf("installer: compare %s and %s: %w", plan.Version, rec.Version, err)
	}
	if cmp < 0 {
		return Update{}, fmt.Errorf("installer: %s %s is older than installed %s: %w", id, plan.Version, rec.Version, ErrOlder)
	}

	// Re-resolve with the optional tools that were installed, so a tool
	// the user added stays in the lock and a new required tool shows up
	// as added.
	include := includeOptional(plan.body.manifest, rec.Optional)
	lock, err := resolver.Resolve(ctx, plan.body.manifest, ins.arch, ins.lockOptions(include))
	if err != nil {
		return Update{}, fmt.Errorf("installer: tools: %w", err)
	}
	plan.body.lock = lock
	plan.Tools = plannedTools(lock)
	plan.Replaces = rec.Version
	plan.body.replaces = rec.Version
	plan.InstalledChanged = installed == copyChanged
	plan.body.installed = installed

	diff, removed, err := diffRelease(oldManifest, plan.body.manifest, oldLock, lock, rec.Variables, vault, id)
	if err != nil {
		return Update{}, err
	}
	if cmp == 0 && !diff.Asks() && !removed && len(diff.ChangedTools) == 0 && installed != copyChanged {
		delta, err := resolver.Diff(oldLock, lock)
		if err != nil {
			return Update{}, fmt.Errorf("installer: tools: %w", err)
		}
		if len(delta.Removed) == 0 {
			return Update{}, fmt.Errorf("installer: %s %s: %w", vault, id, ErrCurrent)
		}
	}

	// The vault may have changed while the release was read.
	_, _, now, err := ins.loadInstalled(vault, id)
	if err != nil {
		return Update{}, err
	}
	if now.Version != rec.Version || now.Tag != rec.Tag {
		return Update{}, fmt.Errorf("installer: %s %s: %w", vault, id, ErrConflict)
	}

	plan.NewHosts, plan.NewTools = len(diff.NewHosts), len(diff.NewTools)
	plan.NewHostNames = append([]string(nil), diff.NewHosts...)
	plan.Diff = diff
	up := Update{Plan: plan, Diff: diff}
	if diff.Asks() || !ins.quiet || installed == copyChanged {
		up.NeedsApproval = true
		return up, nil
	}
	if err := ins.commit(ctx, plan, lock, copyVars(rec.Variables), true); err != nil {
		return Update{}, err
	}
	up.Applied = true
	return up, nil
}

func (ins *Installer) sourceFor(rec storedPlugin) (Source, error) {
	src := Source{Repo: releases.Repo{Owner: rec.Owner, Name: rec.RepoName, Path: rec.Path}}
	if rec.Developer {
		src.Folder = &releases.LocalFolder{Dir: rec.Folder}
		return src, nil
	}
	if ins.releases == nil {
		return Source{}, fmt.Errorf("installer: no release client for %s", rec.ID)
	}
	src.Client = ins.releases
	return src, nil
}

// diffRelease compares the installed plugin with the new manifest and lock.
// removed is true when the new release drops a host, daemon, export, or
// channel, or turns dynamic off. Those changes are not "new", but they
// mean the same version is not ErrCurrent.
func diffRelease(oldM, newM *manifest.Manifest, oldLock, newLock resolver.Lock, vars map[string][]string, vault, id string) (UpdateDiff, bool, error) {
	// A nil oldM is an installed copy that is not believed: the new
	// release is compared with nothing.
	var oldHosts, oldExports []string
	var err error
	if oldM == nil {
		oldM = &manifest.Manifest{}
	} else {
		if oldHosts, err = oldM.ExpandStaticRules(vars); err != nil {
			return UpdateDiff{}, false, fmt.Errorf("installer: installed rules: %w", err)
		}
		if oldExports, err = oldM.ExpandExports(vault, id, vars); err != nil {
			return UpdateDiff{}, false, fmt.Errorf("installer: installed exports: %w", err)
		}
	}
	newHosts, err := newM.ExpandStaticRules(vars)
	if err != nil {
		return UpdateDiff{}, false, fmt.Errorf("installer: rules: %w", err)
	}
	newExports, err := newM.ExpandExports(vault, id, vars)
	if err != nil {
		return UpdateDiff{}, false, fmt.Errorf("installer: exports: %w", err)
	}
	delta, err := resolver.Diff(oldLock, newLock)
	if err != nil {
		return UpdateDiff{}, false, fmt.Errorf("installer: tools: %w", err)
	}

	oldAccepts, oldProvides := integrationCalls(oldM)
	newAccepts, newProvides := integrationCalls(newM)
	diff := UpdateDiff{
		NewHosts:       addedHosts(oldHosts, newHosts),
		NewTools:       delta.Added,
		NewToolSources: toolSources(newM, delta.Added),
		ChangedTools:   delta.Changed,
		DynamicOn:      !dynamicOf(oldM) && dynamicOf(newM),
		NewDaemons:     addedNames(daemonNames(oldM), daemonNames(newM)),
		NewExports:     addedNames(oldExports, newExports),
		NewChannels:    addedChannels(oldM, newM),
		OpenedChannels: openedChannels(oldM, newM),
		NewSources:     movedSources(oldM, newM, oldLock, newLock),
		NewRuntimes:    addedNames(oldM.Runtimes, newM.Runtimes),
		NewAccepts:     addedNames(oldAccepts, newAccepts),
		NewProvides:    addedNames(oldProvides, newProvides),
	}
	diff.ChannelKinds = channelKinds(newM, diff.NewChannels, diff.OpenedChannels)
	if diff.NewTools == nil {
		diff.NewTools = []resolver.Locked{}
	}
	if diff.ChangedTools == nil {
		diff.ChangedTools = []resolver.ToolChange{}
	}
	removed := len(addedHosts(newHosts, oldHosts)) > 0 ||
		len(addedNames(daemonNames(newM), daemonNames(oldM))) > 0 ||
		len(addedNames(newExports, oldExports)) > 0 ||
		len(addedChannels(newM, oldM)) > 0 ||
		(dynamicOf(oldM) && !dynamicOf(newM))
	return diff, removed, nil
}

// movedSources are the tools of both locks that the new manifest takes
// from another place: another from, another url, or another party that
// vouches for the file. A tool the old lock did not have is a new tool.
func movedSources(oldM, newM *manifest.Manifest, oldLock, newLock resolver.Lock) []ToolSource {
	old := map[string]resolver.Locked{}
	for _, tool := range oldLock.Tools {
		old[tool.Name] = tool
	}
	out := []ToolSource{}
	for _, tool := range newLock.Tools {
		was, ok := old[tool.Name]
		if !ok || (was.VerifiedBy == tool.VerifiedBy && sourceOf(oldM.Tools[tool.Name]) == sourceOf(newM.Tools[tool.Name])) {
			continue
		}
		out = append(out, sourceIn(newM, tool))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// sourceIn is where the manifest m takes the locked tool from.
func sourceIn(m *manifest.Manifest, tool resolver.Locked) ToolSource {
	src := ToolSource{Name: tool.Name, Source: tool.VerifiedBy}
	if m.Tools[tool.Name].URL != "" {
		src.URL = tool.URL
	}
	return src
}

// toolSources says where each tool an update adds comes from.
func toolSources(m *manifest.Manifest, added []resolver.Locked) []ToolSource {
	out := make([]ToolSource, 0, len(added))
	for _, tool := range added {
		out = append(out, sourceIn(m, tool))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// integrationCalls are the calls m lets other plugins answer for it, and
// the calls it answers for others, each with its namespace.
func integrationCalls(m *manifest.Manifest) (accepts, provides []string) {
	if m.Integrations == nil {
		return nil, nil
	}
	for _, call := range m.Integrations.Accepts {
		accepts = append(accepts, manifest.FullCall(m.Namespace(), call))
	}
	for target, p := range m.Integrations.Provides {
		for _, call := range p.Calls {
			provides = append(provides, target+": "+manifest.FullCall(p.Name, call))
		}
	}
	return accepts, provides
}

// sourceOf is where the manifest takes a tool from. The version is left
// out of a url, so a pin that only moves to a newer version of the same
// file keeps its source.
func sourceOf(t manifest.Tool) string {
	if t.URL == "" {
		return strings.TrimSpace(t.From)
	}
	return strings.ReplaceAll(t.URL, strings.TrimPrefix(t.Version, "v"), "{version}")
}

func addedHosts(old, new []string) []string {
	have := map[string]struct{}{}
	for _, h := range old {
		have[strings.ToLower(h)] = struct{}{}
	}
	var out []string
	seen := map[string]struct{}{}
	for _, h := range new {
		key := strings.ToLower(h)
		if _, ok := have[key]; ok {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, h)
	}
	sort.Strings(out)
	return nonNil(out)
}

func addedNames(old, new []string) []string {
	have := map[string]struct{}{}
	for _, name := range old {
		have[name] = struct{}{}
	}
	var out []string
	seen := map[string]struct{}{}
	for _, name := range new {
		if _, ok := have[name]; ok {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	sort.Strings(out)
	return nonNil(out)
}

func daemonNames(m *manifest.Manifest) []string {
	names := make([]string, 0, len(m.Daemons))
	for name := range m.Daemons {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func channelKeys(m *manifest.Manifest) map[string]struct{} {
	out := map[string]struct{}{}
	for dname, d := range m.Daemons {
		for cname := range d.Channels {
			out[dname+"/"+cname] = struct{}{}
		}
	}
	return out
}

func addedChannels(oldM, newM *manifest.Manifest) []string {
	old := channelKeys(oldM)
	var out []string
	for key := range channelKeys(newM) {
		if _, ok := old[key]; !ok {
			out = append(out, key)
		}
	}
	sort.Strings(out)
	return nonNil(out)
}

// openedChannels are the channels of both manifests that the new one
// makes easier to reach: a socket, which only the person's account can
// open, becomes a TCP port, or a TCP port stops using TLS.
func openedChannels(oldM, newM *manifest.Manifest) []string {
	var out []string
	for dname, d := range newM.Daemons {
		for cname, ch := range d.Channels {
			was, ok := oldM.Daemons[dname].Channels[cname]
			if !ok {
				continue
			}
			if ch.Type != "unix" && (was.Type != ch.Type || (was.TLS && !ch.TLS)) {
				out = append(out, dname+"/"+cname)
			}
		}
	}
	sort.Strings(out)
	return nonNil(out)
}

// channelKinds says what each named channel is in m. It is nil when no
// channel is named.
func channelKinds(m *manifest.Manifest, lists ...[]string) map[string]string {
	var out map[string]string
	for _, list := range lists {
		if out == nil && len(list) > 0 {
			out = map[string]string{}
		}
		for _, key := range list {
			daemon, name, _ := strings.Cut(key, "/")
			ch := m.Daemons[daemon].Channels[name]
			switch {
			case ch.Type == "unix":
				out[key] = "socket"
			case ch.TLS:
				out[key] = "TCP port with TLS"
			default:
				out[key] = "TCP port without TLS"
			}
		}
	}
	return out
}
