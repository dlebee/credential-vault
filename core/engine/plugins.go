package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/dlebee/credential-vault/core/device"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/exports"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/core/wasmhost"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// Plan passes through to the installer.
func (e *Engine) Plan(ctx context.Context, src installer.Source, vault string, vars map[string][]string) (installer.InstallPlan, error) {
	if e == nil {
		return installer.InstallPlan{}, errors.New("engine: nil engine")
	}
	return e.installer.Plan(ctx, src, vault, vars)
}

// Install applies a plan. On an open vault the plugin is started live.
// An update (plan.Replaces set) stops the running plugin first so the
// supervisor can start the new daemons. Its loopback ports stay bound, not
// served, while the new files go into the vault, so no other program can
// take one in between.
//
// The approval names the plugin, its version, the vault and the optional
// tools chosen, all from the plan: the app words it, and reason is not
// shown.
func (e *Engine) Install(ctx context.Context, plan installer.InstallPlan, choices installer.Choices, reason string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	reason = installText(plan, choices)
	if plan.Replaces == "" && e.isOpen(plan.Vault) {
		// Until it runs (or the install fails), the plugin is starting,
		// not stopped.
		e.markStarting(plan.Vault, plan.ID, true)
		defer e.markStarting(plan.Vault, plan.ID, false)
	}
	// Everything comes down to this Mac and is checked first. Touch ID is
	// asked only after that, and the files then go into the vault.
	defer e.installProgress(plan, "done", "", 0, 0)
	if m, lock := plan.Locked(); m != nil {
		if err := e.prefetch(ctx, m, lock); err != nil {
			return fmt.Errorf("engine: download: %w", err)
		}
	}
	e.installProgress(plan, "approve", "", 0, 0)
	if err := e.installer.Apply(ctx, plan, choices, reason); err != nil {
		return err
	}
	return e.startInstalled(ctx, plan)
}

// UpdateAll applies several updates of one vault with one approval, which
// names them all. Each is downloaded and checked first; one that can't be
// is left out of the approval. The answer has an error, or nil, for each
// plan. The error beside it means nothing was updated.
func (e *Engine) UpdateAll(ctx context.Context, plans []installer.InstallPlan) ([]error, error) {
	if e == nil {
		return nil, errors.New("engine: nil engine")
	}
	failed := make([]error, len(plans))
	var ready []installer.InstallPlan
	var at []int
	for i, plan := range plans {
		defer e.installProgress(plan, "done", "", 0, 0)
		if m, lock := plan.Locked(); m != nil {
			if err := e.prefetch(ctx, m, lock); err != nil {
				failed[i] = fmt.Errorf("engine: download: %w", err)
				continue
			}
		}
		ready, at = append(ready, plan), append(at, i)
	}
	if len(ready) == 0 {
		return failed, nil
	}
	e.installProgress(ready[0], "approve", "", 0, 0)
	err := e.installer.ApplyAll(ctx, ready, updateAllText(ready), func(i int, write func() error) {
		// The prompt is over from the first one on.
		e.installProgress(ready[i], "transfer", "", 0, 0)
		if err := write(); err != nil {
			failed[at[i]] = err
			return
		}
		failed[at[i]] = e.startInstalled(ctx, ready[i])
	})
	if err != nil {
		return nil, err
	}
	return failed, nil
}

// startInstalled puts a plan that was just written into its vault, when
// that is open, and starts it.
func (e *Engine) startInstalled(ctx context.Context, plan installer.InstallPlan) error {
	e.installProgress(plan, "transfer", "", 0, 0)
	if plan.Replaces != "" && e.isOpen(plan.Vault) {
		// Only now is the new version the installed one. Whatever failed
		// before this (a download, the approval, a conflict, a write) left
		// the old version running.
		e.markStarting(plan.Vault, plan.ID, true)
		defer e.markStarting(plan.Vault, plan.ID, false)
		_ = e.stopPlugin(plan.Vault, plan.ID)
		if sess := e.session(plan.Vault); sess != nil {
			_ = e.agentStop(ctx, sess.machine, plan.ID)
		}
	}
	e.bump(plan.Vault)
	_ = e.egress.Recheck(plan.Vault)
	if e.isOpen(plan.Vault) {
		recs, err := e.installer.Installed(plan.Vault)
		if err != nil {
			return err
		}
		for _, rec := range recs {
			if rec.ID != plan.ID {
				continue
			}
			sess := e.session(plan.Vault)
			if sess == nil {
				return nil
			}
			e.clearBeforeStart(ctx, plan.Vault, rec.ID, sess.machine)
			if _, err := e.pushPluginFiles(ctx, plan.Vault, sess.machine, rec); err != nil {
				return err
			}
			if err := e.agentExpect(ctx, plan.Vault, sess.machine); err != nil {
				return err
			}
			start, err := e.daemonSpecs(plan.Vault, rec)
			if err != nil {
				return err
			}
			if err := e.agentStart(ctx, sess.machine, start); err != nil {
				return err
			}
			if err := e.startPlugin(ctx, plan.Vault, rec); err != nil {
				e.auditStartFailure(plan.Vault, rec.ID, err)
				return err
			}
			return nil
		}
	}
	return nil
}

// NewestVersion passes through to the installer.
func (e *Engine) NewestVersion(ctx context.Context, vault, id string) (string, error) {
	if e == nil {
		return "", errors.New("engine: nil engine")
	}
	return e.installer.Newest(ctx, vault, id)
}

// Update passes through to the installer.
func (e *Engine) Update(ctx context.Context, vault, id string) (installer.Update, error) {
	if e == nil {
		return installer.Update{}, errors.New("engine: nil engine")
	}
	return e.installer.Update(ctx, vault, id)
}

// Remove uninstalls a plugin. On an open vault the plugin is stopped live
// and what it kept in the vault, its sign-in included, is deleted. When that
// is not possible now, Remove still succeeds, the vault's header says so,
// and the next unlock does it.
// The approval names the installed plugin and the vault: the app words
// it, and reason is not shown.
func (e *Engine) Remove(ctx context.Context, vault, id, reason string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	m := e.installedManifest(vault, id)
	reason = fmt.Sprintf("Remove %s from vault %s", pluginLabel(e.checkedName(vault, id), id), vault)
	// Touch ID first. The plugin is stopped only once removal is approved.
	defer e.emit(Event{Kind: EventInstall, Vault: vault, Plugin: id, State: "done"})
	noted := false
	stop := func() {
		// Approved: the UI swaps "Waiting for Touch ID" for "Removing…".
		e.emit(Event{Kind: EventInstall, Vault: vault, Plugin: id, State: "removing"})
		// Written down first: a removal that is cut short here is finished
		// at the next unlock.
		noted = e.noteRemoval(vault, id)
		e.uninstallHook(ctx, vault, id, m)
		var machine vm.Machine
		if sess := e.session(vault); sess != nil {
			machine = sess.machine
			_ = e.stopPlugin(vault, id)
		}
		e.clearRemoved(ctx, vault, id, "removed", machine)
		// The plugin is going: its ports are let go, whether the vault is
		// open or locked (a lock keeps them bound).
		_ = e.channels.Stop(vault, id)
		e.setPortWarnings(vault, id, nil)
	}
	if err := e.installer.RemoveAfter(ctx, vault, id, reason, stop); err != nil {
		// The plugin was not removed: what this call wrote down is crossed
		// out, or the next unlock would delete the sign-in and data of a
		// plugin that is still installed.
		if noted && e.stillInstalled(vault, id) {
			e.crossOutRemoval(vault, id)
			e.setRemovalWarning(vault, id, "")
		}
		return err
	}
	if m != nil {
		if err := e.dropExports(vault, m, false); err != nil {
			return fmt.Errorf("engine: remove %s exports: %w", id, err)
		}
		if m.ID == kubePlugin && strings.EqualFold(m.Repository, manifest.OfficialRepository) {
			if err := e.kubeHookupDrop(vault); err != nil {
				return fmt.Errorf("engine: kubectl's settings: %w", err)
			}
		}
		if m.ID == azPlugin && strings.EqualFold(m.Repository, manifest.OfficialRepository) {
			if err := e.azHookupDrop(vault); err != nil {
				return fmt.Errorf("engine: az's settings: %w", err)
			}
		}
		if m.ID == gitPlugin && strings.EqualFold(m.Repository, manifest.OfficialRepository) {
			if err := e.gitHookupDrop(vault); err != nil {
				return fmt.Errorf("engine: git's settings: %w", err)
			}
		}
		if m.ID == "wrangler" && strings.EqualFold(m.Repository, manifest.OfficialRepository) {
			if err := e.wranglerHookupDrop(ctx, vault); err != nil {
				return fmt.Errorf("engine: wrangler's settings: %w", err)
			}
		}
		if m.ID == sshPlugin && strings.EqualFold(m.Repository, manifest.OfficialRepository) {
			if err := e.sshHookupDrop(vault); err != nil {
				return fmt.Errorf("engine: ssh's settings: %w", err)
			}
		}
		if m.ID == kevasoPlugin && strings.EqualFold(m.Repository, manifest.OfficialRepository) {
			if err := e.kevasoHookupDrop(vault); err != nil {
				return fmt.Errorf("engine: kvo's contexts: %w", err)
			}
		}
		if m.ID == kevasoAdminPlugin && strings.EqualFold(m.Repository, manifest.OfficialRepository) {
			if err := e.kevasoAdminHookupDrop(vault); err != nil {
				return fmt.Errorf("engine: kvoadm's settings: %w", err)
			}
		}
	}
	e.bump(vault)
	_ = e.egress.Recheck(vault)
	return nil
}

// stillInstalled reports whether a removal that returned an error left id
// installed in vault. Only a list that can be read and does not name the
// plugin says it is gone.
func (e *Engine) stillInstalled(vault, id string) bool {
	recs, err := e.installer.Installed(vault)
	if err != nil {
		return true
	}
	return slices.ContainsFunc(recs, func(r installer.Record) bool { return r.ID == id })
}

// pluginLabel is how an approval or a prompt names a plugin: its display
// name, which its author chose, in quotation marks with its id beside it
// when the two differ, so a plugin cannot pass for another by its name
// alone. The name is the plugin's own words: it is cleaned and cut as
// promptName does, so it cannot push the id or what follows out of view.
func pluginLabel(name, id string) string {
	name = promptName(name)
	switch {
	case name == "":
		return id
	case id == "" || strings.EqualFold(name, id):
		return name
	}
	return "“" + name + "” (" + id + ")"
}

// checkedName is the display name of an installed plugin from its
// manifest, when that file matches the checked installed record. It is ""
// when the plugin is not installed, the record cannot be checked yet (the
// state key is not in memory), or the file was changed: the approval then
// names the plugin by its id alone.
func (e *Engine) checkedName(vault, id string) string {
	recs, err := e.installer.Installed(vault)
	if err != nil {
		return ""
	}
	for _, rec := range recs {
		if rec.ID != id {
			continue
		}
		pf, err := e.pluginFiles(vault, rec)
		if err != nil {
			return ""
		}
		m, err := pf.manifest()
		if err != nil || m.ID != id {
			return ""
		}
		return m.Name
	}
	return ""
}

// installText is the approval sentence of an install or an update. The
// display name is the plugin's own words, so it is quoted and followed by
// the plugin id; a plugin that is not from the official repository is said
// to be from where it comes; an update says what it adds.
func installText(plan installer.InstallPlan, choices installer.Choices) string {
	label := plan.ID
	switch name := promptName(plan.Name); {
	case name == "":
	case strings.EqualFold(name, plan.ID):
		// The id in the plugin's own capitals: nothing to set apart.
		label = name
	default:
		label = "“" + name + "” (" + plan.ID + ")"
	}
	var from string
	switch {
	case plan.Developer:
		from = " from a folder on " + device.This
	case plan.Repository != "" && !strings.EqualFold(plan.Repository, manifest.OfficialRepository):
		from = " from " + promptName(plan.Repository)
	}
	if plan.Replaces != "" {
		return updateText(plan, label)
	}
	text := fmt.Sprintf("Add %s %s to vault %s%s", label, plan.Version, plan.Vault, from)
	// One approval covers the plugin and the optional tools chosen with
	// it, so the sentence names them.
	var chosen []string
	for _, tool := range plan.Optional {
		if choices.Optional[tool.Name] {
			chosen = append(chosen, tool.Name)
		}
	}
	if len(chosen) > 0 {
		slices.Sort(chosen)
		text += " with " + strings.Join(chosen, " and ")
	}
	return text
}

// updateText is the approval sentence of an update: what it adds, with up
// to namedAddresses addresses by name, then in counts whatever else is
// new. When all of it is longer than an approval may be, fewer addresses
// are named, and then the counts are said in fewer words, so the counts
// are never what is left out. An update comes from where the plugin was
// installed from, so that is not said again.
func updateText(plan installer.InstallPlan, label string) string {
	var text string
	for named := namedAddresses; named >= -1; named-- {
		text = fmt.Sprintf("Update %s in vault %s from %s to %s", label, plan.Vault, plan.Replaces, plan.Version)
		var adds []string
		if plan.InstalledChanged {
			// What is installed could not be compared with: everything
			// the new version asks for is counted.
			adds = append(adds, "the installed copy was changed on "+device.This)
		}
		if plan.NewHosts > 0 {
			adds = append(adds, newAddresses(plan.NewHosts, plan.NewHostNames, max(named, 0)))
		}
		if plan.NewTools > 0 {
			adds = append(adds, countOf(plan.NewTools, "new tool", "new tools"))
		}
		if len(adds) > 0 {
			text += ": " + strings.Join(adds, ", ")
		}
		also := plan.Diff.Also()
		if named < 0 {
			also = plan.Diff.AlsoShort()
		}
		if also != "" {
			text += ". " + also
		}
		if utf8.RuneCountInString(text) <= biometric.MaxReasonLen {
			break
		}
	}
	return text
}

// updateAllText is the approval sentence of several updates at once: each
// plugin by its id with its new version, then what they add together, as
// updateText says it for one. When that is longer than an approval may be,
// addresses are counted, then the versions and last the names are left out;
// the counts stay.
func updateAllText(plans []installer.InstallPlan) string {
	if len(plans) == 1 {
		return installText(plans[0], installer.Choices{})
	}
	var ids, versions, hosts []string
	var all installer.UpdateDiff
	newHosts, newTools, changed := 0, 0, 0
	for _, plan := range plans {
		ids = append(ids, plan.ID)
		versions = append(versions, plan.ID+" "+plan.Version)
		hosts = append(hosts, plan.NewHostNames...)
		newHosts, newTools = newHosts+plan.NewHosts, newTools+plan.NewTools
		all = all.And(plan.Diff)
		if plan.InstalledChanged {
			changed++
		}
	}
	var text string
	for _, step := range []struct {
		names []string
		named int
		also  string
	}{
		{versions, namedAddresses, all.Also()},
		{versions, 0, all.Also()},
		{versions, 0, all.AlsoShort()},
		{ids, 0, all.AlsoShort()},
		{nil, 0, all.AlsoShort()},
	} {
		text = fmt.Sprintf("Update %d plugins in vault %s", len(plans), plans[0].Vault)
		if len(step.names) > 0 {
			text += ": " + strings.Join(step.names, ", ")
		}
		var adds []string
		if changed > 0 {
			adds = append(adds, countOf(changed, "installed copy was", "installed copies were")+" changed on "+device.This)
		}
		if newHosts > 0 {
			adds = append(adds, newAddresses(newHosts, hosts, step.named))
		}
		if newTools > 0 {
			adds = append(adds, countOf(newTools, "new tool", "new tools"))
		}
		if len(adds) > 0 {
			text += ". Together: " + strings.Join(adds, ", ")
		}
		if step.also != "" {
			text += ". " + step.also
		}
		if utf8.RuneCountInString(text) <= biometric.MaxReasonLen {
			break
		}
	}
	return text
}

// namedAddresses is how many new addresses an update's approval names
// before it says "and N more".
const namedAddresses = 3

// newAddresses says which addresses an update adds: up to named of
// them, then how many more. The names come from the new release's
// manifest and are cleaned like every other word of a plugin's. Without
// names it gives the count alone.
func newAddresses(n int, names []string, named int) string {
	var shown []string
	for _, name := range names {
		if len(shown) == named {
			break
		}
		if name = promptName(name); name != "" {
			shown = append(shown, name)
		}
	}
	if len(shown) == 0 || len(names) != n {
		return countOf(n, "new address", "new addresses")
	}
	text := "new address "
	if n > 1 {
		text = "new addresses "
	}
	text += strings.Join(shown, ", ")
	if more := n - len(shown); more > 0 {
		text += " and " + strconv.Itoa(more) + " more"
	}
	return text
}

func countOf(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// promptName makes a plugin's own words safe inside a quoted part of an
// approval sentence: quotation marks become an apostrophe, anything not
// printable a space, and it is cut to 60 characters.
func promptName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case unicode.In(r, unicode.Pi, unicode.Pf) || r == '"' || r == '„' || r == '‚' || r == '＂':
			b.WriteRune('\'')
		case unicode.In(r, unicode.Cf, unicode.Mn, unicode.Me):
		case unicode.IsSpace(r) || !unicode.IsPrint(r):
			b.WriteRune(' ')
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if rs := []rune(out); len(rs) > 60 {
		out = strings.TrimSpace(string(rs[:59])) + "…"
	}
	return out
}

// Installed lists plugins in a vault.
func (e *Engine) Installed(vault string) ([]installer.Record, error) {
	if e == nil {
		return nil, errors.New("engine: nil engine")
	}
	recs, err := e.installer.Installed(vault)
	if err != nil {
		return nil, err
	}
	for i := range recs {
		recs[i].Notice = e.pluginNotice(vault, recs[i])
	}
	return recs, nil
}

// markStarting records that plugin id of vault is being started, or no
// longer is.
func (e *Engine) markStarting(vault, id string, on bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	sess := e.open[vault]
	if sess == nil {
		return
	}
	if sess.starting == nil {
		sess.starting = map[string]bool{}
	}
	if on {
		sess.starting[id] = true
	} else {
		delete(sess.starting, id)
	}
}

func (e *Engine) startPlugin(ctx context.Context, vault string, rec installer.Record) (err error) {
	e.markStarting(vault, rec.ID, true)
	defer func() {
		e.markStarting(vault, rec.ID, false)
		if err == nil {
			e.mu.Lock()
			if sess := e.open[vault]; sess != nil {
				delete(sess.startErrs, rec.ID)
			}
			e.mu.Unlock()
		}
	}()
	sess := e.session(vault)
	if sess == nil {
		return fmt.Errorf("engine: vault %s is locked", vault)
	}
	// The manifest and plugin.wasm are checked against the installed
	// record as they are read.
	pf, err := e.pluginFiles(vault, rec)
	if err != nil {
		return err
	}
	m, err := pf.manifest()
	if err != nil {
		return err
	}
	wasmBytes, err := pf.read("plugin.wasm")
	if err != nil {
		return err
	}
	defer func() {
		if err == nil {
			pf.done()
		}
	}()
	if m.ID != rec.ID {
		return fmt.Errorf("engine: the installed cvplugin.yaml of %s is for plugin %q", rec.ID, m.ID)
	}
	chans, err := e.channels.Start(vault, m)
	if err != nil {
		return err
	}
	// The plugin's ports are the app's now.
	e.setPortWarnings(vault, rec.ID, nil)
	// From here a start that fails stops serving the plugin's ports and
	// keeps them bound: they are let go only when the plugin is removed or
	// its vault destroyed.
	defer func() {
		if err != nil {
			_ = e.channels.Pause(vault, rec.ID)
		}
	}()
	run := newPluginRun()
	run.manifest, run.record, run.channels = m, rec, chans
	run.noteSlots = make(chan struct{}, daemonNotesMax)
	host := e.hostHandler(vault, rec.ID, m, run)
	p, err := wasmhost.Load(ctx, wasmBytes, wasmhost.Limits{Host: host})
	if err != nil {
		return err
	}
	run.wasm, run.started = p, time.Now()
	e.mu.Lock()
	if e.open[vault] != sess {
		// The vault locked while the plugin was loading.
		e.mu.Unlock()
		_ = p.Close()
		return fmt.Errorf("engine: vault %s is locked", vault)
	}
	if sess.plugins == nil {
		sess.plugins = map[string]*pluginRun{}
	}
	sess.plugins[rec.ID] = run
	e.mu.Unlock()
	daemons := make([]string, 0, len(m.Daemons))
	for name := range m.Daemons {
		daemons = append(daemons, name)
	}
	notify := func(_ string, note protocol.Notification) {
		// A daemon decides how many notes it sends; the app decides how
		// many it handles at once. The rest are dropped.
		select {
		case run.noteSlots <- struct{}{}:
		default:
			if run.noteDrops.Add(1) == 1 {
				e.appendLog(LogLine{Vault: vault, Plugin: rec.ID, Level: "error", Message: "the daemon sends notes faster than they are handled; some are dropped"})
			}
			return
		}
		go func() {
			defer func() { <-run.noteSlots }()
			e.onDaemonNote(vault, rec.ID, run, note)
		}()
	}
	if err := sess.control.Allow(rec.ID, daemons, notify); err != nil {
		e.dropPlugin(vault, rec.ID)
		_ = p.Close()
		return err
	}
	if err := sess.control.Connect(ctx, rec.ID); err != nil {
		e.dropPlugin(vault, rec.ID)
		_ = p.Close()
		return err
	}
	params, err := json.Marshal(protocol.StartParams{
		Vault:     vault,
		Channels:  chans,
		Variables: startVariables(rec.Variables),
		Helper:    filepath.ToSlash(e.helper),
		Exports:   filepath.ToSlash(filepath.Join(e.root, "exports", rec.ID)),
	})
	if err != nil {
		e.dropPlugin(vault, rec.ID)
		_ = p.Close()
		return err
	}
	if rec.Variables == nil {
		params, _ = json.Marshal(protocol.StartParams{Vault: vault, Channels: chans, Variables: map[string][]string{}, Helper: filepath.ToSlash(e.helper), Exports: filepath.ToSlash(filepath.Join(e.root, "exports", rec.ID))})
	}
	if _, err := e.callPlugin(ctx, vault, rec.ID, run, protocol.MethodStart, params); err != nil {
		e.dropPlugin(vault, rec.ID)
		_ = p.Close()
		_ = sess.control.Remove(rec.ID)
		return fmt.Errorf("engine: start %s: %w", rec.ID, err)
	}
	e.emit(Event{Kind: EventView, Vault: vault, Plugin: rec.ID})
	return nil
}

func (e *Engine) dropPlugin(vault, id string) {
	e.mu.Lock()
	if sess := e.open[vault]; sess != nil {
		delete(sess.plugins, id)
	}
	e.mu.Unlock()
}

// callPlugin runs one wasm method, then delivers queued daemon notifications
// and rebuilds shared exports recorded during the call.
func (e *Engine) callPlugin(ctx context.Context, vault, plugin string, run *pluginRun, method string, params []byte) ([]byte, error) {
	if run == nil || run.wasm == nil {
		return nil, errors.New("plugin is not running")
	}
	if err := run.lock(ctx); err != nil {
		return nil, err
	}
	defer run.mu.Unlock()
	raw, err := e.wasmCall(ctx, run, method, params)
	e.flushPlugin(vault, plugin, run)
	return raw, err
}

func (e *Engine) flushPlugin(vault, plugin string, run *pluginRun) {
	if run == nil {
		return
	}
	pending := run.pending
	run.pending = nil
	notes := run.notes
	run.notes = nil
	for _, exp := range pending {
		if err := e.mergeExport(context.Background(), vault, plugin, run, exp); err != nil {
			e.appendLog(LogLine{Vault: vault, Plugin: plugin, Level: "error", Message: "shared export: " + err.Error()})
		}
	}
	for _, note := range notes {
		e.deliverNotify(vault, plugin, run, note)
	}
}

// flushExports applies the exports a plugin wrote in its last call and
// drops its queued notes: for stop, where nothing is drawn again.
func (e *Engine) flushExports(ctx context.Context, vault, plugin string, run *pluginRun) {
	pending := run.pending
	run.pending = nil
	run.notes = nil
	for _, exp := range pending {
		if err := e.mergeExport(ctx, vault, plugin, run, exp); err != nil {
			e.appendLog(LogLine{Vault: vault, Plugin: plugin, Level: "error", Message: "shared export: " + err.Error()})
		}
	}
}

// daemonNotesMax is how many notes from one plugin's daemons are handled
// at once. A note redraws a screen or records one relayed call; a daemon
// that sends them faster than that loses the extra ones.
const daemonNotesMax = 16

func (e *Engine) onDaemonNote(vault, plugin string, run *pluginRun, note protocol.Notification) {
	if note.Method == "integration.called" {
		// The supervisor relayed a call between two plugins: audit it,
		// never pass it to plugin.wasm.
		e.auditIntegrationCall(vault, plugin, run, note.Params)
		return
	}
	if run == nil || run.wasm == nil || run.asks.Err() != nil {
		return
	}
	if plugin == kevasoPlugin && note.Method == "signInDone" {
		e.kevasoLinkDone(vault, run, note.Params)
	}
	if plugin == kevasoAdminPlugin {
		switch note.Method {
		case "sshAddresses":
			e.kevasoSSHAddresses(vault, run, note.Params)
			return
		case "signInDone":
			note.Params = e.kevasoSSHDone(vault, run, note.Params)
		}
	}
	if run.lock(run.asks) != nil {
		return
	}
	defer run.mu.Unlock()
	e.deliverNotify(vault, plugin, run, note)
	e.flushPlugin(vault, plugin, run)
}

// auditIntegrationCall records one call the vault says it relayed from
// plugin to another plugin. The note comes from inside the vault, so the
// entry says so, and only a call this plugin's manifest accepts, to a
// plugin of this vault whose manifest provides it, is recorded. Anything
// else is dropped: its text is the vault's own and proves nothing.
func (e *Engine) auditIntegrationCall(vault, plugin string, run *pluginRun, params json.RawMessage) {
	var p struct {
		To   string `json:"to"`
		Call string `json:"call"`
		OK   bool   `json:"ok"`
	}
	if len(params) > 1024 || json.Unmarshal(params, &p) != nil || !e.declaredCall(vault, plugin, run, p.To, p.Call) {
		e.appendLog(LogLine{Vault: vault, Plugin: plugin, Level: "error", Message: "the vault reported a call between plugins that their manifests do not declare; it was not recorded"})
		return
	}
	log, err := e.logFor(vault)
	if err != nil {
		return
	}
	ok, dropped := run.callGate.take(time.Now())
	if dropped > 0 {
		_, _ = log.Append(audit.Entry{Vault: vault, Plugin: plugin, Kind: "integration.call.dropped",
			Fields: map[string]string{"count": strconv.Itoa(dropped), "source": "vault"}})
	}
	if !ok {
		return
	}
	_, _ = log.Append(audit.Entry{Vault: vault, Plugin: plugin, Kind: "integration.call",
		Fields: map[string]string{"to": p.To, "call": p.Call, "ok": strconv.FormatBool(p.OK), "source": "vault"}})
}

// declaredCall reports whether call is one plugin accepts, under its own
// namespace, and to is a plugin installed in the vault that provides it.
func (e *Engine) declaredCall(vault, plugin string, run *pluginRun, to, call string) bool {
	m := run.manifest
	if m == nil || m.Integrations == nil || len(to) > 64 || len(call) > 256 || to == plugin {
		return false
	}
	name, ok := strings.CutPrefix(call, m.Namespace()+"/")
	if !ok || !slices.Contains(m.Integrations.Accepts, name) {
		return false
	}
	target := e.installedManifest(vault, to)
	if target == nil || target.Integrations == nil {
		return false
	}
	prov, ok := target.Integrations.Provides[plugin]
	return ok && prov.Name == m.Namespace() && slices.Contains(prov.Calls, name)
}

func (e *Engine) deliverNotify(vault, plugin string, run *pluginRun, note protocol.Notification) {
	if run == nil || run.wasm == nil || run.asks.Err() != nil {
		return
	}
	params := note.Params
	if len(params) == 0 {
		params = []byte(`{}`)
	}
	raw, err := json.Marshal(protocol.UIParams{
		Kind:   protocol.UINotify,
		Name:   note.Method,
		Params: params,
	})
	if err != nil {
		return
	}
	if _, err := e.wasmCall(context.Background(), run, protocol.MethodUI, raw); err != nil {
		e.appendLog(LogLine{Vault: vault, Plugin: plugin, Level: "error", Message: "notify: " + err.Error()})
		return
	}
	e.emit(Event{Kind: EventView, Vault: vault, Plugin: plugin})
}

// stopPlugin stops a running plugin of an open vault. Its ports are no
// longer served but stay bound.
func (e *Engine) stopPlugin(vault, id string) error {
	e.mu.Lock()
	sess := e.open[vault]
	var run *pluginRun
	if sess != nil {
		run = sess.plugins[id]
		delete(sess.plugins, id)
	}
	e.mu.Unlock()
	if run != nil && run.wasm != nil {
		ctx, cancel := context.WithTimeout(context.Background(), PluginStopLimit)
		e.endPlugin(ctx, vault, id, run, false)
		cancel()
	}
	_ = e.channels.Pause(vault, id)
	if sess != nil {
		_ = sess.control.Remove(id)
	}
	return nil
}

func (e *Engine) daemonSpecs(vault string, rec installer.Record) ([]map[string]any, error) {
	pf, err := e.pluginFiles(vault, rec)
	if err != nil {
		return nil, err
	}
	m, err := pf.manifest()
	if err != nil {
		return nil, err
	}
	var start []map[string]any
	for name, daemon := range m.Daemons {
		chans := make([]string, 0, len(daemon.Channels))
		for ch := range daemon.Channels {
			chans = append(chans, ch)
		}
		spec := map[string]any{"plugin": rec.ID, "name": name, "channels": chans}
		if in := integrationSpec(m); in != nil {
			spec["integration"] = in
		}
		start = append(start, spec)
	}
	return start, nil
}

func (e *Engine) isOpen(vault string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, ok := e.open[vault]
	return ok
}

func (e *Engine) session(vault string) *session {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.open[vault]
}

// installedManifest returns the manifest of an installed plugin, or nil when
// it is not installed or cannot be read.
func (e *Engine) installedManifest(vault, id string) *manifest.Manifest {
	recs, err := e.installer.Installed(vault)
	if err != nil {
		return nil
	}
	for _, r := range recs {
		if r.ID == id {
			m, err := e.loadManifest(vault, r.ID, r.Version)
			if err != nil {
				return nil
			}
			return m
		}
	}
	return nil
}

// vaultsWith lists the vaults other than skip that have plugin id installed.
func (e *Engine) vaultsWith(id, skip string) []exports.Vault {
	if e.vaults == nil || e.installer == nil {
		return nil
	}
	list, err := e.vaults.List()
	if err != nil {
		return nil
	}
	var out []exports.Vault
	for _, v := range list {
		if v.Name == skip {
			continue
		}
		recs, err := e.installer.Installed(v.Name)
		if err != nil {
			continue
		}
		for _, r := range recs {
			if r.ID == id {
				out = append(out, exports.Vault{Name: v.Name})
				break
			}
		}
	}
	return out
}

// dropExports removes vault's exported files for plugin m. When no other
// vault has the plugin, the plugin's whole export folder goes. Otherwise the
// shared files are rebuilt from the other vaults with a running instance's
// merge; when none of them is open, the shared files are removed and come
// back the next time the plugin exports from one of them. destroyed says the
// vault and its audit log are already gone: its removals are not audited.
func (e *Engine) dropExports(vault string, m *manifest.Manifest, destroyed bool) error {
	if destroyed {
		if err := e.exports.SetAuditor(vault, discardAudit{}); err != nil {
			return err
		}
	} else if err := e.ensureExportAuditor(vault); err != nil {
		return err
	}
	others := e.vaultsWith(m.ID, vault)
	for _, v := range others {
		if err := e.ensureExportAuditor(v.Name); err != nil {
			return err
		}
	}
	if len(others) == 0 {
		all, err := e.exportVaults()
		if err != nil {
			return err
		}
		for _, v := range all {
			if err := e.ensureExportAuditor(v.Name); err != nil {
				return err
			}
		}
		if destroyed {
			// The store records every removed file against some vault; with
			// the destroyed vault gone from the list there may be none left.
			all = append(all, exports.Vault{Name: vault})
		}
		return e.exports.RemovePlugin(m, all)
	}
	for _, v := range others {
		run := e.plugin(v.Name, m.ID)
		if run == nil || run.wasm == nil {
			continue
		}
		// The other vault's plugin may be inside a long call (a person at
		// its prompt): wait a little, then go on without its merge.
		wctx, cancel := context.WithTimeout(context.Background(), exportMergeWait)
		busy := run.lock(wctx) != nil
		cancel()
		if busy {
			continue
		}
		err := e.exports.RemoveVault(m, exports.Vault{Name: vault}, others, exports.MergerFunc(func(name string, files map[string][]byte) ([]byte, error) {
			out, err := e.pluginMergeLocked(context.Background(), run, name, files)
			if err != nil {
				return nil, err
			}
			if err := e.filterExport(v.Name, m.ID, m, name, out); err != nil {
				e.auditExportRefuse(v.Name, m.ID, name, len(out), err)
				return nil, err
			}
			return out, nil
		}))
		run.mu.Unlock()
		if err == nil {
			return nil
		}
		break
	}
	return e.exports.RemoveVault(m, exports.Vault{Name: vault}, nil, nil)
}

// exportMergeWait is how long removing a vault's exports waits for another
// vault's running plugin to be free to merge what is left. A var so tests
// can shorten it.
var exportMergeWait = 10 * time.Second

// ensureExportAuditor gives the exports store the audit log of an existing
// vault. Auditors are otherwise set only when a vault is created or unlocked.
func (e *Engine) ensureExportAuditor(vault string) error {
	log, err := e.logFor(vault)
	if err != nil {
		return fmt.Errorf("engine: audit log for %s: %w", vault, err)
	}
	return e.exports.SetAuditor(vault, log)
}

// discardAudit stands in for the audit log of a destroyed vault.
type discardAudit struct{}

func (discardAudit) Append(en audit.Entry) (audit.Entry, error) { return en, nil }

// auditStartFailure records that a plugin could not start. The error text is
// cut to 300 bytes: it may quote what the plugin returned.
func (e *Engine) auditStartFailure(vault, id string, err error) {
	e.mu.Lock()
	if sess := e.open[vault]; sess != nil {
		if sess.startErrs == nil {
			sess.startErrs = map[string]string{}
		}
		sess.startErrs[id] = err.Error()
	}
	e.mu.Unlock()
	log, lerr := e.logFor(vault)
	if lerr != nil {
		return
	}
	msg := err.Error()
	if len(msg) > 300 {
		msg = msg[:300]
	}
	_, _ = log.Append(audit.Entry{
		Vault:  vault,
		Plugin: id,
		Kind:   "plugin.start.failed",
		Fields: map[string]string{"error": msg},
	})
}

// uninstallHook sends "uninstall" to each of the plugin's daemons before
// they are stopped, so a plugin can sign out (Azure CLI runs az logout).
// A daemon without the method, or one that does not answer within 20
// seconds, does not hold the removal up: the vault's agent deletes the
// sign-in after it either way (see clearRemoved).
func (e *Engine) uninstallHook(ctx context.Context, vault, id string, m *manifest.Manifest) {
	sess := e.session(vault)
	if sess == nil || m == nil {
		return
	}
	for name := range m.Daemons {
		req, err := protocol.NewRequest(protocol.NumberID(1), "uninstall", nil)
		if err != nil {
			return
		}
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		_, err = sess.control.Call(cctx, id, name, req)
		cancel()
		if err != nil {
			e.appendLog(LogLine{Vault: vault, Plugin: id, Level: "info", Message: "uninstall " + name + ": " + err.Error()})
		}
	}
}

// RefreshRules re-applies the network rules of every installed plugin in
// every vault from the manifest now on disk, keeping approved hosts,
// blocks and values. The dev build calls it at start, after it replaced
// installed plugins with the bundled build, so a manifest that dropped or
// moved hosts takes effect without removing the plugin.
//
// The manifests on disk are trusted only once they are checked against
// the installed record, which needs the state key: each vault's rules are
// refreshed at its next unlock.
func (e *Engine) RefreshRules() {
	if e == nil {
		return
	}
	list, err := e.vaults.List()
	if err != nil {
		return
	}
	e.mu.Lock()
	for _, v := range list {
		e.refresh[v.Name] = true
	}
	e.mu.Unlock()
}

// refreshChecked runs a pending RefreshRules for vault from the plugins'
// checked manifests.
func (e *Engine) refreshChecked(vault string, recs []installer.Record, refused map[string]error) {
	e.mu.Lock()
	pending := e.refresh[vault]
	delete(e.refresh, vault)
	e.mu.Unlock()
	if !pending {
		return
	}
	for _, r := range recs {
		if refused[r.ID] != nil {
			continue
		}
		pf, err := e.pluginFiles(vault, r)
		if err != nil {
			continue
		}
		m, err := pf.manifest()
		if err != nil {
			continue
		}
		_ = e.rules.Refresh(vault, m)
	}
}

// integrationSpec is what the supervisor needs from a manifest to relay
// integration calls, or nil when the plugin has none.
func integrationSpec(m *manifest.Manifest) map[string]any {
	if m == nil || m.Integrations == nil {
		return nil
	}
	in := map[string]any{"namespace": m.Namespace(), "title": m.Name}
	if len(m.Integrations.Accepts) > 0 {
		in["accepts"] = m.Integrations.Accepts
	}
	if len(m.Integrations.Provides) > 0 {
		prov := map[string]any{}
		for target, p := range m.Integrations.Provides {
			prov[target] = map[string]any{"name": p.Name, "calls": p.Calls}
		}
		in["provides"] = prov
	}
	return in
}

// startVariables gives every variable a list, never null. Records saved
// before empty lists were kept could hold null for a list nothing was
// picked in, which StartParams refuses.
func startVariables(in map[string][]string) map[string][]string {
	out := make(map[string][]string, len(in))
	for k, v := range in {
		if v == nil {
			v = []string{}
		}
		out[k] = v
	}
	return out
}
