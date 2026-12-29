package installer

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"errors"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/resolver"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/spec/manifest"
)

// Choices are the answers the install screen collected.
//
// A fresh install uses them. An update plan already carries the values
// that were installed; Apply of an update refuses non-nil choices so the
// approved diff cannot change under the prompt.
type Choices struct {
	// Optional names optional tools to install. A true value includes
	// that tool. A false value leaves it out. Every key must be an
	// optional tool on the manifest. Nil installs no optional tools.
	Optional map[string]bool
	// Variables are the values to record. They must equal the values
	// Plan expanded, including order. Nil uses the plan's values.
	// Changing a variable means calling Plan again.
	Variables map[string][]string
}

// Apply installs a plan.
//
// A new install always needs Touch ID. An update plan needs Touch ID
// when Update said the update needs approval; Apply is that approval.
// reason is the sentence the dialog shows. Cancel, timeout, and an
// unavailable sensor return ErrNotApproved and write nothing.
//
// Files land in <root>/plugins/<vault>/<id>/<version>/: the release
// assets, cvplugin.yaml, SHA256SUMS, and the tool lock. The installed
// set is recorded, rules.ApplyInstall adds the plugin's rules, and the
// audit log gets one plugin.install or plugin.update record.
func (ins *Installer) Apply(ctx context.Context, plan InstallPlan, choices Choices, reason string) error {
	if err := ins.ready(); err != nil {
		return err
	}
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if plan.body == nil || plan.body.ins != ins {
		return fmt.Errorf("installer: plan is not from this installer")
	}
	if plan.body.manifest == nil {
		return fmt.Errorf("installer: plan is empty")
	}

	lock, vars, err := ins.prepareApply(ctx, plan, choices)
	if err != nil {
		return err
	}
	if err := ins.approve(ctx, plan.Vault, reason); err != nil {
		return err
	}
	return ins.commit(ctx, plan, lock, vars, false)
}

// ApplyAll installs several update plans of one vault with one approval.
// reason is the sentence the dialog shows and covers all of them; without
// that approval nothing is written. Each plan is then written by itself:
// apply is called for each in order, and write writes that plan. One that
// fails leaves its installed version and does not stop the next.
func (ins *Installer) ApplyAll(ctx context.Context, plans []InstallPlan, reason string, apply func(i int, write func() error)) error {
	if err := ins.ready(); err != nil {
		return err
	}
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if len(plans) == 0 {
		return fmt.Errorf("installer: nothing to update")
	}
	seen := map[string]bool{}
	for _, plan := range plans {
		switch {
		case plan.body == nil || plan.body.ins != ins || plan.body.manifest == nil:
			return fmt.Errorf("installer: plan is not from this installer")
		case plan.body.replaces == "":
			return fmt.Errorf("installer: %s is not an update", plan.ID)
		case plan.Vault != plans[0].Vault:
			return fmt.Errorf("installer: updates of more than one vault")
		case seen[plan.ID]:
			return fmt.Errorf("installer: %s is there twice", plan.ID)
		}
		seen[plan.ID] = true
	}
	if err := ins.approve(ctx, plans[0].Vault, reason); err != nil {
		return err
	}
	for i, plan := range plans {
		apply(i, func() error {
			return ins.commit(ctx, plan, plan.body.lock, copyVars(plan.body.vars), false)
		})
	}
	return nil
}

// prepareApply resolves optional tools and checks that the choices still
// match the plan. It does not prompt.
func (ins *Installer) prepareApply(ctx context.Context, plan InstallPlan, choices Choices) (resolver.Lock, map[string][]string, error) {
	body := plan.body
	if body.replaces != "" {
		if choices.Optional != nil || choices.Variables != nil {
			return resolver.Lock{}, nil, fmt.Errorf("installer: an update does not take new choices")
		}
		return body.lock, copyVars(body.vars), nil
	}
	vars := copyVars(body.vars)
	if choices.Variables != nil {
		if !equalVars(choices.Variables, body.vars) {
			return resolver.Lock{}, nil, fmt.Errorf("installer: variables differ from the plan; plan again")
		}
		vars = copyVars(choices.Variables)
	}
	// The plan already locked (and hash-checked) every required tool.
	// Resolve again only when optional tools were chosen: re-resolving
	// downloads every tool a second time before Touch ID shows.
	lock := body.lock
	if len(choices.Optional) > 0 {
		var err error
		lock, err = resolver.Resolve(ctx, body.manifest, ins.arch, ins.lockOptions(choices.Optional))
		if err != nil {
			return resolver.Lock{}, nil, fmt.Errorf("installer: tools: %w", err)
		}
		if err := sameRequired(body.lock, lock); err != nil {
			return resolver.Lock{}, nil, err
		}
	}
	if err := ins.checkExpansion(plan, vars); err != nil {
		return resolver.Lock{}, nil, err
	}
	return lock, vars, nil
}

func (ins *Installer) checkExpansion(plan InstallPlan, vars map[string][]string) error {
	m := plan.body.manifest
	hosts, err := m.ExpandStaticRules(vars)
	if err != nil {
		return fmt.Errorf("installer: rules: %w", err)
	}
	exports, err := m.ExpandExports(plan.Vault, m.ID, vars)
	if err != nil {
		return fmt.Errorf("installer: exports: %w", err)
	}
	if !sameStrings(hosts, plan.Hosts) || !sameStrings(exports, plan.Exports) {
		return fmt.Errorf("installer: plan no longer matches the manifest")
	}
	return nil
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// commit writes the plan. The caller has already approved when prompt
// was required. quiet is recorded on an update that skipped the prompt.
func (ins *Installer) commit(ctx context.Context, plan InstallPlan, lock resolver.Lock, vars map[string][]string, quiet bool) error {
	if err := ctxErr(ctx); err != nil {
		return err
	}
	body := plan.body
	ins.mu.Lock()
	defer ins.mu.Unlock()
	if body.applied {
		return fmt.Errorf("installer: %s: %w", plan.ID, ErrUsed)
	}

	idx, err := ins.loadIndex(plan.Vault)
	if err != nil {
		return err
	}
	prev, found := idx.Plugins[plan.ID]
	if body.replaces == "" {
		if found {
			return fmt.Errorf("installer: %s %s: %w", plan.Vault, plan.ID, ErrInstalled)
		}
	} else {
		if !found {
			return fmt.Errorf("installer: %s %s: %w", plan.Vault, plan.ID, ErrNotInstalled)
		}
		if prev.Version != body.replaces {
			return fmt.Errorf("installer: %s %s: %w", plan.Vault, plan.ID, ErrConflict)
		}
		if prev.Arch != ins.arch {
			return fmt.Errorf("installer: %s is installed for %s, this installer is %s", plan.ID, prev.Arch, ins.arch)
		}
		// The approval said what the update adds to the installed copy.
		// The record is checked by now (the approval put the state key
		// in memory): if the copy the plan compared with is not the
		// recorded one after all, what was approved was not the truth.
		if body.installed != copyChanged && ins.checkInstalledCopy(plan.Vault, prev, !idx.unverified) == copyChanged {
			return fmt.Errorf("installer: %s %s: the installed copy was changed on this computer; check for the update again: %w", plan.Vault, plan.ID, ErrConflict)
		}
	}

	dest, err := ins.versionDir(plan.Vault, plan.ID, plan.Version)
	if err != nil {
		return err
	}
	replaceLive := body.replaces != "" && body.replaces == plan.Version
	// A leftover directory from a crash is removed only when it is not
	// the version that is currently installed.
	if !replaceLive {
		if _, err := os.Lstat(dest); err == nil {
			if found && prev.Version == plan.Version {
				return fmt.Errorf("installer: %s %s: %w", plan.Vault, plan.ID, ErrConflict)
			}
			if err := os.RemoveAll(dest); err != nil {
				return fmt.Errorf("installer: replace %s: %w", dest, err)
			}
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("installer: %s: %w", dest, err)
		}
	}

	var oldManifest *manifest.Manifest
	var oldVars map[string][]string
	// The installed manifest is read to put the old rules back if the new
	// ones cannot be written. A copy that was changed on this computer is
	// not used for that either.
	if body.replaces != "" && body.installed != copyChanged {
		oldDir, err := ins.versionDir(plan.Vault, plan.ID, body.replaces)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(filepath.Join(oldDir, "cvplugin.yaml"))
		if err != nil {
			return fmt.Errorf("installer: %s: %w", plan.ID, err)
		}
		oldManifest, err = manifest.Parse(raw)
		if err != nil {
			return fmt.Errorf("installer: %s: %w", plan.ID, err)
		}
		oldVars = copyVars(prev.Variables)
	}

	before, err := ins.readIndexBytes(plan.Vault)
	if err != nil {
		return err
	}
	backup, err := ins.writeRelease(dest, body.files, body.sums, lock, replaceLive)
	if err != nil {
		return err
	}
	undoFiles := func() {
		if backup != "" {
			_ = restoreBackup(dest, backup)
			return
		}
		os.RemoveAll(dest)
	}

	now, err := ins.now()
	if err != nil {
		undoFiles()
		return err
	}
	files, err := digestDir(dest)
	if err != nil {
		undoFiles()
		return err
	}
	idx.Plugins[plan.ID] = storedPlugin{
		ID:         plan.ID,
		Name:       plan.Name,
		Version:    plan.Version,
		Tag:        body.tag,
		Repository: plan.Repository,
		Path:       plan.Path,
		Owner:      body.repo.Owner,
		RepoName:   body.repo.Name,
		RepoID:     body.repoID,
		Developer:  body.developer,
		Folder:     body.folder,
		Arch:       ins.arch,
		Variables:  copyVars(vars),
		Optional:   optionalNames(lock),
		Installed:  now,
		Files:      files,
	}
	if err := ins.saveIndex(plan.Vault, idx); err != nil {
		undoFiles()
		return err
	}

	if err := ins.swapRules(plan.Vault, body.manifest, vars, oldManifest, oldVars, body.replaces != ""); err != nil {
		ins.restoreIndex(plan.Vault, before)
		undoFiles()
		return err
	}

	kind := EventInstall
	fields := map[string]string{
		"version":    plan.Version,
		"tag":        body.tag,
		"repository": plan.Repository,
		"developer":  boolText(body.developer),
		"hosts":      strings.Join(plan.Hosts, ", "),
	}
	if body.replaces != "" {
		kind = EventUpdate
		fields["from"] = body.replaces
		fields["to"] = plan.Version
		fields["quiet"] = boolText(quiet)
	}
	if body.replaces == "" {
		if err := ins.recordPublisher(plan.ID, plan.Repository); err != nil {
			if uerr := ins.undoRules(plan.Vault, plan.ID, oldManifest, oldVars); uerr != nil {
				return fmt.Errorf("%w; restore rules: %v", err, uerr)
			}
			if rerr := ins.restoreIndex(plan.Vault, before); rerr != nil {
				return fmt.Errorf("%w; restore index: %v", err, rerr)
			}
			undoFiles()
			return err
		}
	}
	if err := ins.audit(plan.Vault, audit.Entry{
		Vault:  plan.Vault,
		Plugin: plan.ID,
		Kind:   kind,
		Fields: fields,
	}); err != nil {
		if uerr := ins.undoRules(plan.Vault, plan.ID, oldManifest, oldVars); uerr != nil {
			return fmt.Errorf("%w; restore rules: %v", err, uerr)
		}
		if rerr := ins.restoreIndex(plan.Vault, before); rerr != nil {
			return fmt.Errorf("%w; restore index: %v", err, rerr)
		}
		undoFiles()
		return err
	}

	if backup != "" {
		if err := os.RemoveAll(backup); err != nil {
			return fmt.Errorf("installer: remove backup %s: %w", backup, err)
		}
	}
	if body.replaces != "" && body.replaces != plan.Version {
		oldDir, err := ins.versionDir(plan.Vault, plan.ID, body.replaces)
		if err != nil {
			return err
		}
		if err := os.RemoveAll(oldDir); err != nil {
			return fmt.Errorf("installer: remove old %s: %w", body.replaces, err)
		}
		if parent, err := ins.pluginDir(plan.Vault, plan.ID); err == nil {
			_ = syncDir(parent)
		}
	}
	body.applied = true
	return nil
}

// swapRules records the new manifest. A fresh install calls ApplyInstall.
// An update removes the old plugin record and installs the new one, and
// puts the old record back if the new install fails. rules has no call
// that replaces a stored manifest. old is nil when the installed copy is
// not believed (it was changed on this computer): nothing is put back then.
func (ins *Installer) swapRules(vault string, next *manifest.Manifest, vars map[string][]string, old *manifest.Manifest, oldVars map[string][]string, replace bool) error {
	if !replace {
		if err := ins.rules.ApplyInstall(vault, next, vars); err != nil {
			return fmt.Errorf("installer: rules: %w", err)
		}
		return nil
	}
	if err := ins.rules.ReplacePlugin(vault, next.ID); err != nil {
		return fmt.Errorf("installer: rules: %w", err)
	}
	if err := ins.rules.ApplyInstall(vault, next, vars); err != nil {
		if old == nil {
			return fmt.Errorf("installer: rules: %w", err)
		}
		if rerr := ins.rules.ApplyInstall(vault, old, oldVars); rerr != nil {
			return fmt.Errorf("installer: rules: %w; restore: %v", err, rerr)
		}
		return fmt.Errorf("installer: rules: %w", err)
	}
	return nil
}

func (ins *Installer) undoRules(vault, id string, old *manifest.Manifest, oldVars map[string][]string) error {
	if err := ins.rules.ReplacePlugin(vault, id); err != nil && !errors.Is(err, rules.ErrNotInstalled) {
		return err
	}
	if old != nil {
		return ins.rules.ApplyInstall(vault, old, oldVars)
	}
	return nil
}

func boolText(v bool) string {
	if v {
		return "true"
	}
	return "false"
}
