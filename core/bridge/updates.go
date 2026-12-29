package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
)

// newestRelease is one answer to "what is the newest release", and when it
// was read.
type newestRelease struct {
	version string
	at      time.Time
}

// pluginCheckUpdate says whether the plugin's tab should offer Update. The
// newest release is read at most as often as the "Check for plugin updates"
// setting says, unless the person asked for a look (now). With "never", and for a plugin installed from a folder,
// there is nothing to compare with, so Update stays on offer.
func (b *Bridge) pluginCheckUpdate(ctx context.Context, args json.RawMessage) (any, error) {
	var a checkUpdateArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	if err := checkPlugin(a.Plugin); err != nil {
		return nil, err
	}
	recs, err := b.core.Installed(a.Vault)
	if err != nil {
		return nil, err
	}
	var rec *installer.Record
	for i := range recs {
		if recs[i].ID == a.Plugin {
			rec = &recs[i]
		}
	}
	if rec == nil {
		return nil, errf("no such plugin")
	}
	st, err := b.settings.Get()
	if err != nil {
		return nil, err
	}
	if rec.Developer || st.Catalog.CheckUpdates == "never" {
		return map[string]any{"update": true}, nil
	}
	every := 24 * time.Hour
	if st.Catalog.CheckUpdates == "weekly" {
		every *= 7
	}
	key := rec.Repository + "/" + rec.Path
	b.umu.Lock()
	known, ok := b.newest[key]
	b.umu.Unlock()
	if now := b.clock.Now(); a.Now || !ok || now.Sub(known.at) >= every {
		version, err := b.core.NewestVersion(ctx, a.Vault, a.Plugin)
		if err != nil {
			return nil, err
		}
		known = newestRelease{version: version, at: now}
		b.umu.Lock()
		b.newest[key] = known
		b.umu.Unlock()
	}
	cmp, err := toolsrc.Compare(known.version, rec.Version)
	if err != nil {
		return nil, err
	}
	return map[string]any{"update": cmp > 0}, nil
}

// shownBatch is a list of updates the page was told about and has not
// applied. A newer list replaces it, and its planId then stops working.
type shownBatch struct {
	id    string
	vault string
	ups   []shownUpdate
}

// pluginUpdateAll updates every plugin of a vault that has a newer release,
// in two calls. The first changes nothing: it answers with the updates and
// what each adds. The second, with that planId, asks for one approval and
// applies exactly that list. Plugins from a folder are left out: they have
// no releases to compare with.
func (b *Bridge) pluginUpdateAll(ctx context.Context, args json.RawMessage) (any, error) {
	var a updateAllArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	recs, err := b.core.Installed(a.Vault)
	if err != nil {
		return nil, err
	}
	// None of them may be updated by itself meanwhile, nor in a second list.
	for i, rec := range recs {
		if !b.startUpdate(a.Vault, rec.ID) {
			for _, begun := range recs[:i] {
				b.endUpdate(a.Vault, begun.ID)
			}
			return nil, errf("a plugin of this vault is already being updated")
		}
	}
	defer func() {
		for _, rec := range recs {
			b.endUpdate(a.Vault, rec.ID)
		}
	}()
	if a.PlanID != "" {
		return b.applyBatch(ctx, a, recs)
	}
	return b.planBatch(ctx, a.Vault, recs)
}

func (b *Bridge) planBatch(ctx context.Context, vault string, recs []installer.Record) (any, error) {
	res := updateAllResult{Updates: []pluginUpdate{}, Failed: []updateFailed{}}
	versions, errs := make([]string, len(recs)), make([]error, len(recs))
	var wg sync.WaitGroup
	for i, rec := range recs {
		if !rec.Developer {
			wg.Go(func() { versions[i], errs[i] = b.core.NewestVersion(ctx, vault, rec.ID) })
		}
	}
	wg.Wait()
	var ups []shownUpdate
	for i, rec := range recs {
		if rec.Developer {
			continue
		}
		up, newer, err := installer.Update{}, false, errs[i]
		if err == nil {
			b.umu.Lock()
			b.newest[rec.Repository+"/"+rec.Path] = newestRelease{version: versions[i], at: b.clock.Now()}
			b.umu.Unlock()
			var cmp int
			cmp, err = toolsrc.Compare(versions[i], rec.Version)
			newer = cmp > 0
		}
		if err == nil && newer {
			up, err = b.core.Update(ctx, vault, rec.ID)
		}
		switch {
		case errors.Is(err, installer.ErrCurrent), err == nil && !newer:
			continue
		case err != nil:
			res.Failed = append(res.Failed, failedUpdate(rec.ID, rec.Name, err))
			continue
		}
		view := updateView(up)
		view.Updated = up.Applied
		res.Updates = append(res.Updates, pluginUpdate{Plugin: rec.ID, Name: shownText(rec.Name), From: rec.Version, updateResult: view})
		if !up.Applied {
			ups = append(ups, shownUpdate{plan: up.Plan, diff: up.Diff, res: view})
		}
	}
	if len(ups) == 0 {
		return res, nil
	}
	id, err := newPlanID()
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	b.batch = shownBatch{id: id, vault: vault, ups: ups}
	b.mu.Unlock()
	res.PlanID = id
	return res, nil
}

func (b *Bridge) applyBatch(ctx context.Context, a updateAllArgs, recs []installer.Record) (any, error) {
	b.mu.Lock()
	batch := b.batch
	if batch.id == a.PlanID && batch.vault == a.Vault {
		b.batch = shownBatch{}
	}
	b.mu.Unlock()
	if batch.id != a.PlanID || batch.vault != a.Vault {
		return nil, errf("unknown plan")
	}
	// What was shown is new only against the versions it was compared with.
	installed := map[string]string{}
	for _, rec := range recs {
		installed[rec.ID] = rec.Version
	}
	plans := make([]installer.InstallPlan, len(batch.ups))
	for i, up := range batch.ups {
		if v := installed[up.plan.ID]; v == "" || v != up.plan.Replaces {
			return nil, errf("The plugins changed since the updates were shown. Press Update all again.")
		}
		plans[i] = up.plan
	}
	failed, err := b.core.UpdateAll(ctx, plans)
	if err != nil {
		return nil, mapApprove(err)
	}
	res := updateAllResult{Updates: []pluginUpdate{}, Failed: []updateFailed{}}
	for i, up := range batch.ups {
		if i < len(failed) && failed[i] != nil {
			res.Failed = append(res.Failed, failedUpdate(up.plan.ID, up.plan.Name, failed[i]))
			continue
		}
		view := up.res
		view.Updated = true
		res.Updates = append(res.Updates, pluginUpdate{Plugin: up.plan.ID, Name: shownText(up.plan.Name), From: up.plan.Replaces, updateResult: view})
	}
	return res, nil
}

func failedUpdate(id, name string, err error) updateFailed {
	return updateFailed{Plugin: id, Name: shownText(name), Error: userError(mapUserErr(err))}
}

// startUpdate marks a plugin as being updated. It is false when an update
// of it is already running.
func (b *Bridge) startUpdate(vault, plugin string) bool {
	b.umu.Lock()
	defer b.umu.Unlock()
	key := vault + "/" + plugin
	if b.updating[key] {
		return false
	}
	b.updating[key] = true
	return true
}

func (b *Bridge) endUpdate(vault, plugin string) {
	b.umu.Lock()
	defer b.umu.Unlock()
	delete(b.updating, vault+"/"+plugin)
}
