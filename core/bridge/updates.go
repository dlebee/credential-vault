package bridge

import (
	"context"
	"encoding/json"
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
