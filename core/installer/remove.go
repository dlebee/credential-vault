package installer

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/rules"
)

// Remove deletes an installed plugin.
//
// It needs Touch ID. reason is the sentence the dialog shows. On
// approval it removes the plugin's files, calls rules.RemovePlugin, and
// appends plugin.remove. Cancel, timeout, and an unavailable sensor
// return ErrNotApproved and leave the plugin installed. A plugin that
// is not installed returns ErrNotInstalled and does not prompt.
func (ins *Installer) Remove(ctx context.Context, vault, id, reason string) error {
	return ins.RemoveAfter(ctx, vault, id, reason, nil)
}

// RemoveAfter is Remove with a hook: approved runs once Touch ID has
// approved and before any file is removed. The engine stops the running
// plugin there, so a cancelled prompt leaves it running and the prompt is
// not held up by the stop.
func (ins *Installer) RemoveAfter(ctx context.Context, vault, id, reason string, approved func()) error {
	if err := ins.ready(); err != nil {
		return err
	}
	if err := ctxErr(ctx); err != nil {
		return err
	}
	if err := checkVault(vault); err != nil {
		return err
	}
	if err := checkID(id); err != nil {
		return err
	}
	m, _, rec, err := ins.loadInstalled(vault, id)
	if err != nil {
		return err
	}
	if err := ins.approve(ctx, vault, reason); err != nil {
		return err
	}
	if approved != nil {
		approved()
	}

	ins.mu.Lock()
	defer ins.mu.Unlock()

	idx, err := ins.loadIndex(vault)
	if err != nil {
		return err
	}
	cur, found := idx.Plugins[id]
	if !found {
		return fmt.Errorf("installer: %s %s: %w", vault, id, ErrNotInstalled)
	}
	if cur.Version != rec.Version || cur.Tag != rec.Tag {
		return fmt.Errorf("installer: %s %s: %w", vault, id, ErrConflict)
	}

	before, err := ins.readIndexBytes(vault)
	if err != nil {
		return err
	}
	delete(idx.Plugins, id)
	if err := ins.saveIndex(vault, idx); err != nil {
		return err
	}

	if err := ins.rules.RemovePlugin(vault, id); err != nil && !errors.Is(err, rules.ErrNotInstalled) {
		ins.restoreIndex(vault, before)
		return fmt.Errorf("installer: rules: %w", err)
	}

	if err := ins.audit(vault, audit.Entry{
		Vault:  vault,
		Plugin: id,
		Kind:   EventRemove,
		Fields: map[string]string{
			"version": rec.Version,
			"tag":     rec.Tag,
		},
	}); err != nil {
		ins.restoreIndex(vault, before)
		if rerr := ins.rules.ApplyInstall(vault, m, rec.Variables); rerr != nil {
			return fmt.Errorf("%w; restore rules: %v", err, rerr)
		}
		return err
	}

	dir, err := ins.pluginDir(vault, id)
	if err != nil {
		return err
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("installer: remove %s: %w", dir, err)
	}
	if parent, err := ins.vaultDir(vault); err == nil {
		_ = syncDir(parent)
	}
	return nil
}
