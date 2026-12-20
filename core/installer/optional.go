package installer

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/resolver"
)

// LockOptional resolves one optional tool of an installed plugin without
// writing the lock or the index.
//
// The caller has already asked Touch ID. This method does not prompt.
// The returned lock entry is what a later step downloads and pushes into
// the vault. A tool that is already recorded returns that entry.
func (ins *Installer) LockOptional(ctx context.Context, vault, id, tool string) (resolver.Locked, error) {
	locked, _, _, err := ins.resolveOptional(ctx, vault, id, tool)
	return locked, err
}

// AddOptional locks one optional tool of an installed plugin and records it.
//
// The caller has already asked Touch ID. This method does not prompt.
// The returned lock entry is what a later step downloads and pushes into
// the vault. Adding a tool that is already recorded returns that entry.
// Callers that push the tool into a vault should call [Installer.LockOptional],
// push, and only then call AddOptional, so a failed fetch or push leaves
// the tool unrecorded.
func (ins *Installer) AddOptional(ctx context.Context, vault, id, tool string) (resolver.Locked, error) {
	locked, next, rec, err := ins.resolveOptional(ctx, vault, id, tool)
	if err != nil {
		return resolver.Locked{}, err
	}
	if next == nil {
		return locked, nil
	}

	ins.mu.Lock()
	defer ins.mu.Unlock()
	idx, err := ins.loadIndex(vault)
	if err != nil {
		return resolver.Locked{}, err
	}
	cur, found := idx.Plugins[id]
	if !found {
		return resolver.Locked{}, fmt.Errorf("installer: %s %s: %w", vault, id, ErrNotInstalled)
	}
	if cur.Version != rec.Version {
		return resolver.Locked{}, fmt.Errorf("installer: %s %s: %w", vault, id, ErrConflict)
	}
	dir, err := ins.versionDir(vault, id, cur.Version)
	if err != nil {
		return resolver.Locked{}, err
	}
	if err := resolver.Save(filepath.Join(dir, LockName), *next); err != nil {
		return resolver.Locked{}, fmt.Errorf("installer: tool lock: %w", err)
	}
	cur.Optional = optionalNames(*next)
	if err := ins.recordLock(dir, &cur); err != nil {
		return resolver.Locked{}, err
	}
	idx.Plugins[id] = cur
	if err := ins.saveIndex(vault, idx); err != nil {
		return resolver.Locked{}, err
	}
	if err := ins.audit(vault, audit.Entry{
		Vault:  vault,
		Plugin: id,
		Kind:   "plugin.addTool",
		Fields: map[string]string{"tool": tool, "version": locked.Version},
	}); err != nil {
		return resolver.Locked{}, err
	}
	if !slices.Contains(cur.Optional, tool) {
		return resolver.Locked{}, fmt.Errorf("installer: %s was not recorded", tool)
	}
	return locked, nil
}

// resolveOptional returns the lock entry for tool. next is nil when the
// tool is already recorded.
func (ins *Installer) resolveOptional(ctx context.Context, vault, id, tool string) (resolver.Locked, *resolver.Lock, storedPlugin, error) {
	if err := ins.ready(); err != nil {
		return resolver.Locked{}, nil, storedPlugin{}, err
	}
	if err := ctxErr(ctx); err != nil {
		return resolver.Locked{}, nil, storedPlugin{}, err
	}
	if err := checkVault(vault); err != nil {
		return resolver.Locked{}, nil, storedPlugin{}, err
	}
	if err := checkID(id); err != nil {
		return resolver.Locked{}, nil, storedPlugin{}, err
	}
	if tool == "" {
		return resolver.Locked{}, nil, storedPlugin{}, fmt.Errorf("installer: tool name is empty")
	}

	m, lock, rec, err := ins.loadInstalled(vault, id)
	if err != nil {
		return resolver.Locked{}, nil, storedPlugin{}, err
	}
	spec, ok := m.Tools[tool]
	if !ok || !spec.Optional {
		return resolver.Locked{}, nil, storedPlugin{}, fmt.Errorf("installer: %s is not an optional tool of %s", tool, id)
	}
	for _, have := range lock.Tools {
		if have.Name == tool {
			return have, nil, rec, nil
		}
	}

	include := includeOptional(m, rec.Optional)
	include[tool] = true
	next, err := resolver.Resolve(ctx, m, ins.arch, ins.lockOptions(include))
	if err != nil {
		return resolver.Locked{}, nil, storedPlugin{}, fmt.Errorf("installer: tools: %w", err)
	}
	var locked resolver.Locked
	found := false
	for _, item := range next.Tools {
		if item.Name == tool {
			locked = item
			found = true
			break
		}
	}
	if !found {
		return resolver.Locked{}, nil, storedPlugin{}, fmt.Errorf("installer: %s was not locked", tool)
	}
	return locked, &next, rec, nil
}

// RemoveOptional takes one optional tool of an installed plugin out of its
// lock and record, so the next unlock does not push it again. Removing a
// tool that is not recorded does nothing.
//
// The caller has already asked Touch ID and dropped the tool from the
// vault. This method does not prompt.
func (ins *Installer) RemoveOptional(ctx context.Context, vault, id, tool string) error {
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
	m, lock, rec, err := ins.loadInstalled(vault, id)
	if err != nil {
		return err
	}
	spec, ok := m.Tools[tool]
	if !ok || !spec.Optional {
		return fmt.Errorf("installer: %s is not an optional tool of %s", tool, id)
	}
	kept := lock.Tools[:0:0]
	removed := false
	for _, t := range lock.Tools {
		if t.Name == tool {
			removed = true
			continue
		}
		kept = append(kept, t)
	}
	if !removed {
		return nil
	}
	next := lock
	next.Tools = kept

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
	if cur.Version != rec.Version {
		return fmt.Errorf("installer: %s %s: %w", vault, id, ErrConflict)
	}
	dir, err := ins.versionDir(vault, id, cur.Version)
	if err != nil {
		return err
	}
	if err := resolver.Save(filepath.Join(dir, LockName), next); err != nil {
		return fmt.Errorf("installer: tool lock: %w", err)
	}
	cur.Optional = optionalNames(next)
	if err := ins.recordLock(dir, &cur); err != nil {
		return err
	}
	idx.Plugins[id] = cur
	if err := ins.saveIndex(vault, idx); err != nil {
		return err
	}
	return ins.audit(vault, audit.Entry{
		Vault:  vault,
		Plugin: id,
		Kind:   "plugin.removeTool",
		Fields: map[string]string{"tool": tool},
	})
}
