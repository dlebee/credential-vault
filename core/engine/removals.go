package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/spec/wire"
)

// What a removed plugin leaves in the vault is deleted by the vault's
// agent: the plugin's data folder and the sign-in its tool keeps in the
// shared home, whatever the plugin's own "uninstall" answered.
//
// The vault may be locked then, or the agent may fail. So the removal is
// first written down here, outside the vault, and crossed out once the
// agent has done it. It is written before the plugin leaves the installed
// list, so a removal cut short between the two is never forgotten; when
// the removal then returns an error and the plugin is still installed, it
// is crossed out again, so only a plugin that really was removed loses its
// sign-in at the next unlock. What is still written down is done at the next unlock,
// before any plugin starts: a copy of the plugin added in the meantime has
// not signed in yet, and its own sign-in is never touched.
//
// The record carries a MAC made with the state key, like its neighbours.
// Without a record that can be believed (none yet, deleted, changed), the
// next unlock clears what every plugin that is not installed left, so a
// lost record never keeps a sign-in. Installed plugins are left alone then.

const removalsFile = "removals.json"

const (
	// KindDataDeleted is the audit kind written when what a removed plugin
	// kept in the vault, its sign-in included, was deleted.
	KindDataDeleted = "plugin.data.deleted"
	// KindDataPending is the audit kind written when it could not be
	// deleted yet (the vault is locked, or the vault answered an error).
	KindDataPending = "plugin.data.pending"
	// KindRemovalsReset is the audit kind written when the record of
	// removals fails its integrity check and is set aside.
	KindRemovalsReset = "plugin.removals.reset"
)

var removalsMu sync.Mutex

// removals is the file's shape.
type removals struct {
	// Plugins is the removed plugins whose data is still in the vault.
	Plugins []string `json:"plugins"`
	// Swept is set once an unlock cleared what plugins removed before this
	// record existed had left.
	Swept bool   `json:"swept"`
	MAC   string `json:"mac,omitempty"`
}

// macBody is what the record's MAC covers.
func (r removals) macBody() ([]byte, error) {
	return json.Marshal(struct {
		Plugins []string `json:"plugins"`
		Swept   bool     `json:"swept"`
	}{r.Plugins, r.Swept})
}

func (e *Engine) removalsPath(vault string) string {
	return filepath.Join(e.root, "vaults", vault, removalsFile)
}

func removalsLabel(vault string) string { return "vaults/" + vault + "/" + removalsFile }

// readRemovals returns the record, or an empty one that is not swept when
// there is none that its MAC vouches for. The caller holds removalsMu.
func (e *Engine) readRemovals(vault string) removals {
	raw, err := os.ReadFile(e.removalsPath(vault))
	if errors.Is(err, os.ErrNotExist) {
		return removals{}
	}
	var rec removals
	if err == nil && len(raw) <= 1<<20 && json.Unmarshal(raw, &rec) == nil {
		if e.keys == nil {
			return rec
		}
		body, berr := rec.macBody()
		if berr == nil {
			berr = e.keys.Check(removalsLabel(vault), body, rec.MAC)
		}
		if berr == nil {
			return rec
		}
		err = berr
	}
	if !errors.Is(err, statemac.ErrNoKey) {
		e.appendLog(LogLine{Vault: vault, Level: "warn", Message: "the record of removed plugins was set aside; what plugins that are not installed left in the vault is cleared at its next unlock"})
		e.auditRemoval(vault, "", KindRemovalsReset, map[string]string{"file": removalsLabel(vault)})
	}
	return removals{}
}

// changeRemovals saves the record as change leaves it, with a new MAC. A
// record that cannot be saved is deleted: the next unlock then clears
// everything.
func (e *Engine) changeRemovals(vault string, change func(*removals)) {
	removalsMu.Lock()
	defer removalsMu.Unlock()
	rec := e.readRemovals(vault)
	change(&rec)
	if err := e.writeRemovals(vault, rec); err != nil {
		e.appendLog(LogLine{Vault: vault, Level: "error", Message: "the record of removed plugins was not saved: " + err.Error()})
		_ = os.Remove(e.removalsPath(vault))
	}
}

func (e *Engine) writeRemovals(vault string, rec removals) error {
	rec.MAC = ""
	if e.keys != nil {
		body, err := rec.macBody()
		if err != nil {
			return err
		}
		if rec.MAC, err = e.keys.Sum(removalsLabel(vault), body); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	path := e.removalsPath(vault)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// noteRemoval writes down that id leaves vault. It reports whether this
// call wrote it: false means an earlier removal of id is still written
// down, and that one stays whatever becomes of this removal.
func (e *Engine) noteRemoval(vault, id string) bool {
	added := false
	e.changeRemovals(vault, func(r *removals) {
		if !slices.Contains(r.Plugins, id) {
			r.Plugins = append(r.Plugins, id)
			added = true
		}
	})
	return added
}

// crossOutRemoval takes id off the record.
func (e *Engine) crossOutRemoval(vault, id string) {
	e.changeRemovals(vault, func(r *removals) {
		r.Plugins = slices.DeleteFunc(r.Plugins, func(p string) bool { return p == id })
	})
}

// clearRemoved deletes what the removed plugin id kept in vault, on the
// machine of an open vault or nil for a locked one. When that is not done
// it stays on the record, and the vault's header says so. cause is what the
// audit entry gives as the occasion.
func (e *Engine) clearRemoved(ctx context.Context, vault, id, cause string, m vm.Machine) {
	if m == nil {
		e.auditRemoval(vault, id, KindDataPending, map[string]string{"cause": "locked"})
		e.setRemovalWarning(vault, id, id+" was removed. Its sign-in and data are deleted when this vault is next unlocked.")
		return
	}
	if _, err := e.agentRemove(ctx, m, map[string]any{"op": "remove", "plugin": id}); err != nil {
		e.removalFailed(vault, id, err)
		e.setRemovalWarning(vault, id, id+" was removed, but its sign-in and data could not all be deleted from this vault. Lock the vault and unlock it to try again.")
		return
	}
	e.crossOutRemoval(vault, id)
	e.auditRemoval(vault, id, KindDataDeleted, map[string]string{"cause": cause})
	e.setRemovalWarning(vault, id, "")
}

// clearBeforeStart deletes what an earlier copy of the plugin id left,
// before a newly added one starts. When that fails the removal is crossed
// out all the same: tried again later it would take the new copy's sign-in.
func (e *Engine) clearBeforeStart(ctx context.Context, vault, id string, m vm.Machine) {
	removalsMu.Lock()
	pending := slices.Contains(e.readRemovals(vault).Plugins, id)
	removalsMu.Unlock()
	if !pending {
		return
	}
	_, err := e.agentRemove(ctx, m, map[string]any{"op": "remove", "plugin": id})
	if err != nil && ctx.Err() != nil {
		return // the vault is locking: nothing of it starts
	}
	e.crossOutRemoval(vault, id)
	if err != nil {
		e.removalFailed(vault, id, err)
		e.setRemovalWarning(vault, id, id+" was added again, but the sign-in and data of the removed copy could not all be deleted from this vault. Check which account its tab shows.")
		return
	}
	e.auditRemoval(vault, id, KindDataDeleted, map[string]string{"cause": "added again"})
	e.setRemovalWarning(vault, id, "")
}

// finishRemovals does at an unlock, before any plugin starts, what earlier
// removals could not. It never holds the unlock up: what fails is said and
// tried again at the next one.
func (e *Engine) finishRemovals(ctx context.Context, vault string, m vm.Machine) {
	e.dropRemovalWarnings(vault)
	removalsMu.Lock()
	rec := e.readRemovals(vault)
	removalsMu.Unlock()
	if rec.Swept && len(rec.Plugins) == 0 {
		return
	}
	recs, err := e.installer.Installed(vault)
	if err != nil {
		return
	}
	installed := make([]string, 0, len(recs))
	for _, r := range recs {
		installed = append(installed, r.ID)
	}
	for _, id := range rec.Plugins {
		if slices.Contains(installed, id) {
			e.clearBeforeStart(ctx, vault, id, m)
		} else {
			e.clearRemoved(ctx, vault, id, "unlock", m)
		}
	}
	if rec.Swept {
		return
	}
	gone, err := e.agentRemove(ctx, m, map[string]any{"op": "remove-others", "plugins": installed})
	if err != nil {
		e.removalFailed(vault, "", err)
		return
	}
	for _, id := range gone {
		e.auditRemoval(vault, id, KindDataDeleted, map[string]string{"cause": "not installed"})
	}
	e.changeRemovals(vault, func(r *removals) { r.Swept = true })
}

// agentRemove sends one of the agent's removal requests and returns the
// plugins it deleted something of.
func (e *Engine) agentRemove(ctx context.Context, m vm.Machine, req map[string]any) ([]string, error) {
	c, err := e.dialAgent(ctx, m)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	defer bound(ctx, c, agentWork)()
	if err := writeJSONLine(c, req); err != nil {
		return nil, err
	}
	if err := wire.ReadReply(c); err != nil {
		return nil, err
	}
	line, err := readShortLine(c, installReplyMax)
	if err != nil {
		return nil, nil
	}
	var reply struct {
		Removed []string `json:"removed"`
	}
	_ = json.Unmarshal(line, &reply)
	// The names come from the vault: only what a plugin id looks like.
	return slices.DeleteFunc(reply.Removed, func(id string) bool {
		return id == "" || len(id) > 63 || strings.Trim(id, "abcdefghijklmnopqrstuvwxyz0123456789-") != ""
	}), nil
}

func (e *Engine) removalFailed(vault, id string, err error) {
	msg := err.Error()
	e.appendLog(LogLine{Vault: vault, Plugin: id, Level: "error", Message: "deleting a removed plugin's data: " + msg})
	if len(msg) > 300 {
		msg = msg[:300]
	}
	e.auditRemoval(vault, id, KindDataPending, map[string]string{"cause": "failed", "error": msg})
}

func (e *Engine) auditRemoval(vault, id, kind string, fields map[string]string) {
	if log, err := e.logFor(vault); err == nil {
		_, _ = log.Append(audit.Entry{Vault: vault, Plugin: id, Kind: kind, Fields: fields})
	}
}

// setRemovalWarning puts one sentence about a removed plugin in the vault's
// header, beside the ones about its ports, or takes it away again.
func (e *Engine) setRemovalWarning(vault, id, text string) {
	var list []string
	if text != "" {
		list = []string{text}
	}
	e.setPortWarnings(vault, removalWarning+id, list)
}

// removalWarning starts the names these sentences are kept under. No plugin
// id holds a slash.
const removalWarning = "removed/"

func (e *Engine) dropRemovalWarnings(vault string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for name := range e.portWarn[vault] {
		if strings.HasPrefix(name, removalWarning) {
			delete(e.portWarn[vault], name)
		}
	}
}
