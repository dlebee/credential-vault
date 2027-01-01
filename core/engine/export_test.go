package engine

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// StopVaultEvents makes the engine stop reading vault events, as when the
// vault manager drops one.
func (e *Engine) StopVaultEvents() { e.stopWatch() }

// Reconcile runs the check the engine makes every reconcileEvery.
func (e *Engine) Reconcile() { e.reconcile() }

// DaemonNote hands the engine a note as if a daemon of plugin sent it.
func (e *Engine) DaemonNote(vault, plugin string, note protocol.Notification) {
	if run := e.plugin(vault, plugin); run != nil {
		e.onDaemonNote(vault, plugin, run, note)
	}
}

// PluginNote hands the engine a notification as if plugin.wasm sent it.
func (e *Engine) PluginNote(vault, plugin string, note protocol.Notification) error {
	run := e.plugin(vault, plugin)
	if run == nil {
		return nil
	}
	return e.handleNote(vault, plugin, run, note)
}

// AgentHasTool asks an open vault whether it holds tool name with digest
// sum, as an unlock does before pushing it.
func (e *Engine) AgentHasTool(ctx context.Context, vault, name, sum string) bool {
	sess := e.session(vault)
	if sess == nil {
		return false
	}
	return e.agentHas(ctx, vault, sess.machine, "tool", name, "", sum, nil)
}

// KeepToolRecord records digest as what the vault reported for tool name
// with digest sum; ToolRecord reads it back.
func (e *Engine) KeepToolRecord(vault, name, sum, digest string) {
	e.keepToolRecord(vault, toolRecordKey("tool", name, "", sum, nil), digest)
}

func (e *Engine) ToolRecord(vault, name, sum string) string {
	return e.toolRecord(vault, toolRecordKey("tool", name, "", sum, nil))
}

// ToolRecordPath is where vault's record of installed tools is kept.
func (e *Engine) ToolRecordPath(vault string) string { return e.toolRecordPath(vault) }

// AppendAudit writes one entry to vault's activity log.
func (e *Engine) AppendAudit(vault, kind string) error {
	log, err := e.logFor(vault)
	if err != nil {
		return err
	}
	_, err = log.Append(audit.Entry{Vault: vault, Kind: kind})
	return err
}

// UnlockUnderWay reports whether an unlock of vault has not returned yet.
func (e *Engine) UnlockUnderWay(vault string) bool { return e.isStarting(vault) }

// SetExportMergeWait sets how long removing exports waits for another
// vault's plugin and returns the value it had.
func SetExportMergeWait(d time.Duration) time.Duration {
	old := exportMergeWait
	exportMergeWait = d
	return old
}

// DaemonCall calls plugin's daemon as its plugin.wasm does.
func (e *Engine) DaemonCall(vault, plugin, daemon, method string, params any) string {
	call, err := protocol.NewRequest(protocol.NumberID(1), method, params)
	if err != nil {
		return err.Error()
	}
	req, err := protocol.NewRequest(protocol.NumberID(1), protocol.MethodDaemon, protocol.DaemonParams{Daemon: daemon, Call: call})
	if err != nil {
		return err.Error()
	}
	raw, _ := e.hostDaemon(context.Background(), vault, plugin, req)
	return string(raw)
}

// KevasoSSHGiveUp is the end of the time that a sign-in over SSH has.
func (e *Engine) KevasoSSHGiveUp(vault string) {
	run := e.plugin(vault, kevasoAdminPlugin)
	if s := run.ssh.Load(); s != nil {
		e.kevasoSSHOver(vault, run, s, false)
	}
}

// KevasoAdminHookup asks for Kevaso Admin's switch as its plugin.wasm does.
func (e *Engine) KevasoAdminHookup(ctx context.Context, vault, op, cluster, dir string) string {
	req, err := protocol.NewRequest(protocol.NumberID(1), "macHookup", macHookupParams{Op: op, Cluster: cluster, Dir: dir})
	if err != nil {
		return err.Error()
	}
	raw, _ := e.hostMacHookup(ctx, vault, kevasoAdminPlugin, &manifest.Manifest{ID: kevasoAdminPlugin, Repository: manifest.OfficialRepository}, req)
	return string(raw)
}

// MacHookup asks for a plugin's "Use on this Mac" switch as the catalog's
// plugin id of vault does.
func (e *Engine) MacHookup(vault, id, op string) string {
	req, err := protocol.NewRequest(protocol.NumberID(1), "macHookup", map[string]string{"op": op})
	if err != nil {
		return err.Error()
	}
	raw, _ := e.hostMacHookup(context.Background(), vault, id, &manifest.Manifest{ID: id, Repository: manifest.OfficialRepository}, req)
	return string(raw)
}

// SwitchOn reads the record of a plugin's switch.
func (e *Engine) SwitchOn(plugin, vault string) bool { return e.switchOn(plugin, vault) }

// AsBeforePerVault puts back what an earlier version left: one record for
// Azure CLI, and nothing said about any vault.
func (e *Engine) AsBeforePerVault(sealed bool) error {
	e.switchMu.Lock()
	defer e.switchMu.Unlock()
	e.moved = nil
	if err := os.RemoveAll(filepath.Join(e.root, switchesDir)); err != nil {
		return err
	}
	if !sealed {
		return os.WriteFile(filepath.Join(e.root, azLegacyFile), []byte(`{"on":true,"mac":"00ff"}`), 0o600)
	}
	return e.writeSealed(azLegacyFile, azLegacyData())
}

// Follow brings the tools in line now.
func (e *Engine) Follow() { e.follow() }
