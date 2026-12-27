package engine

import "github.com/dlebee/credential-vault/spec/protocol"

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
