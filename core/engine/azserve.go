package engine

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// "az in Terminal" is one switch for the whole Mac, shown in every vault
// with Azure CLI. When it changes in one vault's tab, every open vault
// follows at once.
//
// Off is the app's own doing and waits on no plugin: the exported files of
// every open vault are emptied and its az channel is no longer served.
// While the switch is off, whatever a plugin exports is written empty. Each
// plugin is then told, in the background, so its daemon stops too.
//
// On: the channels are served again and each plugin is told, so it exports
// its files. The app keeps what a plugin exported last, and writes it when
// the plugin has nothing new to say.
//
// A plugin is only told from a goroutine that holds no lock but the
// plugin's own. The change itself is made inside a call of the plugin whose
// tab was used, so waiting there for another plugin could wait forever.

const azPlugin = "azure-cli"

// azMu serializes the switch and what follows from it: its record, the link
// and the block, and the files exported for az. It may be taken inside a
// plugin's call, so a plugin's own lock is never waited for while holding it.
var azMu sync.Mutex

// azFollow is what the app keeps for one running Azure CLI plugin.
type azFollow struct {
	// files are the exports as the plugin sent them last. Under azMu.
	files map[string][]byte
	mu    sync.Mutex
	// due is set while a goroutine is about to bring the plugin in line,
	// and tell when that includes telling the plugin.
	due, tell bool
}

// azRun is a running Azure CLI plugin of an open vault.
type azRun struct {
	vault string
	run   *pluginRun
}

func (e *Engine) azRuns() []azRun {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []azRun
	for vault, sess := range e.open {
		if run := sess.plugins[azPlugin]; e.officialRun(run) && run.manifest != nil {
			out = append(out, azRun{vault, run})
		}
	}
	return out
}

// azStopServing takes the vaults away from az. The caller holds azMu and has
// recorded that the switch is off.
func (e *Engine) azStopServing() {
	for _, r := range e.azRuns() {
		_ = e.channels.Pause(r.vault, azPlugin)
		names := azFiles(r)
		slices.Reverse(names) // the address goes first
		for _, name := range names {
			e.azWrite(r, name, nil)
		}
	}
}

// azServeAgain serves the az channels that azStopServing paused. The caller
// holds azMu.
func (e *Engine) azServeAgain() {
	for _, r := range e.azRuns() {
		e.mu.Lock()
		// Under e.mu, so a plugin that is being stopped or removed is not
		// served again after its ports were paused or let go.
		if sess := e.open[r.vault]; sess != nil && sess.plugins[azPlugin] == r.run {
			_, _ = e.channels.Start(r.vault, r.run.manifest)
		}
		e.mu.Unlock()
	}
}

// azTellAll brings every running Azure CLI plugin in line with the switch,
// in the background. The vault whose tab was used is told only when self is
// set: its plugin made the change and goes on by itself.
func (e *Engine) azTellAll(vault string, self bool) {
	for _, r := range e.azRuns() {
		e.azBringInLine(r, self || r.vault != vault)
	}
}

func (e *Engine) azBringInLine(r azRun, tell bool) {
	f := &r.run.az
	f.mu.Lock()
	f.tell = f.tell || tell
	due := f.due
	f.due = true
	f.mu.Unlock()
	if due {
		return // that one has not looked at the switch yet
	}
	go func() {
		err := r.run.lock(r.run.asks)
		f.mu.Lock()
		tell := f.tell
		f.due, f.tell = false, false
		f.mu.Unlock()
		if err != nil {
			return // the plugin is stopping
		}
		defer r.run.mu.Unlock()
		if tell {
			// Any note makes the plugin read its state again, the switch
			// included. Its tab, when open, is drawn again after it.
			e.deliverNotify(r.vault, azPlugin, r.run, protocol.Notification{Method: "az.switch", Params: json.RawMessage(`{}`)})
			e.flushPlugin(r.vault, azPlugin, r.run)
		}
		e.azRestore(r)
	}()
}

// azRestore writes the files as the plugin sent them last, where the switch
// went off and on again before the plugin looked and it saw no change.
func (e *Engine) azRestore(r azRun) {
	azMu.Lock()
	defer azMu.Unlock()
	if !e.azOn(r.vault) || e.plugin(r.vault, azPlugin) != r.run {
		return
	}
	for _, name := range azFiles(r) {
		if body, ok := r.run.az.files[name]; ok {
			e.azWrite(r, name, body)
		}
	}
}

// azExport writes one exported file of a running Azure CLI plugin with put:
// as it is while the switch is on, empty while it is off.
func (e *Engine) azExport(vault string, run *pluginRun, name string, body []byte, put func([]byte) error) error {
	azMu.Lock()
	defer azMu.Unlock()
	write := body
	if !e.azOn(vault) {
		write = nil
	}
	if err := put(write); err != nil {
		return err
	}
	if run.az.files == nil {
		run.az.files = map[string][]byte{}
	}
	run.az.files[name] = bytes.Clone(body)
	return nil
}

// azFiles are the vault's exported files in the manifest's order, which has
// the address last, since it says the others are there.
func azFiles(r azRun) []string {
	var out []string
	for _, name := range r.run.manifest.Exports {
		if strings.Contains(name, "{{vault}}") {
			out = append(out, strings.ReplaceAll(name, "{{vault}}", r.vault))
		}
	}
	return out
}

// azWrite makes an exported file hold body. A file that already does, or
// that is not there and would be empty, is left alone.
func (e *Engine) azWrite(r azRun, name string, body []byte) {
	old, err := os.ReadFile(filepath.Join(e.root, "exports", azPlugin, filepath.FromSlash(name)))
	if (err == nil || os.IsNotExist(err)) && bytes.Equal(old, body) {
		return
	}
	vaults, err := e.exportVaults()
	if err == nil {
		err = e.exports.Put(r.run.manifest, r.vault, name, body, vaults, nil)
	}
	if err != nil {
		e.appendLog(LogLine{Vault: r.vault, Plugin: azPlugin, Level: "error", Message: "az in Terminal: " + err.Error()})
	}
}

// officialAZ reports whether run is the catalog's Azure CLI.
func (e *Engine) officialAZ(m *manifest.Manifest, run *pluginRun) bool {
	return m != nil && m.ID == azPlugin && e.officialRun(run)
}
