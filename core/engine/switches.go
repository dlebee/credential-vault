package engine

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/dlebee/credential-vault/core/statemac"
)

// The "Use on this Mac" switches of Azure CLI, Git, Kubernetes and Wrangler.
// Each belongs to one vault. It is on when the app's own record says so,
// <root>/switches/<plugin>/<vault>.json, and only then.
//
// The record is written after the person approved switching on, and removed
// when the switch goes off. It carries a MAC made with the state key over the
// plugin, the vault and this creation of it, so a record another program wrote,
// or one of another vault or of an earlier vault of the same name, is refused
// and reads as off. What the app adds to the
// person's own files (a block in ~/.zshrc, a link at ~/.kube/config) is only
// how a tool finds the app: it switches nothing on.
//
// Before the state key is in memory a record cannot be checked and reads as
// off. Plugins run in open vaults, and an unlock puts the key in memory first.
//
// "Trust changed files" seals the records that say on.
//
// SSH, Kevaso and Kevaso Admin have records of their own, with more in them.

const (
	switchesDir = "switches"
	switchLabel = "computer switch"
)

// switchPlugins are the plugins with a record here.
var switchPlugins = []string{azPlugin, gitPlugin, kubePlugin, wranglerPlugin}

// azLegacyFile is the record of Azure CLI's switch for the whole Mac.
const azLegacyFile = "az-terminal.json"

func azLegacyData() []byte { return statemac.Fields("az in Terminal", "on") }

const (
	gitPlugin      = "git"
	kubePlugin     = "kubernetes"
	wranglerPlugin = "wrangler"
)

type switchRecord struct {
	On  bool   `json:"on"`
	MAC string `json:"mac,omitempty"`
}

// What a record says.
const (
	switchNone    = iota // no record: never switched on, or switched off
	switchOn             // switched on by the person, and the MAC matches
	switchRefused        // a record that is not vouched for
)

// switchAdopters holds the keyrings whose "Trust changed files" seals them.
var switchAdopters sync.Map

func switchFile(plugin, vault string) string {
	return switchesDir + "/" + plugin + "/" + vault + ".json"
}

// movedFile says that what an earlier version kept for the plugin, one switch
// for every vault, was carried over.
func movedFile(plugin string) string { return switchesDir + "/" + plugin + ".json" }

func (e *Engine) statePath(file string) string {
	return filepath.Join(e.root, filepath.FromSlash(file))
}

func (e *Engine) switchData(plugin, vault string) []byte {
	// "" for a vault that is gone: its record does not fit a later vault of
	// the same name.
	instance, _ := e.vaults.Instance(vault)
	return statemac.Fields(switchLabel, plugin, vault, instance, "on")
}

func movedData(plugin string) []byte { return statemac.Fields(switchLabel, plugin, "moved") }

// canCheck reports whether records can be checked now.
func (e *Engine) canCheck() bool { return e.keys == nil || e.keys.HasKey() }

// readSealed reads and checks a record. vault is where a refusal is reported.
func (e *Engine) readSealed(vault, file string, data []byte) int {
	raw, err := os.ReadFile(e.statePath(file))
	if errors.Is(err, os.ErrNotExist) {
		return switchNone
	}
	var rec switchRecord
	if err != nil || len(raw) > 4<<10 || json.Unmarshal(raw, &rec) != nil || !rec.On {
		return switchRefused
	}
	if e.keys == nil {
		return switchOn
	}
	// The app never writes a record without a MAC, so one without is refused
	// whether or not the installation has adopted MACs.
	if rec.MAC == "" {
		_ = e.keys.Refuse(vault, file, statemac.ErrMissing)
		return switchRefused
	}
	if e.keys.Verify(vault, file, file, data, rec.MAC) != nil {
		return switchRefused
	}
	return switchOn
}

// writeSealed writes a record. Without the state key nothing is written.
func (e *Engine) writeSealed(file string, data []byte) error {
	rec := switchRecord{On: true}
	if e.keys != nil {
		mac, err := e.keys.Sum(file, data)
		if err != nil {
			return err
		}
		rec.MAC = mac
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := hookupWrite(e.statePath(file), raw); err != nil {
		return err
	}
	if e.keys != nil {
		e.keys.ClearRefused([]string{file})
	}
	return nil
}

func (e *Engine) removeSealed(file string) error {
	if err := hookupRemove(e.statePath(file)); err != nil {
		return err
	}
	if e.keys != nil {
		e.keys.ClearRefused([]string{file})
	}
	return nil
}

// switchState is what the record of plugin's switch in vault says.
func (e *Engine) switchState(plugin, vault string) int {
	if e.keys != nil {
		if _, seen := switchAdopters.LoadOrStore(e.keys, true); !seen {
			e.keys.AddAdopter(e.adoptSwitches)
		}
	}
	e.moveSwitches(plugin, vault)
	return e.readSealed(vault, switchFile(plugin, vault), e.switchData(plugin, vault))
}

func (e *Engine) switchOn(plugin, vault string) bool {
	return e.switchState(plugin, vault) == switchOn
}

// switchSet records that the person switched plugin on or off in vault. What
// an earlier version kept is carried over first, or is settled by this.
func (e *Engine) switchSet(plugin, vault string, on bool) error {
	e.moveSwitches(plugin, vault)
	if plugin == azPlugin && e.canCheck() && !e.switchesMoved(plugin) {
		// The earlier file is not vouched for. The person decided now.
		_, settle := e.azLegacy(vault)
		settle()
		e.moveSwitches(plugin, vault)
	}
	if !on {
		return e.removeSealed(switchFile(plugin, vault))
	}
	return e.writeSealed(switchFile(plugin, vault), e.switchData(plugin, vault))
}

// switchRecords are the vaults with a record for plugin, checked or not.
func (e *Engine) switchRecords(plugin string) []string {
	found, _ := filepath.Glob(filepath.Join(e.root, switchesDir, plugin, "*.json"))
	var out []string
	for _, f := range found {
		out = append(out, strings.TrimSuffix(filepath.Base(f), ".json"))
	}
	return out
}

// switchVaults are the vaults plugin's switch is on for, in the person's order.
func (e *Engine) switchVaults(plugin string) []string {
	e.moveSwitches(plugin, "")
	return e.inOrder(slices.DeleteFunc(e.switchRecords(plugin), func(v string) bool { return !e.switchOn(plugin, v) }))
}

// switchOffOthers forgets the switch of every vault but keep.
func (e *Engine) switchOffOthers(plugin, keep string) error {
	var failed error
	for _, v := range e.switchRecords(plugin) {
		if v != keep {
			failed = errors.Join(failed, e.removeSealed(switchFile(plugin, v)))
		}
	}
	return failed
}

// adoptSwitches seals the records that say on, as they are now. It runs after
// the person approved trusting the files on disk.
func (e *Engine) adoptSwitches() ([]string, error) {
	var out []string
	seal := func(file string, data []byte) error {
		raw, err := os.ReadFile(e.statePath(file))
		var rec switchRecord
		if err != nil || len(raw) > 4<<10 || json.Unmarshal(raw, &rec) != nil || !rec.On ||
			(rec.MAC != "" && e.keys.Check(file, data, rec.MAC) == nil) {
			return nil
		}
		if err := e.writeSealed(file, data); err != nil {
			return err
		}
		out = append(out, file)
		return nil
	}
	for _, plugin := range switchPlugins {
		for _, v := range e.switchRecords(plugin) {
			if err := seal(switchFile(plugin, v), e.switchData(plugin, v)); err != nil {
				return out, err
			}
		}
		if err := seal(movedFile(plugin), movedData(plugin)); err != nil {
			return out, err
		}
	}
	if err := seal(azLegacyFile, azLegacyData()); err != nil {
		return out, err
	}
	ok, err := e.adoptOrder()
	if ok {
		out = append(out, orderFile)
	}
	return out, err
}

// moveSwitches carries over, once, the switch an earlier version had for every
// vault together: a vault its tool could use stays on, and one it could not
// use stays off. Vaults made later start off. vault is where a refused file
// is reported. Wrangler's is carried over by its own plugin (wranglerMove).
func (e *Engine) moveSwitches(plugin, vault string) {
	if plugin == wranglerPlugin || !e.canCheck() {
		return
	}
	e.switchMu.Lock()
	defer e.switchMu.Unlock()
	if e.moved[plugin] {
		return
	}
	if e.readSealed(vault, movedFile(plugin), movedData(plugin)) != switchOn {
		if e.inHome(func() error { return nil }) != nil {
			return // the person's files cannot be read yet
		}
		var was []string
		done := func() {}
		switch plugin {
		case azPlugin:
			on, settle := e.azLegacy(vault)
			if on == switchRefused {
				return // not vouched for: it stays off, and "Trust changed files" can still seal it
			}
			if on == switchOn {
				was = e.vaultNamesWith(azPlugin)
			}
			done = settle
		case gitPlugin, kubePlugin:
			home, err := e.hookupHome()
			if err != nil {
				return
			}
			if plugin == gitPlugin {
				was, err = e.gitLegacy(home)
			} else {
				was = e.kubeLegacy(home)
			}
			if err != nil {
				return
			}
		}
		for _, v := range was {
			if e.writeSealed(switchFile(plugin, v), e.switchData(plugin, v)) != nil {
				return // tried again next time
			}
		}
		if e.writeSealed(movedFile(plugin), movedData(plugin)) != nil {
			return
		}
		done()
	}
	if e.moved == nil {
		e.moved = map[string]bool{}
	}
	e.moved[plugin] = true
}

// switchesMoved reports whether nothing of an earlier version is left to carry
// over for plugin.
func (e *Engine) switchesMoved(plugin string) bool {
	e.switchMu.Lock()
	defer e.switchMu.Unlock()
	return e.moved[plugin]
}

// vaultNamesWith are the vaults with plugin.
func (e *Engine) vaultNamesWith(plugin string) []string {
	var out []string
	for _, v := range e.vaultsWith(plugin, "") {
		out = append(out, v.Name)
	}
	return out
}
