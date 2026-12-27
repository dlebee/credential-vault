//go:build !windows

package engine

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/dlebee/credential-vault/core/statemac"
)

// "az in Terminal" is on when the app's own record says so, and only then.
//
// The record is written after the person approved switching on, and removed
// when the switch goes off. It carries a MAC made with the state key, like
// the other files that decide what a vault does: a record written by another
// program has none that matches, is refused, and reads as off. The block in
// ~/.zshrc is only how Terminal finds the app's az. Any program can write
// one, so a block without the record switches nothing on.
//
// Before the state key is in memory the record cannot be checked, and it
// reads as off. Plugins run in open vaults, and an unlock puts the key in
// memory first.
//
// "Trust changed files" seals a record that says on, as it does the other
// switches.

const azRecordFile = "az-terminal.json"

// azRecord is the file's shape.
type azRecord struct {
	On  bool   `json:"on"`
	MAC string `json:"mac,omitempty"`
}

func azRecordData() []byte { return statemac.Fields("az in Terminal", "on") }

// What the record says.
const (
	azRecordNone    = iota // no record: never switched on, or switched off
	azRecordOn             // switched on by the person, and the MAC matches
	azRecordRefused        // a record that is not vouched for
)

// azAdopters holds the keyrings whose "Trust changed files" seals the record.
var azAdopters sync.Map

func (e *Engine) azRecordPath() string { return filepath.Join(e.root, azRecordFile) }

// azRecordState reads and checks the record. vault is where a refusal is
// reported.
func (e *Engine) azRecordState(vault string) int {
	if e.keys != nil {
		if _, seen := azAdopters.LoadOrStore(e.keys, true); !seen {
			e.keys.AddAdopter(e.adoptAZRecord)
		}
	}
	raw, err := os.ReadFile(e.azRecordPath())
	if errors.Is(err, os.ErrNotExist) {
		return azRecordNone
	}
	var rec azRecord
	if err != nil || len(raw) > 4<<10 || json.Unmarshal(raw, &rec) != nil || !rec.On {
		return azRecordRefused
	}
	if e.keys == nil {
		return azRecordOn
	}
	// The app never writes the record without a MAC, so one without is
	// refused whether or not the installation has adopted MACs.
	if rec.MAC == "" {
		_ = e.keys.Refuse(vault, azRecordFile, statemac.ErrMissing)
		return azRecordRefused
	}
	if err := e.keys.Verify(vault, azRecordFile, azRecordFile, azRecordData(), rec.MAC); err != nil {
		return azRecordRefused
	}
	return azRecordOn
}

// azOn reports whether the switch is on. The caller holds azMu.
func (e *Engine) azOn(vault string) bool { return e.azRecordState(vault) == azRecordOn }

// writeAZRecord records that the person switched on. Without the state key
// nothing is written.
func (e *Engine) writeAZRecord() error {
	rec := azRecord{On: true}
	if e.keys != nil {
		mac, err := e.keys.Sum(azRecordFile, azRecordData())
		if err != nil {
			return err
		}
		rec.MAC = mac
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(e.root, 0o700); err != nil {
		return err
	}
	path := e.azRecordPath()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if e.keys != nil {
		e.keys.ClearRefused([]string{azRecordFile})
	}
	return nil
}

func (e *Engine) removeAZRecord() error {
	err := os.Remove(e.azRecordPath())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if e.keys != nil {
		e.keys.ClearRefused([]string{azRecordFile})
	}
	return nil
}

// adoptAZRecord seals a record that says on, as it is now. It runs after
// the person approved trusting the files on disk.
func (e *Engine) adoptAZRecord() ([]string, error) {
	azMu.Lock()
	defer azMu.Unlock()
	raw, err := os.ReadFile(e.azRecordPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec azRecord
	if len(raw) > 4<<10 || json.Unmarshal(raw, &rec) != nil || !rec.On {
		return nil, nil
	}
	if err := e.writeAZRecord(); err != nil {
		return nil, err
	}
	return []string{azRecordFile}, nil
}
