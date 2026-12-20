package resolver

import (
	"fmt"
	"sort"
)

// Delta is the tool-level difference between two locks of one plugin.
// Plugin, version, and arch are not compared; the installer reads those
// off the locks themselves.
type Delta struct {
	// Added are tools in the new lock that the old lock did not have,
	// sorted by name.
	Added []Locked
	// Removed are tools in the old lock that the new lock dropped, sorted
	// by name.
	Removed []Locked
	// Changed are tools present in both locks whose locked file or
	// constraint differs, sorted by name.
	Changed []ToolChange
}

// ToolChange is one tool whose lock moved.
type ToolChange struct {
	// Name is the tool.
	Name string
	// Old is the tool in the previous lock.
	Old Locked
	// New is the tool in the lock being installed.
	New Locked
}

// AsksForNewTools reports whether the update adds a tool the previous lock
// did not have. The installer waits for the user before applying an update
// that asks for new tools. A newer version of a tool that was already
// locked is [Delta.Changed], not added.
func (d Delta) AsksForNewTools() bool {
	return len(d.Added) > 0
}

// Diff lists tools added, removed, and changed between old and new.
// A tool is unchanged when its version, URL, SHA-256, size, verifier,
// range, and optional flag all match. The result slices are never nil.
// A lock that names the same tool twice is an error.
func Diff(old, new Lock) (Delta, error) {
	oldTools, err := indexTools(old)
	if err != nil {
		return Delta{}, err
	}
	newTools, err := indexTools(new)
	if err != nil {
		return Delta{}, err
	}
	names := make([]string, 0, len(oldTools)+len(newTools))
	seen := map[string]bool{}
	for name := range oldTools {
		seen[name] = true
		names = append(names, name)
	}
	for name := range newTools {
		if !seen[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	d := Delta{
		Added:   []Locked{},
		Removed: []Locked{},
		Changed: []ToolChange{},
	}
	for _, name := range names {
		prev, inOld := oldTools[name]
		next, inNew := newTools[name]
		switch {
		case inOld && !inNew:
			d.Removed = append(d.Removed, prev)
		case !inOld && inNew:
			d.Added = append(d.Added, next)
		case !sameTool(prev, next):
			d.Changed = append(d.Changed, ToolChange{Name: name, Old: prev, New: next})
		}
	}
	return d, nil
}

func indexTools(lock Lock) (map[string]Locked, error) {
	out := make(map[string]Locked, len(lock.Tools))
	for _, tool := range lock.Tools {
		if tool.Name == "" {
			return nil, fmt.Errorf("resolver: diff: %s: tool name is empty", lock.Plugin)
		}
		if _, ok := out[tool.Name]; ok {
			return nil, fmt.Errorf("resolver: diff: %s: tool %s listed twice", lock.Plugin, tool.Name)
		}
		out[tool.Name] = tool
	}
	return out, nil
}

func sameTool(a, b Locked) bool {
	return a.Name == b.Name &&
		a.Version == b.Version &&
		a.URL == b.URL &&
		a.SHA256 == b.SHA256 &&
		a.Size == b.Size &&
		a.VerifiedBy == b.VerifiedBy &&
		a.Range == b.Range &&
		a.Optional == b.Optional
}
