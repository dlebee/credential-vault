package mcp

import (
	"strings"

	"github.com/dlebee/credential-vault/core/audit"
)

// activityRule says what a paired app may see of one kind of audit entry.
type activityRule struct {
	// fields are the field names kept. Every other field is dropped.
	fields []string
	// plugin keeps the plugin id the entry is about.
	plugin bool
}

// activityKinds are the audit kinds get_vault_activity returns. A kind
// that is not listed is never returned, whatever it holds. Fields a
// plugin, a command or an error wrote are never listed.
var activityKinds = map[string]activityRule{
	"vault.created":          {fields: []string{"memoryMB", "cpus", "for"}},
	"vault.configured":       {fields: []string{"memoryMB", "cpus", "for"}},
	"vault.unlocked":         {fields: []string{"for", "reason"}},
	"vault.kept-open":        {fields: []string{"for", "reason"}},
	"vault.window-shortened": {fields: []string{"for"}},
	"vault.locked":           {fields: []string{"cause"}},
	"vault.unlock-failed":    {fields: []string{"stage"}},
	"vault.shells":           {fields: []string{"allow"}},
	"vault.recovered":        {},
	"vault.stopped":          {},
	"engine.locked":          {},
	"plugin.install":         {fields: []string{"version"}, plugin: true},
	"plugin.update":          {fields: []string{"version"}, plugin: true},
	"plugin.remove":          {fields: []string{"version"}, plugin: true},
	"rules.add":              {fields: []string{"host", "until"}},
	"rules.delete":           {fields: []string{"host"}},
	"rules.expire":           {fields: []string{"host"}},
	"rules.block":            {fields: []string{"host"}},
	"rules.unblock":          {fields: []string{"host"}},
	"rules.ask":              {fields: []string{"host"}, plugin: true},
	"egress.refused":         {fields: []string{"dst_host", "dst_port"}, plugin: true},
}

// FilterActivity is what get_vault_activity may return of a vault's audit
// entries: at most limit entries, in the order given, each cut down to the
// fields allowed for its kind. Entries of any other kind are left out, and
// so is everything a plugin recorded about itself. Engine adapters call it
// on what they read from the audit log.
func FilterActivity(entries []audit.Entry, limit int) []ActivityEntry {
	if limit <= 0 {
		limit = defaultActivity
	}
	if limit > maxActivity {
		limit = maxActivity
	}
	out := make([]ActivityEntry, 0, limit)
	for _, e := range entries {
		if len(out) >= limit {
			break
		}
		rule, ok := activityKinds[e.Kind]
		if !ok {
			continue
		}
		a := ActivityEntry{Time: e.Time, Event: e.Kind}
		if rule.plugin {
			a.Plugin = e.Plugin
		}
		for _, k := range rule.fields {
			if v := strings.TrimSpace(e.Fields[k]); v != "" {
				if a.Detail == nil {
					a.Detail = map[string]string{}
				}
				a.Detail[k] = v
			}
		}
		out = append(out, a)
	}
	return out
}
