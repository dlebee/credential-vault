package mcp

import (
	"strconv"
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
//
// The reason of an unlock is not a listed field: it holds another app's
// words, so it is cut up by askedDetail. The plugin of a refused
// connection is not kept either: it is the name the connection gave
// itself, which the vault's own programs write.
var activityKinds = map[string]activityRule{
	"vault.created":          {fields: []string{"memoryMB", "cpus", "for"}},
	"vault.configured":       {fields: []string{"memoryMB", "cpus", "for"}},
	"vault.unlocked":         {fields: []string{"for"}},
	"vault.kept-open":        {fields: []string{"for"}},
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
	"egress.refused":         {},
}

// The audit kinds and results the filter reads to tell whose unlock an
// entry is.
const (
	kindUnlocked = "vault.unlocked"
	kindKeptOpen = "vault.kept-open"
	kindRefused  = "egress.refused"
)

// FilterActivity is what get_vault_activity may return to caller of a
// vault's audit entries: at most limit entries, in the order given (newest
// first), each cut down to the fields allowed for its kind. Entries of any
// other kind are left out, and so is everything a plugin recorded about
// itself. Engine adapters call it on what they read from the audit log.
//
// An unlock a paired app asked for says who asked (asked_by). The words
// that app gave are returned only to the app itself: the entry must be
// followed in the log by that pairing's own unlock_vault call with the
// matching result. A refused connection names its host only when the
// request was well formed and the host has the shape of a host name.
func FilterActivity(entries []audit.Entry, limit int, caller Caller) []ActivityEntry {
	if limit <= 0 {
		limit = defaultActivity
	}
	if limit > maxActivity {
		limit = maxActivity
	}
	out := make([]ActivityEntry, 0, limit)
	// byCall is the pairing whose unlock_vault call ended with the result
	// named, for the next older unlock or keep-open entry.
	byCall := map[string]string{}
	for _, e := range entries {
		if len(out) >= limit {
			break
		}
		if e.Kind == AuditCall && e.Fields["tool"] == "unlock_vault" {
			switch r := e.Fields["result"]; r {
			case "unlocked", "extended":
				byCall[r] = e.Fields["pair"]
			}
			continue
		}
		rule, ok := activityKinds[e.Kind]
		if !ok {
			continue
		}
		a := ActivityEntry{Time: e.Time, Event: e.Kind}
		if rule.plugin {
			a.Plugin = e.Plugin
		}
		set := func(k, v string) {
			if v = strings.TrimSpace(v); v == "" {
				return
			}
			if a.Detail == nil {
				a.Detail = map[string]string{}
			}
			a.Detail[k] = v
		}
		for _, k := range rule.fields {
			set(k, e.Fields[k])
		}
		switch e.Kind {
		case kindUnlocked, kindKeptOpen:
			result := "unlocked"
			if e.Kind == kindKeptOpen {
				result = "extended"
			}
			owner := byCall[result]
			delete(byCall, result)
			if name, words, ok := askedDetail(e.Fields["reason"]); ok {
				set("asked_by", name)
				if caller.ID != "" && owner == caller.ID && name == caller.Name {
					set("reason", words)
				}
			}
		case kindRefused:
			if host, port, ok := refusedDest(e.Fields["dst_host"], e.Fields["dst_port"]); ok {
				set("dst_host", host)
				set("dst_port", port)
			}
		}
		out = append(out, a)
	}
	return out
}

// askedDetail takes apart the approval sentence of an unlock a paired app
// asked for: the app's name and its words. The server wrote the sentence
// (see unlockReason and extendReason); ok is false for any other text,
// such as the person's own unlock.
func askedDetail(sentence string) (name, words string, ok bool) {
	_, rest, found := strings.Cut(sentence, " because ")
	if !found {
		return "", "", false
	}
	const open, shut = " asked: “", "”"
	if n, w, has := strings.Cut(rest, open); has && strings.HasSuffix(w, shut) {
		name, words = n, strings.TrimSuffix(w, shut)
	} else if n, bare := strings.CutSuffix(rest, " asked"); bare {
		name = n
	} else {
		return "", "", false
	}
	if clean, err := cleanAppName(name); err != nil || clean != name {
		return "", "", false
	}
	return name, words, true
}

// refusedDest is the destination of a refused connection as a paired app
// may see it. The vault's programs choose what they ask for, so the host
// is returned only for a request that named a port and a host with the
// shape of a host name: labels of letters, digits and hyphens, 253
// characters at most. Anything else, such as the text of a request that
// was not a proper one, is left out.
func refusedDest(host, port string) (string, string, bool) {
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", "", false
	}
	if host == "" || len(host) > 253 {
		return "", "", false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return "", "", false
			}
		}
	}
	return host, port, true
}
