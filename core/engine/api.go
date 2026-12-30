package engine

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/egress"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/spec/components"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// PluginView returns the plugin's validated component tree.
// An invalid tree becomes an error view and is never passed through.
func (e *Engine) PluginView(ctx context.Context, vault, plugin string) (json.RawMessage, error) {
	if e == nil {
		return nil, errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	run := e.waitPlugin(ctx, vault, plugin)
	if run == nil || run.wasm == nil {
		if msg := e.startError(vault, plugin); statemac.IsRefusedText(msg) {
			return errorView("plugin is not running: " + msg), nil
		}
		return errorView("plugin is not running"), nil
	}
	params, err := json.Marshal(protocol.UIParams{Kind: protocol.UIOpen})
	if err != nil {
		return errorView(err.Error()), nil
	}
	raw, err := e.callPlugin(ctx, vault, plugin, run, protocol.MethodUI, params)
	if err != nil {
		return errorView(err.Error()), nil
	}
	if err := components.Validate(raw); err != nil {
		return errorView(err.Error()), nil
	}
	return raw, nil
}

// PluginEvent passes a click, submit, or select to plugin.wasm ui.
func (e *Engine) PluginEvent(ctx context.Context, vault, plugin string, ev protocol.UIParams) (json.RawMessage, error) {
	if e == nil {
		return nil, errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ev.Validate(); err != nil {
		return errorView(err.Error()), nil
	}
	run := e.plugin(vault, plugin)
	if run == nil || run.wasm == nil {
		return errorView("plugin is not running"), nil
	}
	params, err := json.Marshal(ev)
	if err != nil {
		return errorView(err.Error()), nil
	}
	raw, err := e.callPlugin(context.WithValue(ctx, typedKey{}, ev), vault, plugin, run, protocol.MethodUI, params)
	if err != nil {
		return errorView(err.Error()), nil
	}
	if err := components.Validate(raw); err != nil {
		return errorView(err.Error()), nil
	}
	// No view event here: reading a view changes nothing, and the event
	// made every open page read the view again, in a loop.
	return raw, nil
}

// waitPlugin returns the running plugin. While an open vault is still
// starting an installed plugin, it waits (up to 30 seconds) instead of
// answering "not running", so the page goes straight from loading to the
// plugin's screen.
func (e *Engine) waitPlugin(ctx context.Context, vault, plugin string) *pluginRun {
	deadline := time.Now().Add(30 * time.Second)
	for {
		if run := e.plugin(vault, plugin); run != nil && run.wasm != nil {
			return run
		}
		if !e.isOpen(vault) && !e.isStarting(vault) || !e.isInstalled(vault, plugin) || time.Now().After(deadline) {
			return nil
		}
		// A plugin that was refused, or failed to start, is not coming.
		if !e.isStarting(vault) && !e.pluginStarting(vault, plugin) && e.startError(vault, plugin) != "" {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// startError is the last start error of a plugin of an open vault, or "".
func (e *Engine) startError(vault, plugin string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if sess := e.open[vault]; sess != nil {
		return sess.startErrs[plugin]
	}
	return ""
}

// pluginStarting reports whether the plugin is being started now.
func (e *Engine) pluginStarting(vault, plugin string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if sess := e.open[vault]; sess != nil {
		return sess.starting[plugin]
	}
	return false
}

func (e *Engine) isStarting(vault string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.starting[vault] != nil
}

func (e *Engine) isInstalled(vault, plugin string) bool {
	recs, err := e.installer.Installed(vault)
	if err != nil {
		return false
	}
	for _, r := range recs {
		if r.ID == plugin {
			return true
		}
	}
	return false
}

// errNotApproved is what Approve returns when the person said no.
var errNotApproved = errors.New("engine: not approved")

// Approve asks Touch ID for an action that is not a vault unlock, such as
// turning on the development folder. vault may be empty. reason is the
// sentence shown, so it must be the app's own words: never text from a
// page, a plugin or another program. A sentence for a vault that does not
// name the vault gets its name put in front.
func (e *Engine) Approve(ctx context.Context, vault, reason string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if vault != "" && !namesVault(reason, vault) {
		reason = "Vault " + vault + ": " + reason
	}
	req := biometric.Request{Vault: vault, Reason: reason}
	if err := req.Validate(); err != nil {
		return err
	}
	res, err := e.approver.Approve(ctx, req)
	if err != nil {
		return err
	}
	if res != biometric.Approved {
		return errNotApproved
	}
	return nil
}

// namesVault reports whether reason says "vault <name>" (or "Vault
// <name>") with exactly this vault's name: "vault prod2" does not name
// vault "prod".
func namesVault(reason, vault string) bool {
	for _, want := range []string{"vault " + vault, "Vault " + vault} {
		for from := 0; from < len(reason); {
			i := strings.Index(reason[from:], want)
			if i < 0 {
				break
			}
			start := from + i
			end := start + len(want)
			before := start == 0 || !nameByte(reason[start-1])
			after := end == len(reason) || !nameByte(reason[end])
			if before && after {
				return true
			}
			from = start + 1
		}
	}
	return false
}

// nameByte reports whether c can be part of a word or a vault name.
func nameByte(c byte) bool {
	return c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

// Rules lists the vault's network rules.
func (e *Engine) Rules(vault string) ([]rules.Rule, error) {
	if e == nil {
		return nil, errors.New("engine: nil engine")
	}
	return e.rules.List(vault)
}

// Block refuses a rule and rechecks live tunnels.
func (e *Engine) Block(vault, host string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if err := e.rules.Block(vault, host); err != nil {
		return err
	}
	e.bump(vault)
	return e.egress.Recheck(vault)
}

// Unblock clears a block after Touch ID and rechecks live tunnels.
func (e *Engine) Unblock(ctx context.Context, vault, host string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if err := e.rules.Unblock(ctx, vault, host); err != nil {
		return err
	}
	e.bump(vault)
	return e.egress.Recheck(vault)
}

// AddRule adds a rule no plugin owns, after an approval, and watches for
// its end.
func (e *Engine) AddRule(ctx context.Context, vault string, req rules.AddRequest) (rules.Rule, error) {
	if e == nil {
		return rules.Rule{}, errors.New("engine: nil engine")
	}
	r, err := e.rules.Add(ctx, vault, req)
	if err != nil {
		return rules.Rule{}, err
	}
	e.bump(vault)
	e.expireRules(vault)
	e.emit(Event{Kind: EventRules, Vault: vault})
	return r, nil
}

// RemoveRule removes a rule the person added and closes its connections.
func (e *Engine) RemoveRule(vault, host string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if err := e.rules.Remove(vault, host); err != nil {
		return err
	}
	e.bump(vault)
	return e.egress.Recheck(vault)
}

// RemoveAskedRule is RemoveRule for a paired app: only a rule that app
// asked for. who is the app's pairing id; for a rule recorded before ids
// were kept it may be the app's name (see rules.Store.RemoveAsked).
func (e *Engine) RemoveAskedRule(vault, host, who string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if err := e.rules.RemoveAsked(vault, host, who); err != nil {
		return err
	}
	e.bump(vault)
	e.emit(Event{Kind: EventRules, Vault: vault})
	return e.egress.Recheck(vault)
}

// ruleCheckEvery is the longest wait between looks at an open vault's
// rules that end. Timers stand still while the Mac sleeps, so waiting for
// the exact end alone could leave a connection open past it.
const ruleCheckEvery = 30 * time.Second

// expireRules drops rules whose time is up, closes their connections and,
// while the vault is open, looks again when the next one ends. New
// connections are refused at the exact end without it.
func (e *Engine) expireRules(vault string) {
	ended, next, err := e.rules.Expire(vault)
	if err != nil {
		e.appendLog(LogLine{Vault: vault, Level: "error", Message: "network rules: " + err.Error()})
	}
	if len(ended) > 0 {
		e.bump(vault)
		e.emit(Event{Kind: EventRules, Vault: vault})
	}
	_ = e.egress.Recheck(vault)
	e.mu.Lock()
	defer e.mu.Unlock()
	if t := e.ruleTimers[vault]; t != nil {
		t.Stop()
		delete(e.ruleTimers, vault)
	}
	if e.closed || next.IsZero() {
		return
	}
	wait := min(max(next.Sub(e.clock.Now()), 0), ruleCheckEvery)
	e.ruleTimers[vault] = e.clock.AfterFunc(wait, func() {
		if e.vaultOpen(vault) {
			e.expireRules(vault)
		}
	})
}

// SetVariable changes a plugin variable and rechecks live tunnels.
func (e *Engine) SetVariable(ctx context.Context, vault, plugin, name string, values []string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if err := e.rules.SetVariable(ctx, vault, plugin, name, values); err != nil {
		return err
	}
	e.bump(vault)
	return e.egress.Recheck(vault)
}

// Activity returns the egress snapshot for a vault.
func (e *Engine) Activity(vault string, since time.Time) (egress.Snapshot, error) {
	if e == nil {
		return egress.Snapshot{}, errors.New("engine: nil engine")
	}
	return e.egress.Snapshot(vault, since)
}

// Audit queries the vault audit log.
func (e *Engine) Audit(vault string, filter audit.Filter) ([]audit.Entry, error) {
	if e == nil {
		return nil, errors.New("engine: nil engine")
	}
	log, err := e.logFor(vault)
	if err != nil {
		return nil, err
	}
	return log.Query(filter, 0)
}

// AuditTail returns the newest entries of vault's audit log, newest first,
// at most limit of them. It reads only the newest part of the log, so its
// cost does not grow with the log's age: it is what a paired app's
// activity question is answered from.
func (e *Engine) AuditTail(vault string, limit int) ([]audit.Entry, error) {
	if e == nil {
		return nil, errors.New("engine: nil engine")
	}
	log, err := e.logFor(vault)
	if err != nil {
		return nil, err
	}
	return log.Tail(limit)
}

// installLogName is the name of the installation's own activity log.
const installLogName = "_install"

// LogDamage says why vault's activity log (the installation's own when
// vault is "") takes no entries, or "" when it does. A damaged log is put
// right with RestartLog.
func (e *Engine) LogDamage(vault string) string {
	if e == nil {
		return ""
	}
	if vault == "" {
		vault = installLogName
	}
	log, err := e.logFor(vault)
	if err != nil {
		return ""
	}
	if err := log.Healthy(); err != nil && errors.Is(err, audit.ErrDamaged) {
		return err.Error()
	}
	return ""
}

// restartLogText is the approval sentence of RestartLog.
func restartLogText(vault string) string {
	which := "the activity log of vault " + vault
	if vault == "" {
		which = "Credential Vault's own activity log"
	}
	return "Set aside " + which + " and start a new one? The old one was changed outside the app or is damaged."
}

// RestartLog is the way out for an activity log that takes no entries:
// after the person's approval, the log's files are moved into a folder
// beside it (nothing is deleted) and a new log is started, whose first
// entry says so. vault "" is the installation's own log. It returns the
// folder the old files are in. A log with nothing wrong is left alone
// (audit.ErrNotDamaged) and nothing is asked.
func (e *Engine) RestartLog(ctx context.Context, vault string) (string, error) {
	if e == nil {
		return "", errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	name := vault
	if name == "" {
		name = installLogName
	} else if _, err := e.vaultInfo(vault); err != nil {
		return "", err
	}
	log, err := e.logFor(name)
	if err != nil {
		return "", err
	}
	if log.Healthy() == nil {
		// Damage the app has not met yet is found by a full read.
		if _, err := log.Inspect(); err == nil {
			return "", audit.ErrNotDamaged
		}
	}
	res, err := e.approver.Approve(ctx, biometric.Request{Vault: vault, Reason: restartLogText(vault)})
	switch {
	case err == nil && res == biometric.Approved:
	case err != nil && vault == "" && errors.Is(err, audit.ErrDamaged):
		// The approval was given: what failed is writing it down, in the
		// very log that is being set aside.
	case err != nil:
		return "", err
	default:
		return "", errors.New("engine: not approved")
	}
	archive, err := log.StartOver()
	if err != nil {
		return "", err
	}
	e.appendLog(LogLine{Vault: vault, Level: "warn", Message: "the activity log was set aside and a new one started; the old files are in " + archive})
	return archive, nil
}

// AuditNote appends an entry to vault's audit log, or to the
// installation's log when vault is "".
func (e *Engine) AuditNote(vault, kind string, fields map[string]string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	return e.vaults.Audit(vault, kind, fields)
}

func (e *Engine) plugin(vault, plugin string) *pluginRun {
	e.mu.Lock()
	defer e.mu.Unlock()
	sess := e.open[vault]
	if sess == nil {
		return nil
	}
	return sess.plugins[plugin]
}

func errorView(text string) json.RawMessage {
	if text == "" {
		text = "plugin view failed"
	}
	raw, err := json.Marshal(map[string]any{
		"status": map[string]any{"level": "error", "text": text},
	})
	if err != nil {
		return json.RawMessage(`{"status":{"level":"error","text":"plugin view failed"}}`)
	}
	return raw
}
