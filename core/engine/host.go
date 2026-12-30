package engine

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/exports"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/prompt"
	"github.com/dlebee/credential-vault/core/ports/secretbridge"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
	"github.com/dlebee/credential-vault/spec/wire"
)

// hostHandler answers what plugin.wasm asks of the app. While it answers,
// the plugin's own time limit stands still, and whatever it waits on ends
// when the vault locks.
func (e *Engine) hostHandler(vault, plugin string, m *manifest.Manifest, run *pluginRun) func(context.Context, json.RawMessage) (json.RawMessage, error) {
	return func(ctx context.Context, req json.RawMessage) (json.RawMessage, error) {
		defer waitOnApp(ctx)()
		ctx, done := run.askContext(ctx)
		defer done()
		msg, err := protocol.Decode(req)
		if err != nil {
			return nil, err
		}
		switch msg.Kind() {
		case protocol.KindNotification:
			note, err := msg.Notification()
			if err != nil {
				return nil, err
			}
			return nil, e.handleNote(vault, plugin, run, note)
		case protocol.KindRequest:
			got, err := msg.Request()
			if err != nil {
				return nil, err
			}
			return e.handleReq(ctx, vault, plugin, m, run, got)
		default:
			return nil, errors.New("engine: host message is not a request or notification")
		}
	}
}

func (e *Engine) handleNote(vault, plugin string, run *pluginRun, note protocol.Notification) error {
	switch note.Method {
	case protocol.MethodAudit:
		params, err := note.DecodeAudit()
		if err != nil {
			return err
		}
		log, err := e.logFor(vault)
		if err != nil {
			return err
		}
		ok, dropped := run.eventGate.take(time.Now())
		if dropped > 0 {
			_, _ = log.Append(audit.Entry{Vault: vault, Plugin: plugin, Kind: pluginEventKind + "dropped",
				Fields: map[string]string{"count": strconv.Itoa(dropped)}})
		}
		if !ok {
			return nil
		}
		_, err = log.Append(audit.Entry{
			Vault:  vault,
			Plugin: plugin,
			Kind:   pluginEventKind + eventName(params.Event),
			Fields: eventFields(params.Event, params.Fields),
		})
		return err
	case protocol.MethodLog:
		params, err := note.DecodeLog()
		if err != nil {
			return err
		}
		e.appendLog(LogLine{Vault: vault, Plugin: plugin, Level: string(params.Level), Message: params.Message})
		return nil
	default:
		return fmt.Errorf("engine: unknown notification %s", note.Method)
	}
}

func (e *Engine) handleReq(ctx context.Context, vault, plugin string, m *manifest.Manifest, run *pluginRun, req protocol.Request) (json.RawMessage, error) {
	switch req.Method {
	case protocol.MethodDaemon:
		return e.hostDaemon(ctx, vault, plugin, req)
	case protocol.MethodExport:
		return e.hostExport(vault, plugin, m, run, req)
	case protocol.MethodGitConfig:
		if !e.officialRun(run) {
			return marshalResp(req.ID, nil, protocol.CodeMethodNotFound, "method not found")
		}
		return e.hostGitConfig(vault, plugin, m, run, req)
	case protocol.MethodAskHost:
		return e.hostAsk(ctx, vault, plugin, req)
	case "askHosts":
		return e.hostAskMany(ctx, vault, plugin, req)
	case "dropHosts":
		return e.hostDropHosts(vault, plugin, req)
	case protocol.MethodAddTool:
		return e.hostAddTool(ctx, vault, plugin, m, req)
	case protocol.MethodRemoveTool:
		return e.hostRemoveTool(ctx, vault, plugin, m, req)
	case protocol.MethodStore:
		return e.hostStore(vault, plugin, req)
	case "askSecret":
		return e.hostSecret(ctx, vault, plugin, m, run, req)
	case "macHookup":
		if !e.officialRun(run) {
			return marshalResp(req.ID, nil, protocol.CodeMethodNotFound, "this plugin has no Mac hookup")
		}
		return e.hostMacHookup(ctx, vault, plugin, m, req)
	case "kevasoAdmin":
		if plugin != kevasoPlugin || !e.officialRun(run) {
			return marshalResp(req.ID, nil, protocol.CodeMethodNotFound, "method not found")
		}
		return e.hostKevasoAdmin(ctx, vault, run, req)
	case "kevasoSSH":
		if plugin != kevasoAdminPlugin || !e.officialRun(run) {
			return marshalResp(req.ID, nil, protocol.CodeMethodNotFound, "method not found")
		}
		return e.hostKevasoSSH(ctx, vault, run, req)
	case "loginBox":
		// Whether the throwaway login box is installed, so a plugin shows
		// its "Create one in a throwaway browser" button only when it works.
		return marshalResp(req.ID, map[string]bool{"available": e.box != nil && e.box.Available()}, 0, "")
	default:
		return marshalResp(req.ID, nil, protocol.CodeMethodNotFound, "method not found")
	}
}

// pluginEventKind starts the kind of every audit entry a plugin writes.
// The app writes none under it, so a plugin cannot write an entry that
// reads as the app's own (plugin.install, plugin.remove, ...).
const pluginEventKind = "plugin.event."

const (
	// eventNameMax is the longest name kept from a plugin's event.
	eventNameMax = 48
	// eventFieldsMax is the most bytes of fields, names and values, one
	// plugin entry keeps.
	eventFieldsMax = 4 << 10
)

// eventName turns a plugin's event text ("signed in", "removed clusters")
// into the last part of an audit kind: lower-case letters, digits and
// dashes, at most eventNameMax bytes. "dropped" is the app's own word here.
func eventName(event string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(event) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
		default:
			dash = true
		}
		if b.Len() >= eventNameMax {
			break
		}
	}
	name := b.String()
	if len(name) > eventNameMax {
		name = name[:eventNameMax]
	}
	if name == "" || name == "dropped" {
		return "note"
	}
	return name
}

// eventFields is what a plugin's entry keeps: its fields, by name, until
// eventFieldsMax bytes are used, and the plugin's own event text when the
// kind could not hold it as written.
func eventFields(event string, fields map[string]string) map[string]string {
	out := map[string]string{}
	used := 0
	if eventName(event) != event {
		if len(event) > 256 {
			event = strings.ToValidUTF8(event[:256], "")
		}
		out["event"] = event
		used = len("event") + len(event)
	}
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if _, taken := out[name]; taken {
			continue
		}
		size := len(name) + len(fields[name])
		if used+size > eventFieldsMax {
			out["cut"] = "true"
			break
		}
		out[name] = fields[name]
		used += size
	}
	return out
}

// SecretPromptLimit is how long asking for one secret may take in all: the
// prompt, and choosing it in the password manager and the approval that follow.
// A var so tests can shorten it.
var SecretPromptLimit = 10 * time.Minute

func (e *Engine) hostDaemon(ctx context.Context, vault, plugin string, req protocol.Request) (json.RawMessage, error) {
	params, err := req.DecodeDaemon()
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, err.Error())
	}
	if sshAppCall(plugin, params.Call.Method) || kevasoAppCall(plugin, params.Call.Method) {
		// Only the app says this, after the person's approval (tellSwitch,
		// kevasoLink, kevasoSSH).
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "this call is the app's")
	}
	sess := e.session(vault)
	if sess == nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, "vault is locked")
	}
	resp, err := sess.control.Call(ctx, plugin, params.Daemon, params.Call)
	if plugin == kevasoAdminPlugin && (params.Call.Method == "signOut" || params.Call.Method == "uninstall") {
		// Whatever the answer: the daemon may have done it.
		var p struct {
			Name string `json:"name"`
		}
		if params.Call.Method == "signOut" {
			_ = json.Unmarshal(params.Call.Params, &p)
		}
		e.kevasoAdminSignedOut(vault, p.Name, e.kevasoAdminTell(ctx, vault))
	}
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	if resp.Error != nil {
		out, err := protocol.NewErrorResponse(req.ID, *resp.Error)
		if err != nil {
			return nil, err
		}
		return json.Marshal(out)
	}
	out, err := protocol.NewResult(req.ID, json.RawMessage(resp.Result))
	if err != nil {
		return nil, err
	}
	return json.Marshal(out)
}

func (e *Engine) hostExport(vault, plugin string, m *manifest.Manifest, run *pluginRun, req protocol.Request) (json.RawMessage, error) {
	params, err := req.DecodeExport()
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, err.Error())
	}
	body, err := protocol.DecodeContent(params.ContentBase64)
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, err.Error())
	}
	if exportFormat(plugin) == formatGitConfig {
		// Git's config is rendered by the app from data (gitConfig). Text
		// written by plugin.wasm is never judged or moved into place. A
		// Git that still sends text predates gitConfig: say to update it.
		// Old Git shows this message as its tab's status.
		run.rawGitExport.Store(true)
		err := errors.New(gitUpdateMessage + " (git config text from a plugin is refused: the app writes Git's config from gitConfig data)")
		e.auditExportRefuse(vault, plugin, params.Name, len(body), err)
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, gitUpdateMessage)
	}
	if err := e.filterExport(vault, plugin, m, params.Name, body); err != nil {
		e.auditExportRefuse(vault, plugin, params.Name, len(body), err)
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	vaults, err := e.exportVaults()
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	// Shared merge calls plugin.wasm. That cannot run while this host call
	// is still inside plugin.wasm, so write the per-vault file now and
	// rebuild shared files after the outer call returns.
	merge := exports.MergerFunc(func(name string, files map[string][]byte) ([]byte, error) {
		return e.holdShared(plugin, name, files)
	})
	pluginMerges := hasSharedExport(m)
	if exportFormat(plugin) == formatKubeconfig {
		// The shared kubeconfig is the app's own: it is written now, and
		// plugin.wasm is not asked.
		merge, pluginMerges = e.kubeMerger(vault, plugin), false
	}
	put := func(body []byte) error { return e.exports.Put(m, vault, params.Name, body, vaults, merge) }
	if e.officialAZ(m, run) {
		err = e.azExport(vault, run, params.Name, body, put)
	} else {
		err = put(body)
	}
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	if pluginMerges {
		// The running plugin itself, not a lookup by vault: stop exports
		// after the vault has left the list of open ones.
		run.pending = append(run.pending, pendingExport{name: params.Name, body: append([]byte(nil), body...)})
	}
	return marshalResp(req.ID, map[string]any{}, 0, "")
}

func hasSharedExport(m *manifest.Manifest) bool {
	if m == nil {
		return false
	}
	for _, name := range m.Exports {
		if !strings.Contains(name, "{{vault}}") {
			return true
		}
	}
	return false
}

func (e *Engine) holdShared(plugin, name string, files map[string][]byte) ([]byte, error) {
	path := filepath.Join(e.root, "exports", plugin, name)
	if b, err := os.ReadFile(path); err == nil {
		if err := e.filterExport("", plugin, nil, name, b); err == nil {
			return b, nil
		}
	}
	// Shared merge cannot run while plugin.wasm is inside this host call.
	// Write a placeholder that already passes the format filter. The real
	// merge runs after plugin.wasm returns and is filtered again.
	if exportFormat(plugin) == formatGitConfig {
		return renderSharedGit(files)
	}
	var out []byte
	for _, body := range files {
		out = append(out, body...)
	}
	return out, nil
}

func (e *Engine) mergeExport(ctx context.Context, vault, plugin string, run *pluginRun, exp pendingExport) error {
	if run == nil || run.manifest == nil {
		return errors.New("plugin is not running")
	}
	vaults, err := e.exportVaults()
	if err != nil {
		return err
	}
	if err := e.filterExport(vault, plugin, run.manifest, exp.name, exp.body); err != nil {
		e.auditExportRefuse(vault, plugin, exp.name, len(exp.body), err)
		return err
	}
	merge := exports.MergerFunc(func(name string, files map[string][]byte) ([]byte, error) {
		out, err := e.pluginMergeLocked(ctx, run, name, files)
		if err != nil {
			return nil, err
		}
		if err := e.filterExport(vault, plugin, run.manifest, name, out); err != nil {
			e.auditExportRefuse(vault, plugin, name, len(out), err)
			return nil, err
		}
		return out, nil
	})
	return e.exports.Put(run.manifest, vault, exp.name, exp.body, vaults, merge)
}

func (e *Engine) auditExportRefuse(vault, plugin, name string, size int, cause error) {
	log, err := e.logFor(vault)
	if err != nil {
		return
	}
	reason := cause.Error()
	if len(reason) > 300 {
		reason = reason[:300]
	}
	_, _ = log.Append(audit.Entry{
		Vault:  vault,
		Plugin: plugin,
		Kind:   "export.refuse",
		Fields: map[string]string{
			"name":   name,
			"size":   fmt.Sprintf("%d", size),
			"reason": reason,
		},
	})
}

func (e *Engine) hostAddTool(ctx context.Context, vault, plugin string, m *manifest.Manifest, req protocol.Request) (json.RawMessage, error) {
	params, err := req.DecodeAddTool()
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, err.Error())
	}
	tool, ok := m.Tools[params.Tool]
	if !ok || !tool.Optional {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "tool is not an optional tool of this plugin")
	}
	reason := fmt.Sprintf("Add %s to plugin %s in vault %s.", params.Tool, plugin, vault)
	res, err := e.approver.Approve(ctx, biometric.Request{Vault: vault, Reason: reason})
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	if res != biometric.Approved {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, "not approved")
	}
	locked, err := e.installer.LockOptional(ctx, vault, plugin, params.Tool)
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	sess := e.session(vault)
	if sess == nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, "vault is locked")
	}
	if err := e.installRuntimes(ctx, vault, sess.machine, m); err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	if err := e.pushLockedTool(ctx, vault, sess.machine, plugin, m, locked); err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	// installer.AddOptional records the tool and writes the plugin.addTool
	// audit entry, so the engine does not write a second one.
	if _, err := e.installer.AddOptional(ctx, vault, plugin, params.Tool); err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	return marshalResp(req.ID, map[string]any{}, 0, "")
}

// hostRemoveTool takes one of the plugin's optional tools out of the vault
// after Touch ID, like removing a plugin. Tools are shared in a vault, so
// one another installed plugin still uses stays on disk; only this
// plugin's record of it goes.
func (e *Engine) hostRemoveTool(ctx context.Context, vault, plugin string, m *manifest.Manifest, req protocol.Request) (json.RawMessage, error) {
	params, err := req.DecodeRemoveTool()
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, err.Error())
	}
	tool, ok := m.Tools[params.Tool]
	if !ok || !tool.Optional {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "tool is not an optional tool of this plugin")
	}
	sess := e.session(vault)
	if sess == nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, "vault is locked")
	}
	reason := fmt.Sprintf("Remove %s from plugin %s in vault %s.", params.Tool, plugin, vault)
	res, err := e.approver.Approve(ctx, biometric.Request{Vault: vault, Reason: reason})
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	if res != biometric.Approved {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, "not approved")
	}
	if !e.toolUsedByOther(vault, plugin, params.Tool) {
		if err := e.agentDropTool(ctx, sess.machine, params.Tool); err != nil {
			return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
		}
	}
	// installer.RemoveOptional writes the plugin.removeTool audit entry.
	if err := e.installer.RemoveOptional(ctx, vault, plugin, params.Tool); err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	return marshalResp(req.ID, map[string]any{}, 0, "")
}

// toolUsedByOther reports whether another installed plugin in the vault
// needs a tool of this name: required, or optional and added.
func (e *Engine) toolUsedByOther(vault, plugin, tool string) bool {
	recs, err := e.installer.Installed(vault)
	if err != nil {
		return true // unsure: keep it
	}
	for _, r := range recs {
		if r.ID == plugin {
			continue
		}
		om := e.installedManifest(vault, r.ID)
		if om == nil {
			continue
		}
		t, ok := om.Tools[tool]
		if !ok {
			continue
		}
		if !t.Optional || slices.Contains(r.Optional, tool) {
			return true
		}
	}
	return false
}

func (e *Engine) agentDropTool(ctx context.Context, m vm.Machine, name string) error {
	c, err := e.dialAgent(ctx, m)
	if err != nil {
		return err
	}
	defer c.Close()
	defer bound(ctx, c, agentWork)()
	if err := writeJSONLine(c, map[string]any{"op": "drop-tool", "name": name}); err != nil {
		return err
	}
	return wire.ReadReply(c)
}

func (e *Engine) pluginMergeLocked(ctx context.Context, run *pluginRun, name string, files map[string][]byte) ([]byte, error) {
	if run == nil || run.wasm == nil {
		return nil, errors.New("plugin is not running")
	}
	if run.manifest != nil {
		// These shared files are the app's own: plugin.wasm is not asked.
		switch exportFormat(run.manifest.ID) {
		case formatGitConfig:
			return renderSharedGit(files)
		case formatKubeconfig:
			return e.renderSharedKube(run.manifest.ID, files), nil
		}
	}
	enc := map[string]string{}
	for v, b := range files {
		enc[v] = base64.StdEncoding.EncodeToString(b)
	}
	params, err := json.Marshal(protocol.MergeParams{Files: enc})
	if err != nil {
		return nil, err
	}
	raw, err := e.wasmCall(ctx, run, protocol.MethodMerge, params)
	if err != nil {
		return nil, err
	}
	var result protocol.MergeResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, err
	}
	return protocol.DecodeContent(result.ContentBase64)
}

func (e *Engine) exportVaults() ([]exports.Vault, error) {
	list, err := e.vaults.List()
	if err != nil {
		return nil, err
	}
	out := make([]exports.Vault, 0, len(list))
	for _, v := range list {
		out = append(out, exports.Vault{Name: v.Name})
	}
	return out, nil
}

func (e *Engine) hostAsk(ctx context.Context, vault, plugin string, req protocol.Request) (json.RawMessage, error) {
	params, err := req.DecodeAskHost()
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, err.Error())
	}
	daemon := e.askDaemon(vault, plugin)
	if daemon == "" {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, "plugin has no daemon")
	}
	if _, err := e.rules.Ask(ctx, vault, plugin, daemon, params.Host, params.Reason); err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	e.bump(vault)
	_ = e.egress.Recheck(vault)
	return marshalResp(req.ID, map[string]any{}, 0, "")
}

func (e *Engine) hostSecret(ctx context.Context, vault, plugin string, m *manifest.Manifest, run *pluginRun, req protocol.Request) (json.RawMessage, error) {
	// A secret is handed over only when that can be recorded.
	if err := e.logHealthy(vault); err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, logDamagedText)
	}
	var params struct {
		Daemon  string `json:"daemon"`
		Channel string `json:"channel"`
		Reason  string `json:"reason"`
		Label   string `json:"label"`
		// URL is where the person creates this secret, such as a token
		// page. The throwaway login box opens it.
		URL string `json:"url"`
		// Box skips the secure prompt: the person creates the secret in
		// the throwaway login box at URL. askSecret then answers "opened"
		// at once; the token reaches the daemon channel when it is sent,
		// and the daemon goes on from there.
		Box bool `json:"box"`
		// Want says what the plugin needs when it is more than any secret:
		// "ssh-private-key". A password manager then offers what can be one
		// first. An unknown one is the same as none.
		Want secretbridge.Kind `json:"want"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "invalid askSecret params")
	}
	if _, ok := m.Daemons[params.Daemon]; !ok {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "unknown daemon")
	}
	if _, ok := m.Daemons[params.Daemon].Channels[params.Channel]; !ok {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "unknown channel")
	}
	name := m.Name
	if name == "" {
		name = plugin
	}
	// The secure prompt, and what follows it, wait at most
	// SecretPromptLimit; the page counts down to it. Running out closes the
	// prompt like a cancel.
	askCtx, cancelAsk := context.WithTimeout(ctx, SecretPromptLimit)
	defer cancelAsk()
	if params.Box {
		if !e.offerBox(params.URL, name) {
			return marshalResp(req.ID, map[string]string{"result": "unavailable"}, 0, "")
		}
		if err := e.startBoxSecret(run.asks, vault, plugin, name, params.URL, params.Daemon, params.Channel, params.Label); err != nil {
			return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
		}
		return marshalResp(req.ID, map[string]string{"result": "opened"}, 0, "")
	}
	// The prompt names the plugin by its display name, which its author
	// chose, with its id beside it when the two differ: a plugin cannot
	// ask for a token under another plugin's name. The reason and the
	// label are the plugin's own words, and the prompt shows them as such.
	value, err := e.prompt.AskSecret(askCtx, prompt.Request{
		Vault:  vault,
		Plugin: pluginLabel(m.Name, plugin),
		Reason: params.Reason,
		Label:  params.Label,
		Choose: e.chooseLabel(),
	})
	timedOut := func() bool { return askCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil }
	choose := errors.Is(err, prompt.ErrChoose)
	if err != nil && !choose {
		if errors.Is(err, prompt.ErrCancelled) || timedOut() {
			_ = e.auditSecret(vault, plugin, params.Daemon, params.Channel, params.Label, "cancelled")
			return marshalResp(req.ID, map[string]string{"result": "cancelled"}, 0, "")
		}
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	var via string
	if choose {
		value, via, err = e.pickSecret(askCtx, vault, pluginLabel(m.Name, plugin), params.Want)
	} else {
		value, via, err = e.throughBridge(askCtx, vault, pluginLabel(m.Name, plugin), value)
	}
	if err != nil {
		if timedOut() {
			err = errSecretLimit
		}
		if errors.Is(err, errNotApproved) || errors.Is(err, prompt.ErrCancelled) {
			_ = e.auditSecretVia(vault, plugin, params.Daemon, params.Channel, params.Label, via, "cancelled")
			return marshalResp(req.ID, map[string]string{"result": "cancelled"}, 0, "")
		}
		_ = e.auditSecretVia(vault, plugin, params.Daemon, params.Channel, params.Label, via, "failed")
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	defer wipe(value)
	sess := e.session(vault)
	if sess == nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, "vault is locked")
	}
	// The prompt may have been open for minutes: the log is looked at
	// again now, so a secret is not handed over when that cannot be
	// recorded.
	if err := e.logHealthy(vault); err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, "the value was not sent: "+logDamagedText)
	}
	if err := writeSecret(ctx, sess.machine, plugin, params.Daemon, params.Channel, value); err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	e.auditDelivered(vault, plugin, params.Daemon, params.Channel, params.Label, via, "delivered")
	return marshalResp(req.ID, map[string]string{"result": "delivered"}, 0, "")
}

func (e *Engine) askDaemon(vault, plugin string) string {
	// The map of running plugins changes under e.mu (install, stop).
	run := e.plugin(vault, plugin)
	if run == nil || run.manifest == nil || len(run.manifest.Daemons) == 0 {
		return ""
	}
	first := ""
	for name := range run.manifest.Daemons {
		if first == "" || name < first {
			first = name
		}
	}
	return first
}

// auditDelivered records a secret that reached its daemon. When the entry
// cannot be written (the log failed after the last check), the app's own
// log says so: the delivery cannot be taken back.
func (e *Engine) auditDelivered(vault, plugin, daemon, channel, label, via, result string) {
	if err := e.auditSecretVia(vault, plugin, daemon, channel, label, via, result); err != nil {
		e.appendLog(LogLine{Vault: vault, Plugin: plugin, Level: "error", Message: "a secret was delivered to " + daemon + " but the activity log could not record it: " + err.Error()})
	}
}

func (e *Engine) auditSecret(vault, plugin, daemon, channel, label, result string) error {
	return e.auditSecretVia(vault, plugin, daemon, channel, label, "", result)
}

// auditSecretVia also records the password manager the secret came through.
// The item's name is not recorded: the log is readable while locked.
func (e *Engine) auditSecretVia(vault, plugin, daemon, channel, label, via, result string) error {
	fields := map[string]string{
		"daemon":  daemon,
		"channel": channel,
		"label":   label,
	}
	if via != "" {
		fields["from"] = via
	}
	log, err := e.logFor(vault)
	if err != nil {
		return err
	}
	_, err = log.Append(audit.Entry{
		Vault:  vault,
		Plugin: plugin,
		Kind:   "askSecret." + result,
		Fields: fields,
	})
	return err
}

// writeSecret sends the typed bytes to the daemon and waits until the
// daemon acknowledges. The pipe carries a 4-byte big-endian length, then
// that many secret bytes. The daemon reads exactly those bytes, writes
// "ok\n", and closes. plugin.wasm never sees the value.
func writeSecret(ctx context.Context, machine vm.Machine, plugin, daemon, channel string, value []byte) error {
	if len(value) > secretMax {
		return fmt.Errorf("secret is longer than %d bytes", secretMax)
	}
	c, err := machine.Dial(ctx, 1031)
	if err != nil {
		return err
	}
	defer c.Close()
	defer bound(ctx, c, agentQuick)()
	if err := wire.WriteOpen(c, wire.Open{Plugin: plugin, Daemon: daemon, Channel: channel}); err != nil {
		return err
	}
	if err := wire.ReadReply(c); err != nil {
		return err
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(value)))
	if _, err := c.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := c.Write(value); err != nil {
		return err
	}
	ack, err := bufio.NewReader(io.LimitReader(c, guestAckMax)).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	if stringsTrim(ack) != "ok" {
		return fmt.Errorf("daemon did not acknowledge the secret")
	}
	return nil
}

func stringsTrim(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}

func marshalResp(id protocol.ID, result any, code int, message string) (json.RawMessage, error) {
	if code != 0 {
		perr, err := protocol.NewError(code, message, nil)
		if err != nil {
			perr, _ = protocol.NewError(protocol.CodeInternalError, "internal error", nil)
		}
		resp, err := protocol.NewErrorResponse(id, perr)
		if err != nil {
			return nil, err
		}
		return json.Marshal(resp)
	}
	resp, err := protocol.NewResult(id, result)
	if err != nil {
		return nil, err
	}
	return json.Marshal(resp)
}

// hostDropHosts removes hosts the plugin itself asked for and no longer
// needs. No prompt: it only takes access away.
func (e *Engine) hostDropHosts(vault, plugin string, req protocol.Request) (json.RawMessage, error) {
	var params struct {
		Hosts []string `json:"hosts"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil || len(params.Hosts) > 1000 {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "invalid dropHosts params")
	}
	dropped, err := e.rules.DropAsked(vault, plugin, params.Hosts)
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	if len(dropped) > 0 {
		e.bump(vault)
		_ = e.egress.Recheck(vault)
	}
	if dropped == nil {
		dropped = []string{}
	}
	return marshalResp(req.ID, map[string]any{"dropped": dropped}, 0, "")
}

// hostAskMany approves several hosts with Touch ID, such as the API
// addresses of every cluster just added. A long list is asked in parts,
// each naming its own addresses. The result lists the hosts added. When a
// part is refused after earlier parts were approved, the reply is an
// error whose data is {"added": [...]}: those hosts stay allowed, and the
// plugin can keep or give them back.
func (e *Engine) hostAskMany(ctx context.Context, vault, plugin string, req protocol.Request) (json.RawMessage, error) {
	var params struct {
		Hosts  []string `json:"hosts"`
		Reason string   `json:"reason"`
		// Via names, per host, the plugin whose integration listed it.
		Via map[string]string `json:"via"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil || len(params.Hosts) == 0 || len(params.Reason) > 512 || len(params.Via) > len(params.Hosts) {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "invalid askHosts params")
	}
	daemon := e.askDaemon(vault, plugin)
	if daemon == "" {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, "plugin has no daemon")
	}
	var added []string
	var err error
	if rules.AddressPlugin(plugin) && e.officialRun(e.plugin(vault, plugin)) {
		added, err = e.rules.AskAddresses(ctx, vault, plugin, daemon, params.Hosts, params.Reason)
	} else {
		added, err = e.rules.AskMany(ctx, vault, plugin, daemon, params.Hosts, params.Reason, params.Via)
	}
	if err == nil || len(added) > 0 {
		e.bump(vault)
		_ = e.egress.Recheck(vault)
	}
	if err != nil {
		if len(added) == 0 {
			return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
		}
		msg := fmt.Sprintf("only %s allowed: %v", strings.Join(added, ", "), err)
		perr, perrErr := protocol.NewError(protocol.CodeInternalError, msg, map[string]any{"added": added})
		if perrErr != nil {
			return nil, perrErr
		}
		resp, rerr := protocol.NewErrorResponse(req.ID, perr)
		if rerr != nil {
			return nil, rerr
		}
		return json.Marshal(resp)
	}
	if added == nil {
		added = []string{}
	}
	return marshalResp(req.ID, map[string]any{"added": added}, 0, "")
}

// officialRun reports whether a running plugin may use what only the
// catalog's own plugins may: its installed record, not its manifest's
// word, says where it came from.
func (e *Engine) officialRun(run *pluginRun) bool {
	return run != nil && e.installer.Official(run.record)
}

// logDamagedText is what a plugin is told when something it asked for is
// refused because the vault's activity log takes no entries.
const logDamagedText = "this vault's activity log is damaged and takes no entries: open the vault's Activity page in Credential Vault and start a new log there"

// logHealthy reports whether vault's activity log can take entries.
func (e *Engine) logHealthy(vault string) error {
	log, err := e.logFor(vault)
	if err != nil {
		return err
	}
	return log.Healthy()
}
