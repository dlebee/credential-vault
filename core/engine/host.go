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
	"strings"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/exports"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/prompt"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
	"github.com/dlebee/credential-vault/spec/wire"
)

func (e *Engine) hostHandler(vault, plugin string, m *manifest.Manifest) func(context.Context, json.RawMessage) (json.RawMessage, error) {
	return func(ctx context.Context, req json.RawMessage) (json.RawMessage, error) {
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
			return nil, e.handleNote(vault, plugin, note)
		case protocol.KindRequest:
			got, err := msg.Request()
			if err != nil {
				return nil, err
			}
			return e.handleReq(ctx, vault, plugin, m, got)
		default:
			return nil, errors.New("engine: host message is not a request or notification")
		}
	}
}

func (e *Engine) handleNote(vault, plugin string, note protocol.Notification) error {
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
		_, err = log.Append(audit.Entry{
			Vault:  vault,
			Plugin: plugin,
			Kind:   "plugin." + params.Event,
			Fields: params.Fields,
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

func (e *Engine) handleReq(ctx context.Context, vault, plugin string, m *manifest.Manifest, req protocol.Request) (json.RawMessage, error) {
	switch req.Method {
	case protocol.MethodDaemon:
		return e.hostDaemon(ctx, vault, plugin, req)
	case protocol.MethodExport:
		return e.hostExport(vault, plugin, m, req)
	case protocol.MethodGitConfig:
		return e.hostGitConfig(vault, plugin, m, req)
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
		return e.hostSecret(ctx, vault, plugin, m, req)
	case "macHookup":
		return e.hostMacHookup(ctx, vault, plugin, m, req)
	case "loginBox":
		// Whether the throwaway login box is installed, so a plugin shows
		// its "Create one in a throwaway browser" button only when it works.
		return marshalResp(req.ID, map[string]bool{"available": e.box != nil && e.box.Available()}, 0, "")
	default:
		return marshalResp(req.ID, nil, protocol.CodeMethodNotFound, "method not found")
	}
}

// SecretPromptLimit is how long a token prompt stays open. A var so tests
// can shorten it.
var SecretPromptLimit = 5 * time.Minute

func (e *Engine) hostDaemon(ctx context.Context, vault, plugin string, req protocol.Request) (json.RawMessage, error) {
	params, err := req.DecodeDaemon()
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, err.Error())
	}
	sess := e.session(vault)
	if sess == nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, "vault is locked")
	}
	resp, err := sess.control.Call(ctx, plugin, params.Daemon, params.Call)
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

func (e *Engine) hostExport(vault, plugin string, m *manifest.Manifest, req protocol.Request) (json.RawMessage, error) {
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
		if run := e.plugin(vault, plugin); run != nil {
			run.rawGitExport.Store(true)
		}
		err := errors.New(gitUpdateMessage + " (git config text from a plugin is refused: the app writes Git's config from gitConfig data)")
		e.auditExportRefuse(vault, plugin, params.Name, len(body), err)
		e.emit(Event{Kind: EventView, Vault: vault, Plugin: plugin})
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
	if err := e.exports.Put(m, vault, params.Name, body, vaults, merge); err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	if hasSharedExport(m) {
		if run := e.plugin(vault, plugin); run != nil {
			run.pending = append(run.pending, pendingExport{name: params.Name, body: append([]byte(nil), body...)})
		}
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
	switch exportFormat(plugin) {
	case formatKubeconfig:
		return []byte("apiVersion: v1\nkind: Config\n"), nil
	case formatGitConfig:
		return renderSharedGit(files)
	}
	var out []byte
	for _, body := range files {
		out = append(out, body...)
	}
	return out, nil
}

func (e *Engine) mergeExport(vault, plugin string, run *pluginRun, exp pendingExport) error {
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
		out, err := e.pluginMergeLocked(run, name, files)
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
		return marshalResp(req.ID, nil, protocol.CodeInternalError, "Touch ID was not approved")
	}
	locked, err := e.installer.LockOptional(ctx, vault, plugin, params.Tool)
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	sess := e.session(vault)
	if sess == nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, "vault is locked")
	}
	if err := e.installRuntimes(ctx, sess.machine, m); err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	if err := e.pushLockedTool(ctx, sess.machine, plugin, m, locked); err != nil {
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
		return marshalResp(req.ID, nil, protocol.CodeInternalError, "Touch ID was not approved")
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
	if err := writeJSONLine(c, map[string]any{"op": "drop-tool", "name": name}); err != nil {
		return err
	}
	return wire.ReadReply(c)
}

func (e *Engine) pluginMergeLocked(run *pluginRun, name string, files map[string][]byte) ([]byte, error) {
	if run == nil || run.wasm == nil {
		return nil, errors.New("plugin is not running")
	}
	if run.manifest != nil && exportFormat(run.manifest.ID) == formatGitConfig {
		// Git's shared include is the app's own: plugin.wasm is not asked.
		return renderSharedGit(files)
	}
	enc := map[string]string{}
	for v, b := range files {
		enc[v] = base64.StdEncoding.EncodeToString(b)
	}
	params, err := json.Marshal(protocol.MergeParams{Files: enc})
	if err != nil {
		return nil, err
	}
	raw, err := run.wasm.Call(context.Background(), protocol.MethodMerge, params)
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

func (e *Engine) hostSecret(ctx context.Context, vault, plugin string, m *manifest.Manifest, req protocol.Request) (json.RawMessage, error) {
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
	// The secure prompt waits at most SecretPromptLimit; the page counts
	// down to it. Running out closes the prompt like a cancel.
	askCtx, cancelAsk := context.WithTimeout(ctx, SecretPromptLimit)
	if params.Box {
		cancelAsk()
		if !e.offerBox(params.URL, name) {
			return marshalResp(req.ID, map[string]string{"result": "unavailable"}, 0, "")
		}
		if err := e.startBoxSecret(vault, plugin, name, params.URL, params.Daemon, params.Channel, params.Label); err != nil {
			return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
		}
		return marshalResp(req.ID, map[string]string{"result": "opened"}, 0, "")
	}
	value, err := e.prompt.AskSecret(askCtx, prompt.Request{
		Vault:  vault,
		Plugin: name,
		Reason: params.Reason,
		Label:  params.Label,
	})
	timedOut := askCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil
	cancelAsk()
	if err != nil {
		if errors.Is(err, prompt.ErrCancelled) || timedOut {
			e.auditSecret(vault, plugin, params.Daemon, params.Channel, params.Label, "cancelled")
			return marshalResp(req.ID, map[string]string{"result": "cancelled"}, 0, "")
		}
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	defer wipe(value)
	sess := e.session(vault)
	if sess == nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, "vault is locked")
	}
	if err := writeSecret(ctx, sess.machine, plugin, params.Daemon, params.Channel, value); err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	e.auditSecret(vault, plugin, params.Daemon, params.Channel, params.Label, "delivered")
	return marshalResp(req.ID, map[string]string{"result": "delivered"}, 0, "")
}

func (e *Engine) askDaemon(vault, plugin string) string {
	sess := e.session(vault)
	if sess == nil {
		return ""
	}
	run := sess.plugins[plugin]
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

func (e *Engine) auditSecret(vault, plugin, daemon, channel, label, result string) {
	log, err := e.logFor(vault)
	if err != nil {
		return
	}
	_, _ = log.Append(audit.Entry{
		Vault:  vault,
		Plugin: plugin,
		Kind:   "askSecret." + result,
		Fields: map[string]string{
			"daemon":  daemon,
			"channel": channel,
			"label":   label,
		},
	})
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
	ack, err := bufio.NewReader(c).ReadString('\n')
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
	added, err := e.rules.AskMany(ctx, vault, plugin, daemon, params.Hosts, params.Reason, params.Via)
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
