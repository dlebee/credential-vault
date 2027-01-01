package bridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/dlebee/credential-vault/core/device"
	"github.com/dlebee/credential-vault/core/ports/unlockchoice"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/mcp"
	"github.com/dlebee/credential-vault/core/onepassword"
	"github.com/dlebee/credential-vault/core/ports/prompt"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/promptwords"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/protocol"
)

func (b *Bridge) run(ctx context.Context, cmd string, args json.RawMessage) (any, error) {
	// Any command may carry useMethod: the unlock method to ask for this one
	// request instead of the primary (the person picked a backup). It is
	// taken off before the command's own strict decoding.
	ctx, args, err := takeUseMethod(ctx, args)
	if err != nil {
		return nil, err
	}
	switch cmd {
	case "vault.list":
		return b.vaultList(args)
	case "setup.start":
		return b.setupStart(ctx, args)
	case "setup.methods":
		return b.setupMethods(ctx, args)
	case "setup.recovery":
		return b.setupRecovery(ctx, args)
	case "setup.finish":
		return b.setupFinish(ctx, args)
	case "vault.order":
		return b.vaultOrder(ctx, args)
	case "vault.create":
		return b.vaultCreate(ctx, args)
	case "vault.unlock":
		return b.vaultUnlock(ctx, args)
	case "vault.keepOpen":
		return b.vaultKeepOpen(ctx, args)
	case "vault.lock":
		return b.vaultLock(args)
	case "vault.destroy":
		return b.vaultDestroy(ctx, args)
	case "vault.destroyAll":
		return b.vaultDestroyAll(ctx, args)
	case "vault.recover":
		return b.vaultRecover(ctx, args)
	case "vault.newRecoveryCode":
		return b.vaultNewCode(ctx, args)
	case "unlock.settings":
		return b.unlockSettings(ctx, args)
	case "unlock.adopt":
		return b.unlockAdopt(ctx, args)
	case "unlock.add":
		return b.unlockAdd(ctx, args)
	case "unlock.remove":
		return b.unlockRemove(ctx, args)
	case "unlock.preferred":
		return b.unlockPreferred(ctx, args)
	case "unlock.rename":
		return b.unlockRename(ctx, args)
	case "setup.commit":
		if err := b.core.SetupCommit(ctx); err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, nil
	case "setup.abort":
		b.core.SetupAbort()
		return map[string]bool{"ok": true}, nil
	case "unlock.go":
		b.core.ContinueUnlockFlow()
		return map[string]bool{"ok": true}, nil
	case "securitykey.add":
		return b.securityKeyAdd(ctx, args)
	case "securitykey.go":
		b.core.ContinueUnlockFlow()
		return map[string]bool{"ok": true}, nil
	case "securitykey.cancel":
		b.core.CancelUnlockFlow()
		return map[string]bool{"ok": true}, nil
	case "unlock.cancel":
		b.core.CancelUnlockFlow()
		return map[string]bool{"ok": true}, nil
	case "unlock.primary":
		return b.unlockPrimary(ctx, args)
	case "vault.configure":
		return b.vaultConfigure(ctx, args)
	case "vault.setShells":
		return b.vaultSetShells(ctx, args)
	case "shell.open":
		return b.shellOpen(ctx, args)
	case "shell.input":
		return b.shellInput(args)
	case "shell.resize":
		return b.shellResize(args)
	case "shell.close":
		return b.shellClose(args)
	case "shell.list":
		return b.shellList(args)
	case "plugin.catalog":
		return b.pluginCatalog(args)
	case "plugin.installed":
		return b.pluginInstalled(args)
	case "plugin.plan":
		return b.pluginPlan(ctx, args)
	case "plugin.install":
		return b.pluginInstall(ctx, args)
	case "plugin.remove":
		return b.pluginRemove(ctx, args)
	case "plugin.checkUpdate":
		return b.pluginCheckUpdate(ctx, args)
	case "plugin.update":
		return b.pluginUpdate(ctx, args)
	case "plugin.updateAll":
		return b.pluginUpdateAll(ctx, args)
	case "plugin.view":
		return b.pluginView(ctx, args)
	case "plugin.event":
		return b.pluginEvent(ctx, args)
	case "rules.list":
		return b.rulesList(args)
	case "rules.block":
		return b.rulesBlock(args)
	case "rules.add":
		return b.rulesAdd(ctx, args)
	case "rules.remove":
		return b.rulesRemove(args)
	case "rules.unblock":
		return b.rulesUnblock(ctx, args)
	case "vault.processes":
		return b.vaultProcesses(args)
	case "activity.network":
		return b.activityNetwork(args)
	case "activity.audit":
		return b.activityAudit(args)
	case "activity.restartLog":
		return b.activityRestartLog(ctx, args)
	case "settings.get":
		return b.settingsGet(args)
	case "settings.general":
		return b.settingsGeneral(args)
	case "settings.buddy":
		return b.settingsBuddy(args)
	case "settings.integrations":
		return b.settingsIntegrations(args)
	case "settings.catalog":
		return b.settingsCatalog(ctx, args)
	case "state.trust":
		return b.stateTrust(ctx, args)
	case "state.refused":
		return b.stateRefused(args)
	case "mcp.state":
		return b.mcpState(args)
	case "mcp.setEnabled":
		return b.mcpSetEnabled(ctx, args)
	case "mcp.setShowVaultNames":
		return b.mcpSetShowVaultNames(args)
	case "mcp.pair":
		return b.mcpPair(ctx, args)
	case "mcp.unpair":
		return b.mcpUnpair(args)
	case "mcp.reveal":
		return b.mcpReveal(ctx, args)
	case "mcp.addClaudeCode":
		return b.mcpAddClaudeCode(ctx, args)
	case "mcp.installClaudeDesktop":
		return b.mcpInstallClaudeDesktop(ctx, args)
	case "system.fileLimit":
		return b.fileLimit()
	case "system.setFileLimit":
		return b.setFileLimit(ctx, args)
	case "loginbox.state":
		return b.loginBoxState(args)
	case "loginbox.open":
		return b.loginBoxOpen(args)
	case "loginbox.get":
		return b.loginBoxGet(args)
	case "loginbox.close":
		return b.loginBoxClose(args)
	default:
		return nil, errf("unknown command")
	}
}

func emptyArgs(args json.RawMessage) error {
	var dest struct{}
	return decodeArgs(args, &dest)
}

func (b *Bridge) vaultList(args json.RawMessage) (any, error) {
	if err := emptyArgs(args); err != nil {
		return nil, err
	}
	list, err := b.core.ListVaults()
	if err != nil {
		return nil, err
	}
	out := make([]vaultView, len(list))
	for i, v := range list {
		out[i] = vaultView{
			Name:      v.Name,
			Label:     v.Label,
			Created:   timeString(v.Created),
			MemoryMB:  v.MemoryMB,
			CPUs:      v.CPUs,
			UnlockFor: durationString(v.UnlockFor),
			State:     v.State,
			OpenUntil: timeString(v.OpenUntil),
			Shells:    v.Shells,

			PortWarnings: v.PortWarnings,
		}
	}
	if out == nil {
		out = []vaultView{}
	}
	setup, err := b.core.SetupDone()
	if err != nil {
		return nil, err
	}
	return vaultListResult{Vaults: out, Setup: setup, Uses: b.core.ToolUses()}, nil
}

// vaultOrder saves the person's order of the vaults.
func (b *Bridge) vaultOrder(ctx context.Context, args json.RawMessage) (any, error) {
	var a orderArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	for _, v := range a.Vaults {
		if err := checkVault(v); err != nil {
			return nil, err
		}
	}
	if err := b.core.SetVaultOrder(ctx, a.Vaults); err != nil {
		return nil, err
	}
	return map[string]any{}, nil
}

func (b *Bridge) setupStart(ctx context.Context, args json.RawMessage) (any, error) {
	if err := emptyArgs(args); err != nil {
		return nil, err
	}
	if err := b.core.Setup(ctx); err != nil {
		return nil, err
	}
	return map[string]any{"done": true}, nil
}

func (b *Bridge) setupMethods(ctx context.Context, args json.RawMessage) (any, error) {
	if err := emptyArgs(args); err != nil {
		return nil, err
	}
	return b.core.SetupOptions(ctx), nil
}

func (b *Bridge) setupRecovery(ctx context.Context, args json.RawMessage) (any, error) {
	if err := emptyArgs(args); err != nil {
		return nil, err
	}
	if err := b.core.SetupRecovery(ctx); err != nil {
		return nil, err
	}
	return b.core.SetupOptions(ctx), nil
}

type setupFinishArgs struct {
	Method string `json:"method"`
	Paced  bool   `json:"paced"`
	// Deferred: the wizard may still add a backup key; nothing is written
	// until setup.commit.
	Deferred bool `json:"deferred"`
}

func (b *Bridge) setupFinish(ctx context.Context, args json.RawMessage) (any, error) {
	var a setupFinishArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if !knownMethod(a.Method) {
		return nil, errf("That unlock method isn't available. Set up with one the setup page offers; add others later in Settings.")
	}
	if err := b.core.SetupFinish(deferSetup(pacing(ctx, a.Paced), a.Deferred && a.Method == vaults.MethodFIDO2), a.Method); err != nil {
		if errors.Is(err, vaults.ErrNoPendingSetup) {
			return nil, errf("The recovery code waited too long or was not made. Start setup again; it shows a new code.")
		}
		if errors.Is(err, vaults.ErrMethodNotAvailable) {
			return nil, errf("That unlock method isn't available yet in this build. Set up with one the setup page offers; add others later in Settings.")
		}
		if plain := newMethodErr(a.Method, err); plain != nil {
			return nil, plain
		}
		return nil, mapApprove(err)
	}
	return map[string]any{"done": true}, nil
}

func knownMethod(method string) bool {
	switch method {
	case vaults.MethodTouchID, vaults.MethodMacPassword, vaults.MethodFIDO2, vaults.MethodPasskey:
		return true
	}
	return false
}

// newMethodErr is the plain reason a method being set up did not answer, for
// setup and recovery; nil when err is about something else.
func newMethodErr(method string, err error) error {
	switch {
	case method == vaults.MethodMacPassword && errors.Is(err, sealer.ErrNotApproved):
		return errf("The Mac password was not entered. Try again.")
	case method == vaults.MethodFIDO2 && errors.Is(err, sealer.ErrNotApproved):
		return errf("The security key was not confirmed. Plug it in, then try again and confirm with it when asked.")
	case method == vaults.MethodFIDO2 && errors.Is(err, sealer.ErrUnknownKey):
		return errf("No security key was found. Plug it in and try again.")
	}
	return nil
}

func (b *Bridge) vaultCreate(ctx context.Context, args json.RawMessage) (any, error) {
	var a createArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Name); err != nil {
		return nil, err
	}
	if done, err := b.core.SetupDone(); err != nil {
		return nil, err
	} else if !done {
		return nil, errf("Finish setup first")
	}
	d, err := parseDuration(a.UnlockFor)
	if err != nil {
		return nil, err
	}
	created, err := b.core.CreateVault(ctx, a.Name, vaults.Options{
		MemoryMB:  a.MemoryMB,
		CPUs:      a.CPUs,
		UnlockFor: d,
		Label:     a.Label,
	})
	if err != nil {
		return nil, err
	}
	return createResult{Name: created.Name, Shown: created.Shown}, nil
}

func (b *Bridge) vaultUnlock(ctx context.Context, args json.RawMessage) (any, error) {
	var a vaultArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	d, err := parseDuration(a.Duration)
	if err != nil {
		return nil, err
	}
	// A time the page chose is in the prompt, so the person sees it.
	reason := "Unlock vault " + a.Vault
	if d > 0 {
		reason += " for " + humanFor(d)
	}
	if err := b.core.Unlock(ctx, a.Vault, reason, d); err != nil {
		return nil, mapApprove(err)
	}
	return map[string]any{"vault": a.Vault, "state": "open"}, nil
}

func (b *Bridge) vaultKeepOpen(ctx context.Context, args json.RawMessage) (any, error) {
	var a vaultArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	d, err := parseDuration(a.Duration)
	if err != nil {
		return nil, err
	}
	// No duration restarts the vault's own unlock window.
	if err := b.core.KeepOpen(ctx, a.Vault, d); err != nil {
		return nil, mapApprove(err)
	}
	return map[string]any{"vault": a.Vault}, nil
}

func (b *Bridge) vaultLock(args json.RawMessage) (any, error) {
	var a vaultArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	if err := b.core.Lock(a.Vault); err != nil {
		return nil, err
	}
	return map[string]any{"vault": a.Vault, "state": "locked"}, nil
}

func (b *Bridge) vaultDestroy(ctx context.Context, args json.RawMessage) (any, error) {
	var a vaultArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	if err := b.core.Destroy(ctx, a.Vault, "Destroy vault "+a.Vault); err != nil {
		return nil, mapApprove(err)
	}
	return map[string]any{"vault": a.Vault}, nil
}

func (b *Bridge) vaultDestroyAll(ctx context.Context, args json.RawMessage) (any, error) {
	var a noArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if done, err := b.core.SetupDone(); err == nil && !done {
		return nil, errors.New("There is nothing to destroy yet")
	}
	if err := b.core.DestroyAll(ctx, "Destroy all vaults"); err != nil {
		return nil, mapApprove(err)
	}
	return map[string]any{}, nil
}

type recoverArgs struct {
	// Method is the new unlock method; it replaces every current one.
	Method string `json:"method"`
	// Paced: the screen counts down before each touch and sends unlock.go.
	Paced bool `json:"paced"`
}

// vaultRecover sets up a new unlock method. The code is typed in a native
// prompt and never crosses the bridge.
func (b *Bridge) vaultRecover(ctx context.Context, args json.RawMessage) (any, error) {
	var a recoverArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if !knownMethod(a.Method) {
		return nil, errf("Choose an unlock method the Recovery page offers.")
	}
	n, err := b.core.Recover(pacing(ctx, a.Paced), a.Method)
	if err != nil {
		if errors.Is(err, vaults.ErrMethodNotAvailable) {
			return nil, errf("That unlock method isn't available in this build. Nothing was changed.")
		}
		if errors.Is(err, vaults.ErrMalformedCode) {
			return nil, errf("Those aren't 12 valid recovery words. Check each word and its order. Nothing was changed.")
		}
		if plain := newMethodErr(a.Method, err); plain != nil {
			return nil, plain
		}
		return nil, mapUserErr(err)
	}
	return map[string]any{"recovered": true, "vaults": n}, nil
}

func (b *Bridge) unlockSettings(ctx context.Context, args json.RawMessage) (any, error) {
	if err := emptyArgs(args); err != nil {
		return nil, err
	}
	return b.core.UnlockSettings(ctx)
}

func (b *Bridge) unlockAdopt(ctx context.Context, args json.RawMessage) (any, error) {
	if err := emptyArgs(args); err != nil {
		return nil, err
	}
	if err := b.core.AdoptUnlockRule(ctx); err != nil {
		if errors.Is(err, engine.ErrMoveDisabled) {
			return nil, errf("The move to the new unlock settings is turned off on %s.", device.This)
		}
		return nil, mapApprove(err)
	}
	return b.core.UnlockSettings(ctx)
}

type unlockAddArgs struct {
	Kind  string `json:"kind"`
	Label string `json:"label"`
	// Paced: the screen counts down before each touch and sends unlock.go.
	Paced bool `json:"paced"`
	// AfterSetup: this add is the setup wizard's backup key.
	AfterSetup bool `json:"afterSetup"`
}

// pacing marks ctx so the flow waits for the screen's go-ahead, when the
// screen asked for it (callers without a countdown are never held).
func pacing(ctx context.Context, paced bool) context.Context {
	if paced {
		return engine.WithPacing(ctx)
	}
	return ctx
}

type unlockIDArgs struct {
	ID string `json:"id"`
}

// unlockAdd, unlockStop and unlockUse are the one app flow for every unlock
// method: the kind picks the adapter in the core, never a command here.
func (b *Bridge) unlockAdd(ctx context.Context, args json.RawMessage) (any, error) {
	var a unlockAddArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if a.Kind == "" || len(a.Kind) > 32 || len(a.Label) > 64 {
		return nil, errf("Choose a method to add.")
	}
	if err := b.core.AddUnlockMethod(afterSetup(pacing(ctx, a.Paced), a.AfterSetup), a.Kind, a.Label); err != nil {
		return nil, mapMethodErr(err)
	}
	if a.AfterSetup {
		// The wizard's backup joined what setup holds in memory; there is no
		// installation on disk to describe yet.
		return map[string]bool{"ok": true}, nil
	}
	return b.core.UnlockSettings(ctx)
}

func (b *Bridge) unlockRemove(ctx context.Context, args json.RawMessage) (any, error) {
	var a unlockIDArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := b.core.RemoveUnlockMethod(ctx, a.ID); err != nil {
		return nil, mapMethodErr(err)
	}
	return b.core.UnlockSettings(ctx)
}

func (b *Bridge) unlockRename(ctx context.Context, args json.RawMessage) (any, error) {
	var a struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if len(a.Name) > 64 {
		return nil, errf("A name is up to 64 characters.")
	}
	if err := b.core.RenameUnlockMethod(ctx, a.ID, a.Name); err != nil {
		return nil, mapMethodErr(err)
	}
	return b.core.UnlockSettings(ctx)
}

func (b *Bridge) unlockPrimary(ctx context.Context, args json.RawMessage) (any, error) {
	var a unlockIDArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if a.ID != "" {
		if err := checkMethodID(a.ID); err != nil {
			return nil, err
		}
	}
	if err := b.core.SetPrimaryMethod(ctx, a.ID); err != nil {
		return nil, mapMethodErr(err)
	}
	return b.core.UnlockSettings(ctx)
}

// takeUseMethod moves an optional top-level "useMethod" from args onto ctx.
func takeUseMethod(ctx context.Context, args json.RawMessage) (context.Context, json.RawMessage, error) {
	if len(args) == 0 || !bytes.Contains(args, []byte(`"useMethod"`)) {
		return ctx, args, nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(args, &m); err != nil {
		return ctx, args, nil // not an object: the command's own decoding reports it
	}
	raw, ok := m["useMethod"]
	if !ok {
		return ctx, args, nil
	}
	var id string
	if err := json.Unmarshal(raw, &id); err != nil {
		return ctx, nil, errors.New("useMethod must be a method id")
	}
	if err := checkMethodID(id); err != nil {
		return ctx, nil, err
	}
	delete(m, "useMethod")
	rest, err := json.Marshal(m)
	if err != nil {
		return ctx, nil, err
	}
	return unlockchoice.With(ctx, id), rest, nil
}

// checkMethodID accepts the method ids the app makes and the ones set up
// elsewhere: 1 to 64 of a-z, A-Z, 0-9, '-' and '_'.
func checkMethodID(id string) error {
	if id == "" || len(id) > 64 {
		return errors.New("a method id has 1 to 64 characters")
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return errors.New("a method id has only letters, digits, '-' and '_'")
		}
	}
	return nil
}

// mapMethodErr words errors of the method flows without naming Touch ID:
// the prompt that was refused may be any method's.
func mapMethodErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, vaults.ErrMethodSecretChanged):
		return mapUserErr(err)
	case errors.Is(err, sealer.ErrNotApproved), errors.Is(err, vaults.ErrNotApproved), errors.Is(err, mcp.ErrNotApproved):
		return errf("Not approved. Nothing was changed.")
	}
	return mapUserErr(err)
}

func (b *Bridge) vaultNewCode(ctx context.Context, args json.RawMessage) (any, error) {
	var a noArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := b.core.NewRecoveryCode(ctx, "Create a new recovery code"); err != nil {
		return nil, mapUserErr(err)
	}
	return map[string]any{"shown": true}, nil
}

func (b *Bridge) vaultConfigure(ctx context.Context, args json.RawMessage) (any, error) {
	var a configureArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	opt := vaults.ConfigureOpts{}
	if a.MemoryMB != nil {
		opt.MemoryMB = a.MemoryMB
	}
	if a.CPUs != nil {
		opt.CPUs = a.CPUs
	}
	if a.UnlockFor != nil {
		d, err := parseDuration(*a.UnlockFor)
		if err != nil {
			return nil, err
		}
		if d == 0 {
			return nil, errf("invalid duration")
		}
		opt.UnlockFor = &d
	}
	opt.Label = a.Label
	if err := b.core.Configure(ctx, a.Vault, opt); err != nil {
		return nil, mapUserErr(err)
	}
	return map[string]any{}, nil
}

func (b *Bridge) pluginCatalog(args json.RawMessage) (any, error) {
	if err := emptyArgs(args); err != nil {
		return nil, err
	}
	list := b.catalog.List()
	if list == nil {
		list = []CatalogEntry{}
	}
	return map[string]any{"plugins": list}, nil
}

func (b *Bridge) pluginInstalled(args json.RawMessage) (any, error) {
	var a pluginVaultArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	recs, err := b.core.Installed(a.Vault)
	if err != nil {
		return nil, err
	}
	if recs == nil {
		recs = []installer.Record{}
	}
	return map[string]any{"plugins": recs}, nil
}

func (b *Bridge) pluginPlan(ctx context.Context, args json.RawMessage) (any, error) {
	var a planArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	src, err := b.planSource(ctx, a)
	if err != nil {
		return nil, err
	}
	plan, err := b.core.Plan(ctx, src, a.Vault, a.Variables)
	if err != nil {
		return nil, err
	}
	id, err := b.storePlan(plan)
	if err != nil {
		return nil, err
	}
	return planView(id, plan), nil
}

func (b *Bridge) planSource(ctx context.Context, a planArgs) (installer.Source, error) {
	if err := checkRepoPart(a.Owner, "owner", a.Folder == ""); err != nil {
		return installer.Source{}, err
	}
	if err := checkRepoPart(a.Repo, "repository", a.Folder == ""); err != nil {
		return installer.Source{}, err
	}
	if err := checkRepoPart(a.Path, "path", false); err != nil {
		return installer.Source{}, err
	}
	if err := checkRepoPart(a.Tag, "tag", false); err != nil {
		return installer.Source{}, err
	}
	src := installer.Source{
		Repo: releases.Repo{Owner: a.Owner, Name: a.Repo, Path: a.Path},
		Tag:  a.Tag,
	}
	if a.Folder != "" {
		st, err := b.settings.Get()
		if err != nil {
			return installer.Source{}, err
		}
		if !st.Catalog.DeveloperFolder {
			return installer.Source{}, errf("installing from a folder is off")
		}
		// The switch must be authenticated, not just on in the file.
		if c, ok := b.settings.(interface {
			CheckDeveloperFolder(context.Context) error
		}); ok {
			if err := c.CheckDeveloperFolder(ctx); err != nil {
				return installer.Source{}, mapUserErr(err)
			}
		}
		if err := checkFolder(a.Folder); err != nil {
			return installer.Source{}, err
		}
		src.Folder = &releases.LocalFolder{Dir: a.Folder}
		if src.Repo.Owner == "" {
			src.Repo.Owner = "local"
		}
		if src.Repo.Name == "" {
			src.Repo.Name = "folder"
		}
	}
	return src, nil
}

func planView(id string, plan installer.InstallPlan) planResult {
	return planResult{
		PlanID:      id,
		Vault:       plan.Vault,
		Developer:   plan.Developer,
		ID:          plan.ID,
		Name:        plan.Name,
		Version:     plan.Version,
		Author:      plan.Author,
		Repository:  plan.Repository,
		Path:        plan.Path,
		Tag:         plan.Tag,
		Description: plan.Description,
		License:     plan.License,
		Tools:       plan.Tools,
		Optional:    plan.Optional,
		Daemons:     plan.Daemons,
		Hosts:       plan.Hosts,
		Dynamic:     plan.Dynamic,
		Variables:   plan.Variables,
		Exports:     plan.Exports,
		Replaces:    plan.Replaces,
	}
}

func (b *Bridge) pluginInstall(ctx context.Context, args json.RawMessage) (any, error) {
	var a installArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	plan, err := b.takePlan(a.PlanID)
	if err != nil {
		return nil, err
	}
	if err := b.core.Install(ctx, plan, installer.Choices{Optional: a.Optional, Variables: a.Variables}, installReason(plan, a.Optional)); err != nil {
		return nil, mapApprove(err)
	}
	return map[string]any{"vault": plan.Vault, "plugin": plan.ID}, nil
}

func (b *Bridge) pluginRemove(ctx context.Context, args json.RawMessage) (any, error) {
	var a removeArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	if err := checkPlugin(a.Plugin); err != nil {
		return nil, err
	}
	if err := b.core.Remove(ctx, a.Vault, a.Plugin, "Remove "+a.Plugin+" from vault "+a.Vault); err != nil {
		return nil, mapApprove(err)
	}
	return map[string]any{"vault": a.Vault, "plugin": a.Plugin}, nil
}

// pluginUpdate updates an installed plugin to its newest release. An
// update that asks for anything new takes two calls: the first
// reads the release and answers with what is new, changing nothing; the
// second, with the planId of that answer, applies exactly the release that
// was shown, after an approval that says how much is new.
func (b *Bridge) pluginUpdate(ctx context.Context, args json.RawMessage) (any, error) {
	var a updateArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	if err := checkPlugin(a.Plugin); err != nil {
		return nil, err
	}
	if !b.startUpdate(a.Vault, a.Plugin) {
		return nil, errf("this plugin is already being updated")
	}
	defer b.endUpdate(a.Vault, a.Plugin)
	if a.PlanID != "" {
		return b.applyShownUpdate(ctx, a)
	}
	up, err := b.core.Update(ctx, a.Vault, a.Plugin)
	if err != nil {
		if errors.Is(err, installer.ErrCurrent) {
			return updateView(installer.Update{}), nil
		}
		return nil, err
	}
	res := updateView(up)
	switch {
	case up.Applied:
		res.Updated = true
	case !up.NeedsApproval:
	case up.Diff.Asks():
		// Nothing is asked until the person has seen what is new.
		id, err := b.storeUpdate(shownUpdate{plan: up.Plan, diff: up.Diff, res: res})
		if err != nil {
			return nil, err
		}
		res.PlanID = id
	default:
		if err := b.core.Install(ctx, up.Plan, installer.Choices{}, updateReason(a.Plugin, a.Vault, up.Diff)); err != nil {
			return nil, mapApprove(err)
		}
		res.Updated = true
	}
	return res, nil
}

// applyShownUpdate is the second call of an update that asks for
// something new. The plan is the one the first call read: a release published
// since is not installed in its place.
func (b *Bridge) applyShownUpdate(ctx context.Context, a updateArgs) (any, error) {
	up, err := b.takeUpdate(a.PlanID)
	if err != nil {
		return nil, err
	}
	if up.plan.Vault != a.Vault || up.plan.ID != a.Plugin {
		return nil, errf("unknown plan")
	}
	// What was shown is new only against the version it was compared with.
	recs, err := b.core.Installed(a.Vault)
	if err != nil {
		return nil, err
	}
	current := ""
	for _, r := range recs {
		if r.ID == a.Plugin {
			current = r.Version
		}
	}
	if current == "" || current != up.plan.Replaces {
		return nil, errf("This plugin changed since the update was shown. Check for the update again.")
	}
	reason := updateReason(a.Plugin, a.Vault, up.diff)
	if err := b.core.Install(ctx, up.plan, installer.Choices{}, reason); err != nil {
		return nil, mapApprove(err)
	}
	res := up.res
	res.Updated = true
	return res, nil
}

// updateView is the answer for up, with everything it adds. The names are
// the plugin's own words and the page shows them as a list: each is made
// safe to show first.
func updateView(up installer.Update) updateResult {
	d := up.Diff
	withKind := func(names []string) []string {
		out := make([]string, 0, len(names))
		for _, name := range names {
			item := shownText(name)
			if kind := d.ChannelKinds[name]; kind != "" {
				item += " (" + kind + ")"
			}
			out = append(out, item)
		}
		return out
	}
	sources := func(list []installer.ToolSource) []updateSource {
		out := make([]updateSource, 0, len(list))
		for _, s := range list {
			out = append(out, updateSource{Name: shownText(s.Name), Source: shownText(s.Source), URL: shownText(s.URL)})
		}
		return out
	}
	res := updateResult{
		NewHosts:       shownList(d.NewHosts),
		NewTools:       make([]string, 0, len(d.NewTools)),
		NewToolSources: sources(d.NewToolSources),
		NewDaemons:     shownList(d.NewDaemons),
		NewExports:     shownList(d.NewExports),
		NewChannels:    withKind(d.NewChannels),
		OpenedChannels: withKind(d.OpenedChannels),
		NewRuntimes:    shownList(d.NewRuntimes),
		NewAccepts:     shownList(d.NewAccepts),
		NewProvides:    shownList(d.NewProvides),
		NewSources:     sources(d.NewSources),
		Dynamic:        d.DynamicOn,
		Version:        up.Plan.Version,
	}
	for _, t := range d.NewTools {
		res.NewTools = append(res.NewTools, shownText(t.Name))
	}
	return res
}

// updateReason is the approval text of an update. It says how many
// network addresses and tools the update adds, then what else is new.
func updateReason(plugin, vault string, diff installer.UpdateDiff) string {
	hosts, tools := len(diff.NewHosts), len(diff.NewTools)
	reason := "Update " + plugin + " in vault " + vault
	var adds []string
	if hosts > 0 {
		adds = append(adds, countOf(hosts, "new address", "new addresses"))
	}
	if tools > 0 {
		adds = append(adds, countOf(tools, "new tool", "new tools"))
	}
	if len(adds) > 0 {
		reason += ": " + strings.Join(adds, ", ")
	}
	if also := diff.Also(); also != "" {
		reason += ". " + also
	}
	return reason
}

func countOf(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// installReason is the approval text of an install. The display name is
// the plugin's own words, so it is quoted and followed by the plugin id,
// and by where the plugin comes from when that is not the official
// repository. Optional tools are named only when the plan offers them.
func installReason(plan installer.InstallPlan, optional map[string]bool) string {
	name := quotable(plan.Name, 60)
	if name == "" {
		name = plan.ID
	}
	reason := "Add “" + name + "” (" + plan.ID + ") to vault " + plan.Vault
	switch {
	case plan.Developer:
		reason += " from a folder on " + device.This
	case plan.Repository != "" && plan.Repository != OfficialRepository:
		reason += " from " + quotable(plan.Repository, 100)
	}
	offered := map[string]bool{}
	for _, o := range plan.Optional {
		offered[o.Name] = true
	}
	// One approval covers the plugin and the optional tools chosen
	// with it, so the prompt names them.
	var chosen []string
	for _, name := range chosenOptional(optional) {
		if offered[name] {
			chosen = append(chosen, name)
		}
	}
	if len(chosen) > 0 {
		reason += " with " + strings.Join(chosen, " and ")
	}
	return reason
}

// quotable is s made safe to show inside quotes in an approval prompt:
// one line, nothing invisible, no mark that reads as a quotation mark and
// could close ours, and at most max characters. It is the cleaning every
// prompt uses for words the app did not write.
func quotable(s string, max int) string {
	return promptwords.Name(s, max)
}

// humanFor is a duration as an approval prompt says it: "30 minutes",
// "1 hour", "1 hour 30 minutes".
func humanFor(d time.Duration) string {
	d = d.Round(time.Second)
	var parts []string
	if h := int(d / time.Hour); h > 0 {
		parts = append(parts, countOf(h, "hour", "hours"))
	}
	if m := int(d % time.Hour / time.Minute); m > 0 {
		parts = append(parts, countOf(m, "minute", "minutes"))
	}
	if sec := int(d % time.Minute / time.Second); sec > 0 || len(parts) == 0 {
		parts = append(parts, countOf(sec, "second", "seconds"))
	}
	return strings.Join(parts, " ")
}

func (b *Bridge) pluginView(ctx context.Context, args json.RawMessage) (any, error) {
	var a viewArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	if err := checkPlugin(a.Plugin); err != nil {
		return nil, err
	}
	raw, err := b.core.PluginView(ctx, a.Vault, a.Plugin)
	if err != nil {
		return nil, err
	}
	return map[string]any{"view": json.RawMessage(raw)}, nil
}

func (b *Bridge) pluginEvent(ctx context.Context, args json.RawMessage) (any, error) {
	var a eventArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	if err := checkPlugin(a.Plugin); err != nil {
		return nil, err
	}
	if len(a.Event) == 0 {
		return nil, errf("missing event")
	}
	var ev protocol.UIParams
	if err := decodeStrict(a.Event, &ev); err != nil {
		return nil, err
	}
	if err := ev.Validate(); err != nil {
		return nil, errf("invalid plugin event")
	}
	raw, err := b.core.PluginEvent(ctx, a.Vault, a.Plugin, ev)
	if err != nil {
		return nil, err
	}
	return map[string]any{"view": json.RawMessage(raw)}, nil
}

func (b *Bridge) rulesList(args json.RawMessage) (any, error) {
	var a pluginVaultArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	list, err := b.core.Rules(a.Vault)
	if err != nil {
		return nil, err
	}
	if list == nil {
		return map[string]any{"rules": []any{}}, nil
	}
	return map[string]any{"rules": list}, nil
}

func (b *Bridge) rulesBlock(args json.RawMessage) (any, error) {
	var a hostArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	if err := checkHost(a.Host); err != nil {
		return nil, err
	}
	if err := b.core.Block(a.Vault, a.Host); err != nil {
		return nil, err
	}
	return map[string]any{"vault": a.Vault, "host": a.Host}, nil
}

// rulesAdd adds a rule the person typed. minutes 0 means until removed.
func (b *Bridge) rulesAdd(ctx context.Context, args json.RawMessage) (any, error) {
	var a struct {
		Vault   string `json:"vault"`
		Host    string `json:"host"`
		Minutes int    `json:"minutes"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	if err := checkHost(a.Host); err != nil {
		return nil, err
	}
	if a.Minutes < 0 || a.Minutes > int(rules.MaxManualTTL/time.Minute) {
		return nil, errf("minutes is out of range")
	}
	r, err := b.core.AddRule(ctx, a.Vault, rules.AddRequest{Host: a.Host, For: time.Duration(a.Minutes) * time.Minute})
	if errors.Is(err, rules.ErrBlocked) {
		return nil, errf("You blocked this host. Unblock it in the list instead.")
	}
	if errors.Is(err, rules.ErrIP) {
		return nil, errf("Use a host name. IP addresses are not allowed.")
	}
	if err != nil {
		return nil, mapApprove(err)
	}
	return map[string]any{"rule": r}, nil
}

func (b *Bridge) rulesRemove(args json.RawMessage) (any, error) {
	var a hostArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	if err := checkHost(a.Host); err != nil {
		return nil, err
	}
	if err := b.core.RemoveRule(a.Vault, a.Host); err != nil {
		return nil, err
	}
	return map[string]any{"vault": a.Vault, "host": a.Host}, nil
}

func (b *Bridge) rulesUnblock(ctx context.Context, args json.RawMessage) (any, error) {
	var a hostArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	if err := checkHost(a.Host); err != nil {
		return nil, err
	}
	if err := b.core.Unblock(ctx, a.Vault, a.Host); err != nil {
		return nil, mapApprove(err)
	}
	return map[string]any{"vault": a.Vault, "host": a.Host}, nil
}

// vaultProcesses is the vault's task manager: its services, plugin.wasm
// and daemons, with state, restarts and recent daemon logs.
func (b *Bridge) vaultProcesses(args json.RawMessage) (any, error) {
	var a struct {
		Vault string `json:"vault"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return b.core.Processes(ctx, a.Vault)
}

func (b *Bridge) activityNetwork(args json.RawMessage) (any, error) {
	var a activityArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	since, err := parseTime(a.Since)
	if err != nil {
		return nil, err
	}
	snap, err := b.core.Activity(a.Vault, since)
	if err != nil {
		return nil, err
	}
	return snap, nil
}

func (b *Bridge) activityAudit(args json.RawMessage) (any, error) {
	var a auditArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := checkVault(a.Vault); err != nil {
		return nil, err
	}
	if err := checkFilter(a.Plugin); err != nil {
		return nil, err
	}
	if err := checkFilter(a.Kind); err != nil {
		return nil, err
	}
	since, err := parseTime(a.Since)
	if err != nil {
		return nil, err
	}
	until, err := parseTime(a.Until)
	if err != nil {
		return nil, err
	}
	limit := a.Limit
	if limit == 0 {
		limit = DefaultAuditLimit
	}
	if limit < 0 || limit > MaxAuditLimit {
		return nil, errf("invalid limit")
	}
	rows, err := b.core.Audit(a.Vault, audit.Filter{
		Plugin: a.Plugin,
		Kind:   a.Kind,
		Since:  since,
		Until:  until,
	})
	if err != nil {
		return nil, err
	}
	if len(rows) > limit {
		rows = rows[:limit]
	}
	if rows == nil {
		rows = []audit.Entry{}
	}
	out := map[string]any{"entries": rows}
	// A log that takes no entries: the page says so and offers to start a
	// new one (activity.restartLog).
	if why := b.core.LogDamage(a.Vault); why != "" {
		out["damaged"] = why
	}
	return out, nil
}

// activityRestartLog sets a damaged activity log aside and starts a new
// one, after the person's approval, which the engine words and asks. An
// empty vault is the app's own log.
func (b *Bridge) activityRestartLog(ctx context.Context, args json.RawMessage) (any, error) {
	var a struct {
		Vault string `json:"vault"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if a.Vault != "" {
		if err := checkVault(a.Vault); err != nil {
			return nil, err
		}
	}
	archive, err := b.core.RestartLog(ctx, a.Vault)
	if err != nil {
		return nil, err
	}
	return map[string]any{"restarted": true, "setAside": archive}, nil
}

func (b *Bridge) settingsGet(args json.RawMessage) (any, error) {
	if err := emptyArgs(args); err != nil {
		return nil, err
	}
	return b.settings.Get()
}

func (b *Bridge) settingsGeneral(args json.RawMessage) (any, error) {
	var g GeneralSettings
	if err := decodeArgs(args, &g); err != nil {
		return nil, err
	}
	s, err := b.settings.Get()
	if err != nil {
		return nil, err
	}
	s.General = g
	if err := b.settings.Put(s); err != nil {
		return nil, err
	}
	if err := b.applyLimits(s); err != nil {
		return nil, err
	}
	b.settingsChanged(s)
	return s.General, nil
}

func (b *Bridge) settingsBuddy(args json.RawMessage) (any, error) {
	var g BuddySettings
	if err := decodeArgs(args, &g); err != nil {
		return nil, err
	}
	s, err := b.settings.Get()
	if err != nil {
		return nil, err
	}
	s.Buddy = g
	if err := b.settings.Put(s); err != nil {
		return nil, err
	}
	if err := b.applyLimits(s); err != nil {
		return nil, err
	}
	b.settingsChanged(s)
	return s.Buddy, nil
}

func (b *Bridge) settingsIntegrations(args json.RawMessage) (any, error) {
	var g IntegrationSettings
	if err := decodeArgs(args, &g); err != nil {
		return nil, err
	}
	if g.OnePassword.On && !onepassword.Supported {
		return nil, errf("the 1Password integration is only on macOS for now")
	}
	s, err := b.settings.Get()
	if err != nil {
		return nil, err
	}
	s.Integrations = g
	if err := b.settings.Put(s); err != nil {
		return nil, err
	}
	b.settingsChanged(s)
	return s.Integrations, nil
}

// settingsChanged tells every window the saved settings: the buddy is a
// window of its own and does not see what the main one saved.
func (b *Bridge) settingsChanged(s Settings) {
	b.send(Event{Event: "settings.changed", Data: s})
}

func (b *Bridge) applyLimits(s Settings) error {
	return b.core.SetUnlockLimits(parseMaxUnlock(s.General.MaxUnlock), parseRemindBefore(s.Buddy.RemindBefore))
}

func (b *Bridge) mcpState(args json.RawMessage) (any, error) {
	if err := emptyArgs(args); err != nil {
		return nil, err
	}
	if b.pairs == nil {
		return nil, errf("MCP is not available")
	}
	list, err := b.pairs.List()
	if err != nil {
		return nil, err
	}
	apps := make([]mcpApp, 0, len(list))
	for _, p := range list {
		last := ""
		if !p.LastUsed.IsZero() {
			last = p.LastUsed.UTC().Format(time.RFC3339)
		}
		app := mcpApp{
			Name:     p.Name,
			Created:  p.PairedAt.UTC().Format(time.RFC3339),
			LastUsed: last,
			Client:   p.LastClientInfo,
			Desktop:  p.Name == mcp.DesktopPairName,
		}
		if b.claudeCmd != nil && p.TokenFile != "" {
			app.Command = b.claudeCmd(p.TokenFile)
		}
		if b.claude != nil && p.TokenFile != "" {
			app.ClaudeCode = b.claude.Installed(p.TokenFile)
		}
		apps = append(apps, app)
	}
	return mcpStateResult{
		ClaudeDesktop:     b.desktop != nil && b.desktop.Installed(),
		CanInstallDesktop: b.desktop != nil,
		Enabled:           b.pairs.Enabled(),
		ShowVaultNames:    b.pairs.ShowVaultNames(),
		Apps:              apps,
	}, nil
}

func (b *Bridge) mcpSetEnabled(ctx context.Context, args json.RawMessage) (any, error) {
	var a mcpEnabledArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if b.pairs == nil {
		return nil, errf("MCP is not available")
	}
	if err := b.pairs.SetEnabled(ctx, a.Enabled); err != nil {
		return nil, mapUserErr(err)
	}
	return map[string]any{}, nil
}

func (b *Bridge) mcpSetShowVaultNames(args json.RawMessage) (any, error) {
	var a mcpShowArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if b.pairs == nil {
		return nil, errf("MCP is not available")
	}
	if err := b.pairs.SetShowVaultNames(a.Show); err != nil {
		return nil, err
	}
	return map[string]any{}, nil
}

func (b *Bridge) mcpPair(ctx context.Context, args json.RawMessage) (any, error) {
	var a mcpPairArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if b.pairs == nil {
		return nil, errf("MCP is not available")
	}
	if b.prompt == nil {
		return nil, errf("MCP is not available")
	}
	got, err := b.pairs.Pair(ctx, a.Name)
	if err != nil {
		return nil, mapUserErr(err)
	}
	code := []byte(got.Code)
	got.Code = ""
	defer wipeBytes(code)
	if err := b.prompt.ShowPairingCode(ctx, got.Pair.Name, code); err != nil {
		_ = b.pairs.Unpair(got.Pair.ID)
		if errors.Is(err, prompt.ErrCancelled) {
			return nil, errf("Pairing was cancelled")
		}
		return nil, err
	}
	return map[string]any{"shown": true}, nil
}

// mcpReveal returns a pairing's code after Touch ID, for the MCP tab to
// show on that app's row. Unlike the recovery code, a pairing code may
// reach the app's own page: it can only ask to unlock, and every unlock
// still needs Touch ID naming the app.
func (b *Bridge) mcpReveal(ctx context.Context, args json.RawMessage) (any, error) {
	var a mcpPairArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if b.pairs == nil {
		return nil, errf("MCP is not available")
	}
	pair, code, err := b.pairs.Reveal(ctx, a.Name)
	if err != nil {
		return nil, mapUserErr(err)
	}
	return map[string]any{"name": pair.Name, "code": code}, nil
}

// mcpAddClaudeCode adds one pairing to Claude Code. Claude Code runs the
// helper with the pairing's code file; the code is not shown or copied.
func (b *Bridge) mcpAddClaudeCode(ctx context.Context, args json.RawMessage) (any, error) {
	var a mcpPairArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if b.pairs == nil {
		return nil, errf("MCP is not available")
	}
	if b.claude == nil {
		return nil, errf("Adding to Claude Code is not available here")
	}
	pair, err := b.pairs.Find(a.Name)
	if err != nil {
		return nil, mapUserErr(err)
	}
	if err := b.claude.Add(ctx, pair.TokenFile); err != nil {
		return nil, err
	}
	return map[string]any{"added": pair.Name}, nil
}

// mcpInstallClaudeDesktop makes sure the Claude Desktop pairing exists
// (Touch ID when it has to be made), then hands the extension to Claude
// Desktop, which asks the person to install it.
func (b *Bridge) mcpInstallClaudeDesktop(ctx context.Context, args json.RawMessage) (any, error) {
	if err := emptyArgs(args); err != nil {
		return nil, err
	}
	if b.pairs == nil {
		return nil, errf("MCP is not available")
	}
	if b.desktop == nil {
		return nil, errf("Installing the Claude Desktop extension is not available here")
	}
	pair, err := b.pairs.EnsureDesktop(ctx)
	if err != nil {
		return nil, mapUserErr(err)
	}
	if err := b.desktop.Install(ctx); err != nil {
		return nil, err
	}
	return map[string]any{"pair": pair.Name, "opened": true}, nil
}

func (b *Bridge) mcpUnpair(args json.RawMessage) (any, error) {
	var a mcpPairArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if b.pairs == nil {
		return nil, errf("MCP is not available")
	}
	if err := b.pairs.UnpairName(a.Name); err != nil {
		return nil, err
	}
	return map[string]any{}, nil
}

func (b *Bridge) settingsCatalog(ctx context.Context, args json.RawMessage) (any, error) {
	var g CatalogSettings
	if err := decodeArgs(args, &g); err != nil {
		return nil, err
	}
	s, err := b.settings.Get()
	if err != nil {
		return nil, err
	}
	if g.DeveloperFolder && !s.Catalog.DeveloperFolder {
		if err := b.core.Approve(ctx, "", "Turn on installing plugins from a development folder"); err != nil {
			return nil, mapApprove(err)
		}
	}
	s.Catalog = g
	if err := b.settings.Put(s); err != nil {
		return nil, err
	}
	return s.Catalog, nil
}

// stateTruster is the engine's way out after a refused file: trust the
// plugin, rule and settings files as they are now, after Touch ID.
type stateTruster interface {
	TrustState(ctx context.Context) ([]string, error)
}

func (b *Bridge) stateTrust(ctx context.Context, args json.RawMessage) (any, error) {
	var a struct{}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	t, ok := b.core.(stateTruster)
	if !ok {
		return nil, errf("trusting files is not available")
	}
	files, err := t.TrustState(ctx)
	if err != nil {
		return nil, mapApprove(err)
	}
	if files == nil {
		files = []string{}
	}
	return map[string]any{"files": len(files), "list": files}, nil
}

// stateRefuser lists the files refused since the app started.
type stateRefuser interface {
	RefusedFiles() []string
}

func (b *Bridge) stateRefused(args json.RawMessage) (any, error) {
	if err := emptyArgs(args); err != nil {
		return nil, err
	}
	files := []string{}
	if r, ok := b.core.(stateRefuser); ok {
		files = append(files, r.RefusedFiles()...)
	}
	return map[string]any{"files": files}, nil
}

func mapApprove(err error) error {
	return mapUserErr(err)
}

func mapUserErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sealer.ErrNoBiometry) || errors.Is(err, sealer.ErrEnclave) {
		return err // userError words these; never relabel them "not approved"
	}
	if errors.Is(err, sealer.ErrNoPassword) {
		return errf("This Mac has no login password. Set one in System Settings to use the Mac password.")
	}
	if errors.Is(err, vaults.ErrMethodSecretChanged) {
		return errf("A method answered, but its secret is not the one saved, so it can't open your vaults. Use another method or your recovery code.")
	}
	if errors.Is(err, sealer.ErrKeyInvalidated) {
		return errf("Your fingerprints changed, so Touch ID can no longer open your vaults. Use Recover vaults with your recovery code (Settings, Recovery).")
	}
	if errors.Is(err, vaults.ErrPreferredKey) {
		return errf("Set another key as preferred first.")
	}
	if errors.Is(err, vaults.ErrDefaultMethod) {
		return errf("Make another method the default first.")
	}
	if errors.Is(err, vaults.ErrLastKeyDefault) {
		return errf("Add another unlock method and make it the default first.")
	}
	if errors.Is(err, vaults.ErrWrongCode) {
		return errf("That recovery code does not match %s.", device.This)
	}
	if errors.Is(err, vaults.ErrNotApproved) || errors.Is(err, mcp.ErrNotApproved) {
		return errf("Not approved. Nothing was changed.")
	}
	msg := err.Error()
	if strings.Contains(msg, "not approved") || strings.Contains(msg, "cancelled") {
		return errf("Not approved. Nothing was changed.")
	}
	return err
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// MinFileLimit and MaxFileLimit bound the soft limit the app may set.
const (
	MinFileLimit = 1024
	MaxFileLimit = 65536
)

func (b *Bridge) fileLimit() (any, error) {
	if b.limits == nil {
		return nil, errf("the open-file limit cannot be changed here")
	}
	return b.limits.State()
}

// setFileLimit raises macOS's open-file limit until restart or always, or
// puts it back (mode off). macOS asks for an administrator password.
func (b *Bridge) setFileLimit(ctx context.Context, args json.RawMessage) (any, error) {
	var a struct {
		Mode  string `json:"mode"`
		Value int    `json:"value"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if b.limits == nil {
		return nil, errf("the open-file limit cannot be changed here")
	}
	var err error
	switch a.Mode {
	case "off":
		err = b.limits.Restore(ctx)
	case "session", "always":
		if a.Value < MinFileLimit || a.Value > MaxFileLimit {
			return nil, errf("value must be between %d and %d", MinFileLimit, MaxFileLimit)
		}
		err = b.limits.Set(ctx, a.Value, a.Mode == "always")
	default:
		return nil, errf("mode must be session, always or off")
	}
	if err != nil {
		return nil, err
	}
	return b.limits.State()
}

// chosenOptional lists the optional tools ticked for an install, sorted.
func chosenOptional(m map[string]bool) []string {
	var out []string
	for name, on := range m {
		if on {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func afterSetup(ctx context.Context, on bool) context.Context {
	if on {
		return vaults.WithAfterSetup(ctx)
	}
	return ctx
}

func deferSetup(ctx context.Context, on bool) context.Context {
	if on {
		return vaults.WithDeferredSetup(ctx)
	}
	return ctx
}

type securityKeyAddArgs struct {
	Label string `json:"label"`
	// Paced: the screen counts down before each confirmation and sends
	// securitykey.go.
	Paced bool `json:"paced"`
}

// securityKeyAdd is the add-a-security-key flow, apart from setup.
func (b *Bridge) securityKeyAdd(ctx context.Context, args json.RawMessage) (any, error) {
	var a securityKeyAddArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if len(a.Label) > 64 {
		return nil, errf("A name is up to 64 characters.")
	}
	if err := b.core.AddSecurityKey(pacing(ctx, a.Paced), a.Label); err != nil {
		return nil, mapMethodErr(err)
	}
	return b.core.UnlockSettings(ctx)
}

func (b *Bridge) unlockPreferred(ctx context.Context, args json.RawMessage) (any, error) {
	var a unlockIDArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if err := b.core.SetPreferredKey(ctx, a.ID); err != nil {
		return nil, mapMethodErr(err)
	}
	return b.core.UnlockSettings(ctx)
}
