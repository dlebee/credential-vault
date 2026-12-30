package engine

import (
	"context"
	"errors"
	"fmt"
	"github.com/dlebee/credential-vault/core/device"
	"github.com/dlebee/credential-vault/spec/vmux"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/control"
	"github.com/dlebee/credential-vault/core/egress"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/core/resolver"
	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/manifest"
)

// Vault is the UI view of one vault.
type Vault struct {
	Name      string        `json:"name"`
	Label     string        `json:"label,omitempty"`
	Created   time.Time     `json:"created"`
	MemoryMB  int           `json:"memoryMB"`
	CPUs      int           `json:"cpus"`
	UnlockFor time.Duration `json:"unlockFor"`
	State     string        `json:"state"`
	OpenUntil time.Time     `json:"openUntil,omitempty"`
	// Shells is true when interactive shells are allowed in the vault.
	Shells bool `json:"shells"`
	// PortWarnings says, one sentence each, which of the vault's local
	// ports another program held when the app started: tools that use
	// such a port are talking to that program, not to this vault. Empty
	// when every port is the app's.
	PortWarnings []string `json:"portWarnings,omitempty"`
}

// Created is the result of CreateVault. Setup shows the recovery code;
// CreateVault never does.
type Created struct {
	Name  string `json:"name"`
	Shown bool   `json:"shown"`
}

// ListVaults returns every vault.
// SetupDone reports whether the shared sign-in exists: Setup saved the
// recovery code. It is false again after DestroyAll.
func (e *Engine) SetupDone() (bool, error) {
	if e == nil {
		return false, errors.New("engine: nil engine")
	}
	_, ok, err := e.vaults.Installation()
	return ok, err
}

func (e *Engine) ListVaults() ([]Vault, error) {
	if e == nil {
		return nil, errors.New("engine: nil engine")
	}
	list, err := e.vaults.List()
	if err != nil {
		return nil, err
	}
	out := make([]Vault, len(list))
	for i, v := range list {
		out[i] = Vault{
			Name:      v.Name,
			Label:     v.Label,
			Created:   v.Created,
			MemoryMB:  v.MemoryMB,
			CPUs:      v.CPUs,
			UnlockFor: v.UnlockFor,
			State:     string(v.State),
			OpenUntil: v.OpenUntil,
			Shells:    v.Shells,

			PortWarnings: e.portWarnings(v.Name),
		}
	}
	return out, nil
}

// Setup saves the shared sign-in and recovery code. No vault is created.
// The code is shown and checked only in native sheets, then wiped.
func (e *Engine) Setup(ctx context.Context) error {
	if err := e.SetupRecovery(ctx); err != nil {
		return err
	}
	if err := e.SetupFinish(ctx, vaults.MethodTouchID); err != nil {
		e.vaults.CancelSetup()
		return err
	}
	return nil
}

// SetupRecovery is the first half of setup: the recovery code is shown and
// checked in the native sheets, and kept with a new master key in memory
// until SetupFinish. Nothing is written. It is refused when no built
// unlock method can be used on this Mac, so no code is shown for a setup
// that could not finish.
func (e *Engine) SetupRecovery(ctx context.Context) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if !e.SetupOptions(ctx).CanFinish {
		return fmt.Errorf("engine: setup: %w", sealer.ErrNoBiometry)
	}
	return e.vaults.BeginSetup(ctx, func(code string) error {
		buf := []byte(code)
		defer wipe(buf)
		return e.prompt.ShowRecoveryCode(ctx, buf)
	}, func(code string) error {
		buf := []byte(code)
		defer wipe(buf)
		return e.prompt.CheckRecoveryCode(ctx, buf)
	})
}

// SetupFinish enrols the chosen unlock method (Touch ID, the Mac password,
// a security key or a passkey, when this build has it) and writes the
// installation. When the
// chosen method cannot be used on this Mac it stops before any key is made
// or prompt shown; the code stays waiting.
func (e *Engine) SetupFinish(ctx context.Context, method string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := e.canSetUp(ctx, method); err != nil {
		return fmt.Errorf("engine: setup: %w", err)
	}
	ctx, doneFlow, err := e.beginUnlockFlow(ctx)
	if err != nil {
		return err
	}
	defer doneFlow()
	if err := e.vaults.FinishSetup(ctx, method); err != nil {
		return err
	}
	if e.vaults.SetupDraftPending() {
		// The wizard is not done: nothing is written until SetupCommit.
		return nil
	}
	return e.finishSetupTail()
}

// canSetUp refuses, without a prompt, a method that cannot be used on this Mac
// now, before setup or recovery makes a key or asks for anything.
func (e *Engine) canSetUp(ctx context.Context, method string) error {
	switch method {
	case vaults.MethodTouchID:
		if e.TouchIDAvailability(ctx) == biometric.NotAvailable {
			return sealer.ErrNoBiometry
		}
	case vaults.MethodMacPassword:
		return e.macPasswordAvailable(ctx)
	}
	return e.vaults.CanEnrol(ctx, method)
}

// SetupCommit writes the installation the wizard built, once, when its last
// step is done or skipped.
func (e *Engine) SetupCommit(ctx context.Context) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := e.vaults.CommitSetup(ctx); err != nil {
		return err
	}
	return e.finishSetupTail()
}

// SetupAbort throws away a wizard in progress (Start over): nothing was
// written.
func (e *Engine) SetupAbort() {
	if e != nil {
		e.vaults.AbortSetup()
	}
}

func (e *Engine) finishSetupTail() error {
	// A new installation MACs its state from the start. Files left from an
	// earlier one (MCP pairings, app settings, the publisher record, after
	// Destroy all) are trusted under the new key, as setup's Touch ID allowed.
	files, err := e.sealAll()
	if err != nil {
		return fmt.Errorf("engine: setup: %w", err)
	}
	if len(files) > 0 {
		_ = e.vaults.Audit("", statemac.KindAdopted, map[string]string{"files": strings.Join(files, ", "), "cause": "setup"})
	}
	return nil
}

// SetupPending reports whether a checked recovery code waits for
// SetupFinish.
func (e *Engine) SetupPending() bool { return e != nil && e.vaults.SetupPending() }

// CreateVault creates a locked vault and an empty disk image file.
// Setup must already have saved the recovery code.
func (e *Engine) CreateVault(ctx context.Context, name string, opt vaults.Options) (Created, error) {
	if e == nil {
		return Created{}, errors.New("engine: nil engine")
	}
	created, err := e.vaults.Create(ctx, name, opt)
	if err != nil {
		return Created{}, err
	}
	path := e.diskPath(name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return Created{}, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil && !os.IsExist(err) {
		return Created{}, err
	}
	if f != nil {
		_ = f.Close()
	}
	if log, err := e.logFor(name); err == nil {
		_ = e.channels.SetAuditor(name, log)
		_ = e.exports.SetAuditor(name, log)
	}
	return Created{Name: created.Name, Shown: false}, nil
}

// Unlock opens the vault window, boots the VM, starts plugins, and serves egress.
func (e *Engine) Unlock(ctx context.Context, vault, reason string, d time.Duration) error {
	return e.unlock(ctx, vault, reason, d, nil, nil, false)
}

// ErrUnlockInProgress answers a paired app that asks to unlock a vault
// whose unlock is already under way: it must not take that for its own.
var ErrUnlockInProgress = errors.New("engine: an unlock of this vault is already under way")

// ErrSuperseded answers a paired app whose unlock prompt was withdrawn
// because the person pressed Unlock themself.
var ErrSuperseded = errors.New("engine: the person is unlocking this vault themself")

// unlockRun is one unlock under way. byApp says a paired app asked for it;
// until approved, the person's own Unlock press withdraws it and takes
// its place.
type unlockRun struct {
	byApp      bool
	approved   bool
	superseded bool
	// ended is set when a lock, an expiry or a destroy ended this unlock
	// after it was approved.
	ended  bool
	cancel context.CancelFunc
	done   chan struct{}
}

// UnlockAfterApproval is the unlock a paired app asks for. afterApproval
// runs when Touch ID returns (approved, refused, or cancelled), before the
// VM starts. It also runs if the unlock fails before Touch ID, so a caller
// that already showed a pending banner can clear it. While another unlock
// of the vault is under way it returns ErrUnlockInProgress; if the person
// presses Unlock before approving it, it returns ErrSuperseded.
func (e *Engine) UnlockAfterApproval(ctx context.Context, vault, reason string, d time.Duration, afterApproval func()) error {
	return e.unlock(ctx, vault, reason, d, nil, afterApproval, true)
}

// UnlockForApp is UnlockAfterApproval with one more signal. accepted runs
// once, when this request has become the vault's unlock and is about to
// ask the person: not when it is turned away because another unlock is
// under way, not for a vault that is already open, and not after the
// person took the request over. A caller shows its "an app asked" notice
// from accepted, so the notice is never up for a prompt that is not this
// request's own.
func (e *Engine) UnlockForApp(ctx context.Context, vault, reason string, d time.Duration, accepted, afterApproval func()) error {
	return e.unlock(ctx, vault, reason, d, accepted, afterApproval, true)
}

func (e *Engine) unlock(ctx context.Context, vault, reason string, d time.Duration, accepted, afterApproval func(), byApp bool) (err error) {
	notify := func() {
		if afterApproval != nil {
			afterApproval()
			afterApproval = nil
		}
	}
	if e == nil {
		notify()
		return errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var run *unlockRun
	running := false
	for run == nil {
		e.mu.Lock()
		if e.closed {
			e.mu.Unlock()
			notify()
			return errors.New("engine: closed")
		}
		cur := e.starting[vault]
		if cur == nil {
			var cancel context.CancelFunc
			ctx, cancel = context.WithCancel(ctx)
			run = &unlockRun{byApp: byApp, cancel: cancel, done: make(chan struct{})}
			e.starting[vault] = run
			_, running = e.open[vault]
			e.mu.Unlock()
			break
		}
		if byApp {
			// An app never takes another unlock for its own.
			e.mu.Unlock()
			notify()
			return ErrUnlockInProgress
		}
		if !cur.byApp || cur.approved {
			// A second press while the person's own unlock is still asking
			// or an approved one is booting: the first one finishes the job.
			e.mu.Unlock()
			notify()
			return nil
		}
		// An app's prompt is up and the person pressed Unlock: withdraw
		// the app's prompt and ask in the person's own name.
		cur.superseded = true
		cur.cancel()
		e.mu.Unlock()
		select {
		case <-cur.done:
		case <-ctx.Done():
			notify()
			return ctx.Err()
		}
	}
	defer func() {
		e.mu.Lock()
		if e.starting[vault] == run {
			delete(e.starting, vault)
		}
		superseded, ended := run.superseded, run.ended
		e.mu.Unlock()
		run.cancel()
		close(run.done)
		if err != nil && superseded {
			err = ErrSuperseded
		}
		if err != nil && ended {
			// The vault was locked on purpose while it was starting: the
			// machine was stopped, and that is not a failed unlock.
			err = nil
		}
	}()
	if running {
		// Unlocking an open vault is not an error: there is nothing to do.
		// A session left behind by a vault that is no longer open (locked
		// while it was starting) is torn down, and the unlock goes on.
		if e.vaultOpen(vault) {
			notify()
			return nil
		}
		_ = e.teardown(vault, true)
	}

	if accepted != nil {
		// The run is this request's, unless the person took it over in
		// the meantime.
		e.mu.Lock()
		mine := e.starting[vault] == run && !run.superseded
		e.mu.Unlock()
		if mine {
			accepted()
		}
	}
	key, err := e.vaults.UnlockPending(ctx, vault, reason, d)
	if err == nil {
		e.mu.Lock()
		run.approved = true
		e.mu.Unlock()
	}
	notify()
	if err != nil {
		return err
	}
	defer wipe(key)
	// A lock that came between the approval and this point found nothing
	// to end: nothing is started for a window that is closed again.
	lockedMeanwhile := func() bool {
		if e.vaultOpen(vault) {
			return false
		}
		e.mu.Lock()
		run.ended = true
		e.mu.Unlock()
		return true
	}
	if lockedMeanwhile() {
		return errLockedWhileStarting
	}
	// The state key is in memory now: check the files that decide what
	// this vault may do before anything starts.
	if err := e.checkUnlockState(ctx, vault); err != nil {
		_ = e.vaults.AbortUnlock(vault, "check", err)
		return err
	}

	info, err := e.vaultInfo(vault)
	if err != nil {
		_ = e.vaults.AbortUnlock(vault, "check", err)
		return err
	}
	// This also has kvoadm's switch off: a teardown ends only after that, and
	// without a session nothing switches it on.
	if err := e.awaitClosed(ctx, vault); err != nil {
		_ = e.vaults.AbortUnlock(vault, "vm", err)
		return err
	}
	machine, err := e.hyper.Create(ctx, vm.Spec{
		Vault:    vault,
		MemoryMB: info.MemoryMB,
		CPUs:     info.CPUs,
		DiskPath: e.diskPath(vault),
		DiskKey:  key,
	})
	if err != nil {
		_ = e.vaults.AbortUnlock(vault, "vm", err)
		return err
	}
	// The machine has its own copy of the key, which it sends to the vault
	// when it starts and then wipes. This one is no longer needed.
	wipe(key)
	ln, err := machine.Listen(vm.EgressPort)
	if err != nil {
		_ = e.vaults.AbortUnlock(vault, "vm", err)
		return err
	}
	if err := machine.Start(ctx); err != nil {
		_ = ln.Close()
		_ = e.vaults.AbortUnlock(vault, "vm", err)
		return err
	}

	stage := "boot"
	fail := func(cause error) error {
		_ = ln.Close()
		e.stopMachine(vault, machine)
		_ = e.vaults.AbortUnlock(vault, stage, cause)
		return cause
	}

	if err := e.waitAgent(ctx, machine); err != nil {
		return fail(err)
	}
	// The disk is open: what removed plugins left on it goes first.
	e.finishRemovals(ctx, vault, machine)
	// Only now is the vault recorded as unlocked.
	stage = "start"
	if err := e.vaults.Opened(vault); err != nil {
		return fail(err)
	}
	refused, err := e.pushInstalled(ctx, vault, machine)
	if err != nil {
		return fail(err)
	}

	router, err := control.New(control.Config{Machine: machine})
	if err != nil {
		return fail(err)
	}
	if log, err := e.logFor(vault); err == nil {
		_ = e.channels.SetAuditor(vault, log)
		_ = e.exports.SetAuditor(vault, log)
	}
	// A lock, an expiry or a destroy while the vault was starting ended
	// this unlock (ctx) and found no session to stop: stop the machine
	// here, before anything of the vault is opened to this computer.
	if lockedMeanwhile() {
		_ = router.Close()
		return fail(errLockedWhileStarting)
	}
	if err := ctx.Err(); err != nil {
		_ = router.Close()
		return fail(err)
	}
	if err := e.channels.SetMachine(vault, machine); err != nil {
		_ = router.Close()
		return fail(err)
	}
	e.channels.SetMaxPipes(vault, pipesForMemory(info.MemoryMB))
	// Every port a lock or the app's start left bound stays closed to
	// clients until its plugin has started from its checked files: a
	// plugin that is refused or does not start is never served.
	if err := e.channels.PauseVault(vault); err != nil {
		_ = router.Close()
		return fail(err)
	}
	if err := e.channels.SetLocked(vault, false); err != nil {
		_ = router.Close()
		return fail(err)
	}
	router.Unlock()

	sctx, cancel := context.WithCancel(context.Background())
	sess := &session{
		machine: machine,
		control: router,
		plugins: map[string]*pluginRun{},
		cancel:  cancel,
		ln:      ln,
		started: time.Now(),
	}
	e.mu.Lock()
	e.open[vault] = sess
	e.mu.Unlock()
	// A Lock while the VM was starting found no session to stop, and its
	// locked event has already passed. Stop this one now instead of
	// keeping a running VM for a locked vault.
	if !e.vaultOpen(vault) {
		_ = e.teardown(vault, true)
		return nil
	}

	go e.serveEgress(sctx, vault, ln)
	go e.watchMachine(sctx, vault, sess)

	recs, err := e.installer.Installed(vault)
	if err != nil {
		_ = e.teardown(vault, true)
		return err
	}
	for _, rec := range recs {
		if refused[rec.ID] == nil {
			e.markStarting(vault, rec.ID, true)
		}
	}
	e.refreshChecked(vault, recs, refused)
	for _, rec := range recs {
		// A plugin whose files were refused is not started.
		if err := refused[rec.ID]; err != nil {
			e.refusePlugin(vault, rec.ID, err)
			continue
		}
		// A vault that locked meanwhile starts nothing more.
		if ctx.Err() != nil || !e.isOpen(vault) {
			break
		}
		// One plugin that cannot start must not keep the vault locked: it is
		// recorded and skipped, and the others start.
		if err := e.startPlugin(ctx, vault, rec); err != nil {
			e.auditStartFailure(vault, rec.ID, err)
		}
	}
	return nil
}

// KeepOpen extends the unlock window.
func (e *Engine) KeepOpen(ctx context.Context, vault string, d time.Duration) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	return e.vaults.KeepOpen(ctx, vault, d)
}

// Extend gives an open vault more time for an app that asked, after an
// approval that shows reason (see [vaults.Manager.Extend]).
func (e *Engine) Extend(ctx context.Context, vault, reason string, d time.Duration) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	return e.vaults.Extend(ctx, vault, reason, d)
}

// Lock locks the vault, closes its channels, stops its VM and stops its
// plugins, in that order.
func (e *Engine) Lock(vault string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	// The window closes first: nothing below can keep the vault open.
	lockErr := e.vaults.Lock(vault)
	// An unlock that was approved and is still starting the vault has no
	// session yet for teardown to stop: it is ended, and stops its own
	// machine.
	e.endUnlock(vault, false)
	if err := e.teardown(vault, true); err != nil {
		return err
	}
	return lockErr
}

// errLockedWhileStarting ends an unlock whose vault was locked or destroyed
// before it had started.
var errLockedWhileStarting = errors.New("engine: the vault was locked while it was starting")

// endUnlock cancels the unlock of vault that is under way, when it was
// already approved and the vault's window is no longer open (or always,
// with force: the vault is being destroyed). An unlock still at its prompt
// is left alone. The unlock stops the machine it was starting and returns.
//
// The window is looked at because a locked event can arrive late, after
// the person has unlocked the vault again: that newer unlock must go on.
func (e *Engine) endUnlock(vault string, force bool) {
	if !force && e.vaultOpen(vault) {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if run := e.starting[vault]; run != nil && run.approved {
		run.ended = true
		run.cancel()
	}
}

// stopMachine stops a vault's machine and says so in the log when that
// fails: a machine that did not stop may still hold the vault's open disk.
func (e *Engine) stopMachine(vault string, machine vm.Machine) {
	if machine == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := machine.Stop(ctx); err != nil {
		e.appendLog(LogLine{Vault: vault, Level: "error", Message: "the vault's machine did not stop: " + err.Error()})
	}
}

// Destroy removes one vault after an approval. The approval says "Destroy
// vault <name>": the app words it, and reason is not shown. An open vault
// keeps running until the approval is given; a refused one changes
// nothing.
func (e *Engine) Destroy(ctx context.Context, vault, reason string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	_ = reason
	var ms []*manifest.Manifest
	recs, _ := e.installer.Installed(vault)
	for _, r := range recs {
		if m := e.installedManifest(vault, r.ID); m != nil {
			ms = append(ms, m)
		}
	}
	stop := func() {
		e.endUnlock(vault, true)
		_ = e.teardown(vault, true)
		for _, r := range recs {
			_ = e.channels.Stop(vault, r.ID)
			e.setPortWarnings(vault, r.ID, nil)
		}
	}
	switches := e.macSwitches(vault)
	if err := e.vaults.DestroyAfter(ctx, vault, "Destroy vault "+vault, stop); err != nil {
		return err
	}
	// The vault is gone: one clean-up that fails does not stop the others.
	var failed error
	for _, m := range ms {
		if err := e.dropExports(vault, m, true); err != nil {
			failed = errors.Join(failed, fmt.Errorf("engine: destroy %s: remove %s exports: %w", vault, m.ID, err))
		}
	}
	e.switchesOffIfLast(vault, switches)
	if err := e.wranglerHookupDrop(ctx, vault); err != nil {
		failed = errors.Join(failed, fmt.Errorf("engine: destroy %s: wrangler's settings: %w", vault, err))
	}
	if err := e.sshHookupDrop(vault); err != nil {
		failed = errors.Join(failed, fmt.Errorf("engine: destroy %s: ssh's settings: %w", vault, err))
	}
	if err := e.kevasoHookupDrop(vault); err != nil {
		failed = errors.Join(failed, fmt.Errorf("engine: destroy %s: kvo's contexts: %w", vault, err))
	}
	if err := e.kevasoAdminHookupDrop(vault); err != nil {
		failed = errors.Join(failed, fmt.Errorf("engine: destroy %s: kvoadm's settings: %w", vault, err))
	}
	return failed
}

// macSwitches lists the plugins of vault whose "Use on this Mac" switch is
// one for the whole Mac and goes off with the last vault that has them.
// When the vault's plugins cannot be read it lists every such plugin.
func (e *Engine) macSwitches(vault string) []string {
	all := []string{"kubernetes", azPlugin}
	recs, err := e.installer.Installed(vault)
	if err != nil {
		return all
	}
	return slices.DeleteFunc(all, func(id string) bool {
		return !slices.ContainsFunc(recs, func(r installer.Record) bool { return r.ID == id })
	})
}

// switchesOffIfLast does for a destroyed vault what Remove does for each of
// its plugins in ids. The switches of Wrangler, SSH, Kevaso and Kevaso Admin
// are tied to a vault and have their own (wranglerHookupDrop, sshHookupDrop,
// kevasoHookupDrop, kevasoAdminHookupDrop).
func (e *Engine) switchesOffIfLast(vault string, ids []string) {
	for _, id := range ids {
		switch id {
		case "kubernetes":
			e.kubeHookupOffIfLast(vault)
		case azPlugin:
			e.azHookupOffIfLast(vault)
		}
	}
}

// DestroyAll removes every vault after an approval that says "Destroy all
// vaults"; reason is not shown. Open vaults keep running until the
// approval is given.
func (e *Engine) DestroyAll(ctx context.Context, reason string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	_ = reason
	list, err := e.vaults.List()
	if err != nil {
		return err
	}
	stop := func() {
		for _, v := range list {
			e.endUnlock(v.Name, true)
			_ = e.teardown(v.Name, true)
			e.stopChannels(v.Name)
		}
	}
	switches := map[string][]string{}
	for _, v := range list {
		switches[v.Name] = e.macSwitches(v.Name)
	}
	if err := e.vaults.DestroyAllAfter(ctx, "Destroy all vaults", stop); err != nil {
		return err
	}
	for _, v := range list {
		e.switchesOffIfLast(v.Name, switches[v.Name])
	}
	var failed error
	for _, v := range e.sshVaults() {
		failed = errors.Join(failed, e.sshHookupDrop(v))
	}
	for _, v := range e.kevasoVaults() {
		failed = errors.Join(failed, e.kevasoHookupDrop(v))
	}
	for _, v := range e.kevasoAdminVaults() {
		failed = errors.Join(failed, e.kevasoAdminHookupDrop(v))
	}
	if v := e.wranglerVault(); v != "" {
		failed = errors.Join(failed, e.wranglerHookupDrop(ctx, v))
	}
	return failed
}

// Recover asks for the recovery code in a native prompt, then sets up method
// as the only unlock method (see [vaults.Manager.Recover]). The code never
// crosses the UI bridge. A method this Mac cannot use is refused before the
// code is asked. Steps are published as [EventUnlockStep]: "approve" is the
// code. The returned count is how many vaults the installation holds.
func (e *Engine) Recover(ctx context.Context, method string) (int, error) {
	if e == nil {
		return 0, errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if done, err := e.SetupDone(); err != nil {
		return 0, err
	} else if !done {
		return 0, fmt.Errorf("engine: recover: %w", vaults.ErrNoInstallation)
	}
	if err := e.canSetUp(ctx, method); err != nil {
		return 0, fmt.Errorf("engine: recover: %w", err)
	}
	ctx, doneFlow, err := e.beginUnlockFlow(ctx)
	if err != nil {
		return 0, err
	}
	defer doneFlow()
	e.emit(Event{Kind: EventUnlockStep, Reason: vaults.StepApprove, State: vaults.StateActive})
	code, err := e.prompt.AskRecoveryCode(ctx)
	if err != nil {
		e.emit(Event{Kind: EventUnlockStep, Reason: vaults.StepApprove, State: vaults.StateFailed, Error: err.Error()})
		return 0, err
	}
	defer wipe(code)
	if err := e.vaults.Recover(ctx, string(code), method); err != nil {
		return 0, err
	}
	list, err := e.vaults.List()
	if err != nil {
		return 0, err
	}
	return len(list), nil
}

// NewRecoveryCode rotates the recovery code. The new code is shown and
// checked in the same native sheets as setup. A cancel keeps the old code.
func (e *Engine) NewRecoveryCode(ctx context.Context, reason string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return e.vaults.NewRecoveryCode(ctx, reason, func(code string) error {
		buf := []byte(code)
		defer wipe(buf)
		return e.prompt.ShowRecoveryCode(ctx, buf)
	}, func(code string) error {
		buf := []byte(code)
		defer wipe(buf)
		return e.prompt.CheckRecoveryCode(ctx, buf)
	})
}

// Configure updates a vault's stored memory, CPUs, or unlock window.
func (e *Engine) Configure(ctx context.Context, vault string, opt vaults.ConfigureOpts) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return e.vaults.Configure(ctx, vault, opt)
}

// SetUnlockLimits re-applies the app-wide unlock cap and the reminder lead.
// reminderLead of zero turns the reminder off.
func (e *Engine) SetUnlockLimits(maxUnlock, reminderLead time.Duration) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if err := e.vaults.SetMaxUnlock(maxUnlock); err != nil {
		return err
	}
	return e.vaults.SetReminderLead(reminderLead)
}

// ApprovalPending records that a Touch ID prompt started by an MCP app is up.
func (e *Engine) ApprovalPending(vault, app, reason string) {
	if e == nil {
		return
	}
	e.emit(Event{Kind: EventApprovalPending, Vault: vault, App: app, Reason: reason})
}

// ApprovalDone records that the MCP Touch ID prompt has ended.
func (e *Engine) ApprovalDone(vault string) {
	if e == nil {
		return
	}
	e.emit(Event{Kind: EventApprovalDone, Vault: vault})
}

// vaultOpen reports whether the vault's unlock window is open.
func (e *Engine) vaultOpen(name string) bool {
	v, err := e.vaultInfo(name)
	return err == nil && string(v.State) == "open"
}

func (e *Engine) vaultInfo(name string) (vaults.Vault, error) {
	list, err := e.vaults.List()
	if err != nil {
		return vaults.Vault{}, err
	}
	for _, v := range list {
		if v.Name == name {
			return v, nil
		}
	}
	return vaults.Vault{}, fmt.Errorf("engine: vault %s not found", name)
}

// pushInstalled pushes every installed plugin's tools and daemons and
// starts the daemons. A plugin whose files do not match its checked
// record is not pushed; it is returned in refused with the reason.
func (e *Engine) pushInstalled(ctx context.Context, vault string, machine vm.Machine) (map[string]error, error) {
	recs, err := e.installer.Installed(vault)
	if err != nil {
		return nil, err
	}
	refused := map[string]error{}
	var start []map[string]any
	for _, rec := range recs {
		part, err := e.pushPluginFiles(ctx, vault, machine, rec)
		if statemac.IsRefused(err) {
			refused[rec.ID] = err
			continue
		}
		if err != nil {
			return nil, err
		}
		start = append(start, part...)
	}
	if start == nil {
		start = []map[string]any{}
	}
	// Everything the plugins need was asked about or installed. The vault
	// now gets the whole list, clears what is not on it out of its tools
	// and runtimes folders, and builds the root, before any daemon starts.
	if err := e.agentExpect(ctx, vault, machine); err != nil {
		return nil, err
	}
	// What the vault held before the app kept digests has been taken as
	// found, this once.
	e.markToolsAdopted(vault)
	return refused, e.agentStart(ctx, machine, start)
}

// pushPluginFiles checks and pushes one plugin's tools and daemons. Every
// file is compared with the checked installed record as it is read, so a
// file changed on disk is refused before it reaches the vault.
func (e *Engine) pushPluginFiles(ctx context.Context, vault string, machine vm.Machine, rec installer.Record) ([]map[string]any, error) {
	dir := e.pluginDir(vault, rec.ID, rec.Version)
	pf, err := e.pluginFiles(vault, rec)
	if err != nil {
		return nil, err
	}
	m, err := pf.manifest()
	if err != nil {
		return nil, err
	}
	rawLock, err := pf.read(installer.LockName)
	if err != nil {
		return nil, err
	}
	lock, err := resolver.Parse(rawLock)
	if err != nil {
		return nil, err
	}
	// Every daemon is checked before any tool is fetched or pushed.
	daemonBodies := map[string][]byte{}
	for name := range m.Daemons {
		asset := fmt.Sprintf("%s-linux-%s", name, e.arch)
		body, err := pf.read(asset)
		if err != nil {
			return nil, err
		}
		daemonBodies[name] = body
	}
	if err := e.installRuntimes(ctx, vault, machine, m); err != nil {
		return nil, err
	}
	for _, tool := range lock.Tools {
		if err := e.pushLockedTool(ctx, vault, machine, rec.ID, m, tool); err != nil {
			return nil, err
		}
	}
	var start []map[string]any
	for name, daemon := range m.Daemons {
		asset := fmt.Sprintf("%s-linux-%s", name, e.arch)
		path := filepath.Join(dir, asset)
		body := daemonBodies[name]
		if e.daemonFile != nil {
			// Tests only: a host-built daemon replaces the checked asset.
			alt, err := e.daemonFile(rec.ID, name, path)
			if err != nil {
				return nil, err
			}
			if alt != path {
				if body, err = os.ReadFile(alt); err != nil {
					return nil, err
				}
			}
		}
		if err := e.agentPush(ctx, machine, "daemon", map[string]any{
			"plugin": rec.ID,
			"name":   name,
		}, body); err != nil {
			return nil, err
		}
		chans := make([]string, 0, len(daemon.Channels))
		for ch := range daemon.Channels {
			chans = append(chans, ch)
		}
		spec := map[string]any{
			"plugin":   rec.ID,
			"name":     name,
			"channels": chans,
		}
		if in := integrationSpec(m); in != nil {
			spec["integration"] = in
		}
		start = append(start, spec)
	}
	return start, nil
}

// egressStreamsMax is how many outbound connections one vault may have
// under way at once, counting the ones still giving their first line. A
// vault's daemons are a few command-line tools; a busy kubectl holds
// dozens. Past the cap a new connection is closed, so a vault cannot use
// up the app's goroutines and sockets.
const egressStreamsMax = 1024

func (e *Engine) serveEgress(ctx context.Context, vault string, ln net.Listener) {
	slots := make(chan struct{}, egressStreamsMax)
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		e.goEgress(ctx, vault, c, true, slots)
	}
}

// goEgress serves conn in its own goroutine when the vault has a slot
// free, and closes it otherwise.
func (e *Engine) goEgress(ctx context.Context, vault string, conn net.Conn, top bool, slots chan struct{}) {
	select {
	case slots <- struct{}{}:
	default:
		_ = conn.Close()
		return
	}
	go func() {
		defer func() { <-slots }()
		e.serveEgressConn(ctx, vault, conn, top, slots)
	}()
}

// pipesForMemory is how many connections from the Mac one vault may hold
// open at once: 2 per MB of vault memory (4096 for the default 2 GB),
// between 256 and 16384. Each costs the vault a goroutine, buffers and a
// socket to its daemon; past the cap, clients get "busy" instead of the
// vault running out of memory.
func pipesForMemory(mb int) int {
	n := mb * 2
	if n < 256 {
		n = 256
	}
	if n > 16384 {
		n = 16384
	}
	return n
}

// serveEgressConn serves one connection from the vault's egress proxy: an
// identity line then the request, or (top level only) the vmux preface and
// then one such stream per outbound connection.
func (e *Engine) serveEgressConn(ctx context.Context, vault string, conn net.Conn, top bool, slots chan struct{}) {
	defer conn.Close()
	plugin, daemon, rest, mux, err := readIdentity(conn)
	if err != nil {
		return
	}
	if mux {
		if top {
			_ = vmux.Serve(rest, func(st net.Conn) {
				select {
				case slots <- struct{}{}:
					defer func() { <-slots }()
					e.serveEgressConn(ctx, vault, st, false, slots)
				default:
					_ = st.Close()
				}
			})
		}
		return
	}
	_ = e.egress.Serve(ctx, rest, egress.Identity{Vault: vault, Plugin: plugin, Daemon: daemon})
}

// watchMachine locks the vault when its VM stops on its own (the guest
// powered off or crashed), so the app shows it locked and the next unlock
// boots it again, instead of listing a vault as open with nothing behind it.
func (e *Engine) watchMachine(ctx context.Context, vault string, sess *session) {
	select {
	case <-ctx.Done():
		return
	case <-sess.machine.Done():
	}
	e.mu.Lock()
	cur := e.open[vault]
	e.mu.Unlock()
	if cur != sess {
		return // locked on purpose
	}
	if log, err := e.logFor(vault); err == nil {
		_, _ = log.Append(audit.Entry{Vault: vault, Kind: "vault.stopped", Fields: map[string]string{"reason": "the vault's machine stopped on its own"}})
	}
	_ = e.Lock(vault)
}

// teardown closes a running vault. What cuts access comes first and waits
// on nothing a plugin does: the vault leaves the list of open ones, what
// its plugins wait on ends (a person at a prompt, a daemon), its channels
// and control connections lock, and its machine stops. Only then do its
// plugins get PluginStopLimit to run stop, so what they export there (the
// Kubernetes plugin marks its kubeconfig locked, and the shared file drops
// its clusters) is still applied.
//
// A second call for the same vault returns once the first has finished.
func (e *Engine) teardown(vault string, lockChannels bool) error {
	e.closeShells(vault)
	e.mu.Lock()
	sess := e.open[vault]
	before := e.closing[vault]
	var done chan struct{}
	var stopping map[string]*pluginRun
	if sess != nil {
		delete(e.open, vault)
		stopping = make(map[string]*pluginRun, len(sess.plugins))
		for id, p := range sess.plugins {
			stopping[id] = p
		}
		done = make(chan struct{})
		if e.closing == nil {
			e.closing = map[string]chan struct{}{}
		}
		e.closing[vault] = done
	}
	e.mu.Unlock()
	if sess == nil {
		if lockChannels {
			_ = e.channels.SetLocked(vault, true)
		}
		if before != nil {
			<-before
		}
		return nil
	}
	defer func() {
		e.mu.Lock()
		if e.closing[vault] == done {
			delete(e.closing, vault)
		}
		e.mu.Unlock()
		close(done)
	}()

	// The machine stops even when closing a connection below hangs: a
	// locked vault never keeps running behind it.
	late := time.AfterFunc(CloseLimit, func() {
		e.appendLog(LogLine{Vault: vault, Level: "error", Message: "closing the vault's connections took too long: stopping its machine now"})
		e.stopMachine(vault, sess.machine)
	})
	defer late.Stop()

	// Beside the rest: a step below that hangs does not keep kvoadm's file
	// there, and a home folder that hangs does not keep the machine running.
	// The daemon is not told: it serves nothing once the channels are locked,
	// and ends with the machine, after CloseLimit at the latest.
	kvoadmOff := make(chan struct{})
	go func() { defer close(kvoadmOff); e.kevasoAdminLocked(vault) }()

	for _, p := range stopping {
		p.endAsks()
	}
	_ = e.channels.SetLocked(vault, true)
	sess.control.Lock()
	if sess.ln != nil {
		_ = sess.ln.Close()
	}
	if sess.cancel != nil {
		sess.cancel()
	}
	// Every channel stays bound while locked: an http one answers
	// "vault … is locked" (503), any other closes the connection, and
	// no other program can take a loopback port the person's tools
	// still connect to. Destroy and remove stop them.
	for id := range stopping {
		_ = sess.control.Remove(id)
	}
	_ = e.channels.SetMachine(vault, nil)
	_ = sess.control.Close()
	late.Stop()
	e.stopMachine(vault, sess.machine)
	<-kvoadmOff
	if before != nil {
		<-before
	}

	// The vault is closed. Its plugins share one deadline, each in its own
	// goroutine, so one that hangs takes no time from the others.
	ctx, cancel := context.WithTimeout(context.Background(), PluginStopLimit)
	var wg sync.WaitGroup
	for id, p := range stopping {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.endPlugin(ctx, vault, id, p, true)
		}()
	}
	wg.Wait()
	cancel()
	if log, err := e.logFor(vault); err == nil {
		_, _ = log.Append(audit.Entry{Vault: vault, Kind: "engine.locked"})
	}
	return nil
}

// CloseLimit is how long a lock gets to close a vault's connections before
// its machine is stopped anyway. Tests shorten it.
var CloseLimit = 10 * time.Second

// ClosedWait is how long an unlock waits for the last lock of the vault to
// finish. Tests shorten it.
var ClosedWait = 30 * time.Second

var errStillClosing = errors.New("the vault has not finished locking: quit Credential Vault and open it again, and if that does not help, restart " + device.This)

// awaitClosed waits until a teardown of vault that is under way has
// finished, so the next unlock does not start beside the last machine: two
// machines on one disk would damage it. A teardown that hangs ends the
// unlock with what to do, instead of leaving it waiting for good.
func (e *Engine) awaitClosed(ctx context.Context, vault string) error {
	e.mu.Lock()
	done := e.closing[vault]
	e.mu.Unlock()
	if done == nil {
		return nil
	}
	timer := time.NewTimer(ClosedWait)
	defer timer.Stop()
	select {
	case <-done:
		return nil
	case <-timer.C:
		return errStillClosing
	case <-ctx.Done():
		return ctx.Err()
	}
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// stopChannels stops every installed plugin's channels for vault, the
// ones a lock keeps bound.
func (e *Engine) stopChannels(vault string) {
	recs, err := e.installer.Installed(vault)
	if err != nil {
		return
	}
	for _, r := range recs {
		_ = e.channels.Stop(vault, r.ID)
	}
}

// NoMigrateEnv turns off the move to the unlock rule format: the app keeps
// the earlier format (Touch ID alone wraps the master key), offers no move
// and refuses one. For one release, in case the move misbehaves somewhere.
const NoMigrateEnv = "CV_NO_MIGRATE"

func moveDisabled() bool { return os.Getenv(NoMigrateEnv) != "" }

// TouchIDAvailability reports whether Touch ID can be used on this Mac now,
// without a prompt. Unknown when the app has no checker.
func (e *Engine) TouchIDAvailability(ctx context.Context) biometric.Availability {
	if e == nil || e.touchID == nil {
		return biometric.Unknown
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return e.touchID.Availability(ctx)
}

// SetupMethod is one unlock method the first-run setup lists.
type SetupMethod struct {
	Kind string `json:"kind"`
	// Name is how the app names it, from the method itself when built.
	Name string `json:"name"`
	// Built is false for a method this app does not have yet: listed so
	// the page is honest about what is planned, never offered.
	Built bool `json:"built"`
	// Availability on this Mac now, for a built method: available,
	// not-available, locked-out or unknown.
	Availability string `json:"availability,omitempty"`
	// Reason says why a built method cannot be used now (a key not
	// plugged in, a build without a passkey domain).
	Reason string `json:"reason,omitempty"`
	// Detail is the full reason, for the details popover.
	Detail string `json:"detail,omitempty"`
}

// SetupOptions is what the first-run setup can offer on this Mac. The
// recovery code is always made by setup and is not a choice.
type SetupOptions struct {
	Methods []SetupMethod `json:"methods"`
	// CanFinish is false when no built method can be used on this Mac:
	// setup would stop before writing anything.
	CanFinish bool `json:"canFinish"`
	// Pending is true when a checked recovery code waits for a method.
	Pending bool `json:"pending"`
}

// SetupMethodKinds still to come in setup, listed by SetupOptions as not
// built. They are added afterwards, from the unlock settings.
var laterMethodKinds = []string{"fido2", "passkey"}

// SetupOptions lists the unlock methods for first-run setup. It asks
// nothing and shows no prompt.
func (e *Engine) SetupOptions(ctx context.Context) SetupOptions {
	touch := e.TouchIDAvailability(ctx)
	pw := SetupMethod{Kind: vaults.MethodMacPassword}
	pwOK := false
	if e != nil && e.macPw != nil {
		pw.Built = true
		pw.Availability = string(biometric.NotAvailable)
		if e.macPasswordAvailable(ctx) == nil {
			pw.Availability = string(biometric.Available)
			pwOK = true
		}
	}
	out := SetupOptions{
		Methods:   []SetupMethod{{Kind: vaults.MethodTouchID, Built: true, Availability: string(touch)}, pw},
		CanFinish: touch != biometric.NotAvailable || pwOK,
		Pending:   e.SetupPending(),
	}
	// A security key and a passkey register themselves the same way at
	// setup as later; a kind this build lacks is listed as not built.
	var enrollable map[string]vaults.EnrollInfo
	if e != nil && e.vaults != nil {
		enrollable = e.vaults.EnrollableInfo(ctx)
	}
	for _, k := range laterMethodKinds {
		info, built := enrollable[k]
		// A kind this build has no port for is not listed at all.
		if !built {
			continue
		}
		// A kind this build cannot offer at all (no passkey domain, no
		// libfido2) is listed as not built: "Coming soon", never offered.
		built = built && !info.NotBuilt
		m := SetupMethod{Kind: k, Built: built, Detail: info.Detail}
		if built {
			m.Availability = string(biometric.Available)
			if info.Reason != "" {
				m.Availability, m.Reason = string(biometric.NotAvailable), info.Reason
			} else {
				out.CanFinish = true
			}
		}
		out.Methods = append(out.Methods, m)
	}
	for i := range out.Methods {
		if e != nil && e.vaults != nil {
			out.Methods[i].Name = e.vaults.MethodName(out.Methods[i].Kind)
		}
	}
	return out
}

// macPasswordAvailable reports, without a prompt, whether the Mac password
// method can be used on this Mac now; nil when it can.
func (e *Engine) macPasswordAvailable(ctx context.Context) error {
	if e == nil || e.macPw == nil {
		return vaults.ErrMethodNotAvailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return e.macPw.PasswordAvailable(ctx)
}

// UnlockMethod is a registered unlock method. Being registered, being in
// the rule and working on this Mac are three separate facts.
type UnlockMethod struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Name is how the app names it ("Touch ID", "Mac password"), from the
	// method's own implementation.
	Name string `json:"name"`
	// InRule is true when some slot of the rule names this method, so it
	// takes part in opening the vaults.
	InRule bool `json:"inRule"`
	// Label is the person's name for a security key ("Blue YubiKey");
	// Added is when it was registered (RFC 3339). Empty for other methods.
	Label string `json:"label,omitempty"`
	Added string `json:"added,omitempty"`
	// Usable is the method's own prompt-free check (vaults.Method.Usable):
	// false once its key no longer works on this Mac (a Touch ID key after
	// the fingerprints changed, or a key that is gone). A method only out
	// of reach for now (a security key not plugged in) reports true. Nil
	// when the check could not be made.
	Usable *bool `json:"usable,omitempty"`
}

// UnlockSettings describes how every vault is opened. The rule is global:
// one rule for the installation, not per vault.
type UnlockSettings struct {
	// RuleFormat is true once the installation uses the unlock rule.
	RuleFormat bool `json:"ruleFormat"`
	// MoveOffered is true when the app should offer the move (earlier
	// format, and NoMigrateEnv not set).
	MoveOffered bool `json:"moveOffered"`
	// MoveDisabled is true when NoMigrateEnv is set.
	MoveDisabled bool `json:"moveDisabled"`
	// K of Slots must answer; each slot lists method ids that can answer
	// for it (a spare key is a second id in a slot). Earlier format: k=1
	// and Touch ID alone.
	K       int            `json:"k"`
	Slots   [][]string     `json:"slots"`
	Methods []UnlockMethod `json:"methods"`
	// TouchID is whether Touch ID can be used on this Mac now (prompt-free):
	// available, not-available, locked-out or unknown. It is about the
	// sensor, not about any one key (see UnlockMethod.Usable).
	TouchID string `json:"touchID"`
	// OtherMethods is false while Touch ID is the only built-in method:
	// then recovery can bring back Touch ID, but a Mac where no Touch ID
	// key can be made has no method to recover to yet.
	OtherMethods bool `json:"otherMethods"`
	// Enrollable says, per method kind this build can register, "" when one
	// can be registered now, or why not. A kind missing here cannot be
	// registered from the app at all.
	Enrollable map[string]string `json:"enrollable"`
	// EnrollInfo is Enrollable with the full reason (for the details) and
	// whether this build cannot offer the kind at all ("Coming soon").
	EnrollInfo map[string]vaults.EnrollInfo `json:"enrollInfo"`
	// Primary is the method asked by default ("" means the rule's order);
	// another can be chosen for one request.
	Primary string `json:"primary"`
	// PreferredKey is the security key asked first ("" when there are none).
	PreferredKey string `json:"preferredKey"`
	// NeedsDefault is true when several kinds of method can answer and none is
	// set as the default (old data): the page asks the person to choose one.
	// The app never picks one itself.
	NeedsDefault bool `json:"needsDefault"`
	// Asks names the method a request asks by default ("Touch ID", "Mac
	// password"): the primary, else the rule's first. Empty when the rule
	// needs several methods, so no single one answers: say "authentication".
	Asks string `json:"asks"`
	// KindNames names every method kind the app knows, from the methods
	// themselves (or the core's names for kinds this build lacks), so the
	// UI never names a method on its own.
	KindNames map[string]string `json:"kindNames"`
}

// UnlockSettings reports the installation's unlock rule and, per method,
// whether it is in the rule and whether its key still works on this Mac.
// It asks nothing and shows no prompt.
func (e *Engine) UnlockSettings(ctx context.Context) (UnlockSettings, error) {
	if e == nil {
		return UnlockSettings{}, errors.New("engine: nil engine")
	}
	inst, ok, err := e.vaults.Installation()
	if err != nil {
		return UnlockSettings{}, err
	}
	if !ok {
		return UnlockSettings{}, vaults.ErrNoInstallation
	}
	out := UnlockSettings{MoveDisabled: moveDisabled(), TouchID: string(e.TouchIDAvailability(ctx)), KindNames: map[string]string{}}
	for _, k := range []string{vaults.MethodTouchID, vaults.MethodMacPassword, vaults.MethodFIDO2, vaults.MethodPasskey} {
		out.KindNames[k] = e.vaults.MethodName(k)
	}
	if !inst.UnlockRule {
		out.MoveOffered = !out.MoveDisabled
		out.K = 1
		out.Slots = [][]string{{vaults.MethodTouchID}}
		out.Methods = []UnlockMethod{{ID: vaults.MethodTouchID, Kind: vaults.MethodTouchID, Name: e.vaults.MethodName(vaults.MethodTouchID), InRule: true}}
		out.Asks = e.vaults.MethodName(vaults.MethodTouchID)
	} else {
		out.RuleFormat = true
		out.K, out.Slots = inst.Rule.K, inst.Rule.Slots
		out.Primary = inst.Rule.Primary
		out.PreferredKey = inst.Rule.Preferred
		out.Asks = e.askedName(inst)
		inRule := map[string]bool{}
		for _, slot := range inst.Rule.Slots {
			for _, id := range slot {
				inRule[id] = true
			}
		}
		for _, m := range inst.Rule.Methods {
			um := UnlockMethod{ID: m.ID, Kind: m.Kind, Name: e.vaults.MethodName(m.Kind), InRule: inRule[m.ID]}
			if m.Kind == vaults.MethodFIDO2 {
				um.Label, um.Added = m.Name, m.Added
			}
			out.Methods = append(out.Methods, um)
			if m.Kind != vaults.MethodTouchID {
				out.OtherMethods = true
			}
		}
	}
	if out.RuleFormat && out.K == 1 && len(out.Slots) == 1 {
		kinds := map[string]bool{}
		def := false
		for _, id := range out.Slots[0] {
			if id == out.Primary {
				def = true
			}
			for _, m := range out.Methods {
				if m.ID == id {
					kinds[m.Kind] = true
				}
			}
		}
		out.NeedsDefault = len(kinds) >= 2 && !def
	}
	// The usability check never fails the settings: without it the page
	// says the state is unknown rather than guessing.
	if usable, err := e.vaults.MethodsUsable(ctx); err == nil {
		for i := range out.Methods {
			if u, ok := usable[out.Methods[i].ID]; ok {
				u := u
				out.Methods[i].Usable = &u
			}
		}
	}
	out.EnrollInfo = e.vaults.EnrollableInfo(ctx)
	out.Enrollable = map[string]string{}
	for k, info := range out.EnrollInfo {
		out.Enrollable[k] = info.Reason
	}
	return out, nil
}

// AddUnlockMethod registers a new unlock method of kind for the whole app
// and makes it one more way to meet the rule (any one of them opens the
// master key, and so every vault; each vault keeps its own key and lock).
// It works for every kind that can register itself: the kind brings only
// its own enrolment. The current rule is met first with its own prompt, so
// nobody at an unlocked Mac can widen it unseen. A method that registers
// but cannot be added stays registered and "not in the rule".
func (e *Engine) AddUnlockMethod(ctx context.Context, kind, label string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if label == "" {
		label = "Credential Vault"
	}
	if vaults.AfterSetup(ctx) && e.vaults.SetupDraftPending() {
		// The wizard's backup key: added to what setup holds in memory.
		if label == "Credential Vault" {
			label = ""
		}
		fctx, done, err := e.beginUnlockFlow(ctx)
		if err != nil {
			return err
		}
		defer done()
		return e.vaults.AddToSetupDraft(fctx, kind, "", label)
	}
	if kind == vaults.MethodFIDO2 {
		// A security key has its own flow, apart from the other methods.
		if label == "Credential Vault" {
			label = ""
		}
		return e.AddSecurityKey(ctx, label)
	}
	st, err := e.UnlockSettings(ctx)
	if err != nil {
		return err
	}
	if why, ok := st.Enrollable[kind]; !ok {
		return fmt.Errorf("engine: %q cannot be registered here", kind)
	} else if why != "" {
		return fmt.Errorf("engine: %s cannot be set up on "+device.This+": %s", kind, why)
	}
	// Adding goes into the simple rule (any one method). Check that before
	// registering: a registration that then cannot join the rule would be
	// left unused, and for a passkey it already exists in the user's
	// passkeys.
	if !simpleRule(st) {
		return fmt.Errorf("engine: %s can only be added while any one method unlocks; change the rule with the full rule editor", kind)
	}
	if kind == vaults.MethodFIDO2 && (label == "" || label == "Credential Vault") {
		n := 0
		for _, m := range st.Methods {
			if m.Kind == kind {
				n++
			}
		}
		label = "Security key"
		if n > 0 {
			label = fmt.Sprintf("Security key %d", n+1)
		}
	}
	id := kind
	taken := st.Methods
	if kind == vaults.MethodTouchID || kind == vaults.MethodMacPassword {
		// One per Mac, with its plain id: an older stopped record of the kind is replaced.
		taken = nil
		for _, m := range st.Methods {
			if m.InRule {
				taken = append(taken, m)
			}
		}
	}
	for n := 2; ; n++ {
		if !hasMethod(taken, id) {
			break
		}
		id = fmt.Sprintf("%s-%d", kind, n)
	}
	// One flow with steps the screen shows; it can be cancelled from the
	// screen at any step, and then nothing is stored.
	ctx, done, err := e.beginUnlockFlow(ctx)
	if err != nil {
		return err
	}
	defer done()
	return e.vaults.AddMethod(ctx, "Add "+kind+" to how Credential Vault unlocks", kind, id, label)
}

// beginUnlockFlow starts the one add-method or setup flow that can run at
// a time: its context can be cancelled with [Engine.CancelUnlockFlow], and
// its steps are published as [EventUnlockStep].
func (e *Engine) beginUnlockFlow(ctx context.Context) (context.Context, func(), error) {
	return e.beginFlow(ctx, EventUnlockStep)
}

// beginFlow is beginUnlockFlow for a flow with its own event kind.
func (e *Engine) beginFlow(ctx context.Context, kind EventKind) (context.Context, func(), error) {
	e.flowMu.Lock()
	defer e.flowMu.Unlock()
	if e.flowCancel != nil {
		return nil, nil, errors.New("engine: another unlock change is in progress")
	}
	ctx, cancel := context.WithCancel(ctx)
	ctx = vaults.WithProgress(ctx, func(p vaults.Progress) {
		e.emit(Event{Kind: kind, Reason: p.Step, State: p.State, Error: p.Err})
	})
	if paced, _ := ctx.Value(pacingKey{}).(bool); paced {
		// The screen counts down before each touch and sends the go-ahead
		// ([Engine.ContinueUnlockFlow]); without one it goes on after a while.
		gate := make(chan struct{}, 1)
		e.flowGo = gate
		ctx = vaults.WithGate(ctx, (<-chan struct{})(gate))
		ctx = vaults.WithPacer(ctx, func(c context.Context, _ string) error {
			select {
			case <-gate:
				return nil
			case <-c.Done():
				return c.Err()
			case <-time.After(30 * time.Second):
				return nil
			}
		})
	}
	e.flowCancel = cancel
	return ctx, func() {
		e.flowMu.Lock()
		e.flowCancel, e.flowGo = nil, nil
		e.flowMu.Unlock()
		cancel()
	}, nil
}

// AddSecurityKey adds one more security key to a set-up installation: its own
// flow (confirm with the current method, plug in the new key, its PIN, two
// confirmations), published as [EventSecurityKeyStep] and cancellable. It is
// not part of setup.
func (e *Engine) AddSecurityKey(ctx context.Context, label string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	fctx, done, err := e.beginFlow(ctx, EventSecurityKeyStep)
	if err != nil {
		return err
	}
	defer done()
	return e.vaults.AddSecurityKey(fctx, label)
}

// WithAfterSetup marks an add as part of the setup wizard: it uses the master
// key setup kept in memory and does not ask the first key again.
func WithAfterSetup(ctx context.Context) context.Context { return vaults.WithAfterSetup(ctx) }

type pacingKey struct{}

// WithPacing asks the add-method and setup flows run under ctx to wait for
// the screen's go-ahead before each touch of a security key (a countdown that
// says why). Callers without a screen do not use it and are never held.
func WithPacing(ctx context.Context) context.Context {
	return context.WithValue(ctx, pacingKey{}, true)
}

// ContinueUnlockFlow is the screen's go-ahead for the touch a paced flow is
// waiting to ask for.
func (e *Engine) ContinueUnlockFlow() {
	if e == nil {
		return
	}
	e.flowMu.Lock()
	g := e.flowGo
	e.flowMu.Unlock()
	if g != nil {
		select {
		case g <- struct{}{}:
		default:
		}
	}
}

// CancelUnlockFlow cancels the add-method or setup flow in progress: a
// waiting key request or prompt ends, and nothing is stored.
func (e *Engine) CancelUnlockFlow() {
	if e == nil {
		return
	}
	e.flowMu.Lock()
	c := e.flowCancel
	e.flowMu.Unlock()
	if c != nil {
		c()
	}
}

// RemoveUnlockMethod unregisters a method (a security key) and takes it out
// of the rule in one change, after the current rule approves it. The rule
// keeps at least one method; the recovery code is not part of it.
func (e *Engine) RemoveUnlockMethod(ctx context.Context, id string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return e.vaults.RemoveMethod(ctx, "Remove "+id+" from how Credential Vault unlocks", id)
}

// RenameUnlockMethod changes a security key's name in the list.
// SetPreferredKey makes a security key the one asked first.
func (e *Engine) SetPreferredKey(ctx context.Context, id string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	return e.vaults.SetPreferredKey(ctx, id)
}

func (e *Engine) RenameUnlockMethod(ctx context.Context, id, name string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	return e.vaults.RenameMethod(ctx, id, name)
}

// simpleRule reports whether the installation uses the rule format with the
// simple rule (any one method of one slot), the only rule a method can be
// added to without the full rule editor.
func simpleRule(st UnlockSettings) bool {
	return st.RuleFormat && st.K == 1 && len(st.Slots) == 1
}

func hasMethod(ms []UnlockMethod, id string) bool {
	for _, m := range ms {
		if m.ID == id {
			return true
		}
	}
	return false
}

// SetPrimaryMethod makes a method of the rule the one asked by default
// ("" for the rule's order). It is approved like any change, and audited.
func (e *Engine) SetPrimaryMethod(ctx context.Context, id string) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	reason := "Ask the rule's methods in order"
	if id != "" {
		name := id
		if st, err := e.UnlockSettings(ctx); err == nil {
			for _, m := range st.Methods {
				if m.ID == id && m.Name != "" {
					name = m.Name
				}
			}
		}
		reason = "Make " + name + " the unlock method Credential Vault asks first"
	}
	return e.vaults.SetPrimary(ctx, reason, id)
}

// ErrMoveDisabled is returned by AdoptUnlockRule when NoMigrateEnv is set.
var ErrMoveDisabled = errors.New("engine: the move to the unlock settings is turned off (" + NoMigrateEnv + ")")

// AdoptUnlockRule moves the installation to the unlock rule format with
// one Touch ID prompt. Vault files and the recovery code do not change.
func (e *Engine) AdoptUnlockRule(ctx context.Context) error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	if moveDisabled() {
		return ErrMoveDisabled
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return e.vaults.AdoptUnlockRule(ctx)
}

// askedName names the method a request asks by default: the primary, else
// the rule's first; "" when the rule needs several methods. Before the rule
// format it is Touch ID.
func (e *Engine) askedName(inst vaults.Installation) string {
	if !inst.UnlockRule {
		return e.vaults.MethodName(vaults.MethodTouchID)
	}
	if inst.Rule.K != 1 {
		return ""
	}
	first := inst.Rule.Primary
	if first == "" && len(inst.Rule.Slots) > 0 && len(inst.Rule.Slots[0]) > 0 {
		first = inst.Rule.Slots[0][0]
	}
	for _, m := range inst.Rule.Methods {
		if m.ID == first {
			return e.vaults.MethodName(m.Kind)
		}
	}
	return ""
}

// approverName is askedName for the installation on disk now ("" when there
// is none yet).
func (e *Engine) approverName() string {
	inst, ok, err := e.vaults.Installation()
	if err != nil || !ok {
		return ""
	}
	return e.askedName(inst)
}
