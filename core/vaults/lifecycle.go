package vaults

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/dlebee/credential-vault/core/ports/sealer"
)

// Create adds a vault. Setup must already have saved the shared sign-in.
// Create asks for approval, because wrapping the new disk key requires
// the master key. The new vault is locked. Unlock opens it.
func (m *Manager) Create(ctx context.Context, name string, opt Options) (Created, error) {
	if err := m.ready(ctx); err != nil {
		return Created{}, err
	}
	if err := checkName(name); err != nil {
		return Created{}, err
	}
	opt, err := normalizeOptions(opt, m.max)
	if err != nil {
		return Created{}, fmt.Errorf("vaults: create %s: %w", name, err)
	}

	m.mu.Lock()
	id, err := loadIdentity(m.root)
	if err != nil {
		m.mu.Unlock()
		return Created{}, err
	}
	if _, err := loadVault(m.root, name); err == nil {
		m.mu.Unlock()
		return Created{}, fmt.Errorf("vaults: create %s: %w", name, ErrExists)
	} else if !errors.Is(err, ErrNotFound) {
		m.mu.Unlock()
		return Created{}, err
	}
	if id == nil {
		m.mu.Unlock()
		return Created{}, fmt.Errorf("vaults: create %s: %w", name, ErrNoSetup)
	}
	saved := *id
	m.mu.Unlock()

	master, _, err := m.approveMaster(ctx, &saved, name, createReason(name))
	if err != nil {
		m.noteApproval(installLog, name, "create", err)
		return Created{}, fmt.Errorf("vaults: create %s: %w", name, err)
	}
	defer wipe(master)
	if err := m.keepMaster(master, &saved); err != nil {
		m.noteApproval(installLog, name, "create", err)
		return Created{}, fmt.Errorf("vaults: create %s: %w", name, err)
	}

	sealed, err := newSealedDisk(master, name)
	if err != nil {
		return Created{}, fmt.Errorf("vaults: create %s: %w", name, err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	cur, err := loadIdentity(m.root)
	if err != nil {
		return Created{}, err
	}
	if !sameInstallation(cur, &saved) {
		return Created{}, fmt.Errorf("vaults: create %s: installation changed during approval", name)
	}
	if _, err := loadVault(m.root, name); err == nil {
		return Created{}, fmt.Errorf("vaults: create %s: %w", name, ErrExists)
	} else if !errors.Is(err, ErrNotFound) {
		return Created{}, err
	}
	if err := m.writeVault(name, opt, sealed); err != nil {
		return Created{}, err
	}
	return Created{Name: name}, nil
}

func (m *Manager) writeVault(name string, opt Options, sealed []byte) error {
	v := storedVault{
		Name:      name,
		Label:     opt.Label,
		Created:   m.now(),
		MemoryMB:  opt.MemoryMB,
		CPUs:      opt.CPUs,
		UnlockFor: opt.UnlockFor,
		DiskKey:   sealed,
	}
	if err := m.sealVault(context.Background(), &v, createReason(name)); err != nil {
		return err
	}
	if err := storeVault(m.root, v); err != nil {
		return err
	}
	if err := m.audit(name, name, AuditCreated, vaultFields(opt)); err != nil {
		os.RemoveAll(vaultDir(m.root, name))
		return err
	}
	return nil
}

func vaultFields(opt Options) map[string]string {
	return map[string]string{
		"memoryMB": fmt.Sprintf("%d", opt.MemoryMB),
		"cpus":     fmt.Sprintf("%d", opt.CPUs),
		"for":      opt.UnlockFor.String(),
	}
}

func newSealedDisk(master []byte, name string) ([]byte, error) {
	disk, err := randomKey()
	if err != nil {
		return nil, err
	}
	defer wipe(disk)
	return sealAES(master, disk, diskAAD(name))
}

// Destroy removes one vault after a fresh approval. The shared sign-in key,
// the master key, and the other vaults stay. reason is the Touch ID sentence.
func (m *Manager) Destroy(ctx context.Context, name, reason string) error {
	return m.DestroyAfter(ctx, name, reason, nil)
}

// DestroyAfter is Destroy with a hook: approved runs once the approval is
// given and before anything is removed. The engine stops the vault's
// machine there, so a refused approval leaves an open vault running.
func (m *Manager) DestroyAfter(ctx context.Context, name, reason string, approved func()) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	if err := checkName(name); err != nil {
		return err
	}
	if err := checkReason(reason); err != nil {
		return fmt.Errorf("vaults: destroy %s: %w", name, err)
	}
	m.mu.Lock()
	if _, err := loadVault(m.root, name); err != nil {
		m.mu.Unlock()
		return fmt.Errorf("vaults: destroy %s: %w", name, err)
	}
	m.mu.Unlock()

	if err := m.approve(ctx, name, reason); err != nil {
		m.noteApproval(name, name, "destroy", err)
		return fmt.Errorf("vaults: destroy %s: %w", name, err)
	}
	// What can still say no is asked before the hook: once the hook ran,
	// the vault's machine is stopped.
	m.mu.Lock()
	_, err := loadVault(m.root, name)
	if err == nil {
		_, err = m.logger(name)
	}
	m.mu.Unlock()
	if err != nil {
		return fmt.Errorf("vaults: destroy %s: %w", name, err)
	}
	if approved != nil {
		approved()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	// A failure from here on leaves a vault that is not removed and whose
	// machine is stopped: it is locked, and shown as locked.
	fail := func(err error) error {
		m.lockAfterStop(name)
		return err
	}
	if _, err := loadVault(m.root, name); err != nil {
		return fail(fmt.Errorf("vaults: destroy %s: %w", name, err))
	}
	if err := m.audit(name, name, AuditDestroyed, map[string]string{"cause": "destroy"}); err != nil {
		return fail(err)
	}
	if err := os.RemoveAll(vaultDir(m.root, name)); err != nil {
		return fail(fmt.Errorf("vaults: destroy %s: %w", name, err))
	}
	m.clearWindow(name)
	m.emit(Event{Kind: EventDestroyed, Name: name})
	return nil
}

// lockAfterStop closes name's window, if it has one, after a destroy that
// stopped its machine and then failed. The caller holds m.mu.
func (m *Manager) lockAfterStop(name string) {
	if m.windows[name] != nil {
		_ = m.finishLock(name, "destroy-failed")
	}
}

// DestroyAll removes every vault, the master key, the recovery wrap, and
// the sealer key, after a fresh approval. Audit logs are kept.
// reason is the Touch ID sentence. The dialog's vault field is empty,
// because the action is not for one vault.
func (m *Manager) DestroyAll(ctx context.Context, reason string) error {
	return m.DestroyAllAfter(ctx, reason, nil)
}

// DestroyAllAfter is DestroyAll with a hook: approved runs once the
// approval is given and before anything is removed.
func (m *Manager) DestroyAllAfter(ctx context.Context, reason string, approved func()) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	if err := checkReason(reason); err != nil {
		return fmt.Errorf("vaults: destroy all: %w", err)
	}
	m.mu.Lock()
	id, err := loadIdentity(m.root)
	if err != nil {
		m.mu.Unlock()
		return err
	}
	names, err := listNames(m.root)
	if err != nil {
		m.mu.Unlock()
		return err
	}
	if id == nil && len(names) == 0 {
		m.mu.Unlock()
		return fmt.Errorf("vaults: destroy all: %w", ErrNoInstallation)
	}
	m.mu.Unlock()

	if err := m.approve(ctx, "", reason); err != nil {
		m.noteApproval(installLog, "", "destroy-all", err)
		return fmt.Errorf("vaults: destroy all: %w", err)
	}
	// What can still say no is asked before the hook: once the hook ran,
	// every machine is stopped.
	m.mu.Lock()
	_, err = loadIdentity(m.root)
	if err == nil {
		_, err = listNames(m.root)
	}
	if err == nil {
		_, err = m.logger(installLog)
	}
	m.mu.Unlock()
	if err != nil {
		return fmt.Errorf("vaults: destroy all: %w", err)
	}
	if approved != nil {
		approved()
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	// A failure from here on leaves vaults that are not removed and whose
	// machines are stopped: they are locked, and shown as locked.
	fail := func(err error) error {
		open := make([]string, 0, len(m.windows))
		for name := range m.windows {
			open = append(open, name)
		}
		sort.Strings(open)
		for _, name := range open {
			m.lockAfterStop(name)
		}
		return err
	}
	id, err = loadIdentity(m.root)
	if err != nil {
		return fail(err)
	}
	names, err = listNames(m.root)
	if err != nil {
		return fail(err)
	}
	if id != nil && id.Sealer.ID != "" {
		ref := sealer.KeyRef{ID: id.Sealer.ID, Label: id.Sealer.Label}
		if err := m.sealer.Delete(ctx, ref); err != nil && !errors.Is(err, sealer.ErrUnknownKey) {
			return fail(fmt.Errorf("vaults: destroy all: delete sign-in key: %w", err))
		}
	}
	if id != nil {
		impl := m.methods()
		for _, r := range id.Methods {
			if meth, ok := impl[r.Kind]; ok {
				if err := meth.Forget(ctx, r); err != nil {
					return fail(fmt.Errorf("vaults: destroy all: delete %s key: %w", r.ID, err))
				}
			}
		}
	}
	m.dropBackup()
	var joined error
	for _, name := range names {
		if err := m.audit(name, name, AuditDestroyed, map[string]string{"cause": "destroy-all"}); err != nil {
			joined = errors.Join(joined, err)
			m.lockAfterStop(name)
			continue
		}
		if err := os.RemoveAll(vaultDir(m.root, name)); err != nil {
			joined = errors.Join(joined, fmt.Errorf("vaults: destroy %s: %w", name, err))
			m.lockAfterStop(name)
			continue
		}
		m.clearWindow(name)
		m.emit(Event{Kind: EventDestroyed, Name: name})
	}
	if err := os.Remove(identityPath(m.root)); err != nil && !errors.Is(err, os.ErrNotExist) {
		joined = errors.Join(joined, fmt.Errorf("vaults: destroy all: identity: %w", err))
	}
	m.keys.Clear()
	m.rulePin = nil
	m.ruledSeen.Store(false) // a new setup may follow
	if err := m.audit(installLog, "", AuditDestroyedAll, map[string]string{
		"vaults": fmt.Sprintf("%d", len(names)),
	}); err != nil {
		joined = errors.Join(joined, err)
	}
	return joined
}

func configureWindowReason(name string, d time.Duration) string {
	return "Change how long vault " + name + " stays open to " + human(d)
}

// Configure updates a vault's stored memory, CPUs, or unlock window.
// Memory and CPUs apply at the next unlock. Changing the unlock window
// asks Touch ID. A nil field is left unchanged.
func (m *Manager) Configure(ctx context.Context, name string, opt ConfigureOpts) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	if err := checkName(name); err != nil {
		return err
	}
	if opt.Label != nil {
		if err := checkLabel(*opt.Label); err != nil {
			return err
		}
	}

	m.mu.Lock()
	v, err := loadVault(m.root, name)
	if err != nil {
		m.mu.Unlock()
		return fmt.Errorf("vaults: configure %s: %w", name, err)
	}
	next := Options{MemoryMB: v.MemoryMB, CPUs: v.CPUs, UnlockFor: v.UnlockFor}
	if opt.MemoryMB != nil {
		next.MemoryMB = *opt.MemoryMB
	}
	if opt.CPUs != nil {
		next.CPUs = *opt.CPUs
	}
	if opt.UnlockFor != nil {
		next.UnlockFor = *opt.UnlockFor
	}
	max := m.max
	m.mu.Unlock()
	if m.testConfigureRead != nil {
		m.testConfigureRead()
	}

	if next.MemoryMB < MinMemoryMB || next.MemoryMB > MaxMemoryMB {
		return fmt.Errorf("vaults: configure %s: memory %d MB is outside %d-%d: %w", name, next.MemoryMB, MinMemoryMB, MaxMemoryMB, ErrOptions)
	}
	if next.CPUs < MinCPUs || next.CPUs > MaxCPUs {
		return fmt.Errorf("vaults: configure %s: cpus %d is outside %d-%d: %w", name, next.CPUs, MinCPUs, MaxCPUs, ErrOptions)
	}
	if _, err := resolveWindow(next.UnlockFor, max, false); err != nil {
		return fmt.Errorf("vaults: configure %s: %w", name, err)
	}

	windowChanged := opt.UnlockFor != nil && next.UnlockFor != v.UnlockFor
	if windowChanged {
		if err := m.approve(ctx, name, configureWindowReason(name, next.UnlockFor)); err != nil {
			m.noteApproval(name, name, "configure", err)
			return fmt.Errorf("vaults: configure %s: %w", name, err)
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	cur, err := loadVault(m.root, name)
	if err != nil {
		return fmt.Errorf("vaults: configure %s: %w", name, err)
	}
	if opt.MemoryMB != nil {
		cur.MemoryMB = next.MemoryMB
	}
	if opt.CPUs != nil {
		cur.CPUs = next.CPUs
	}
	// Only an approved window change touches a protected setting. Without
	// one the window and both MACs stay as they are in the file, whatever
	// it held when it was first read.
	if windowChanged {
		// The approval named the window only. The file is checked as it
		// is now, so shells found switched on without their MAC are not
		// carried along, and only the window is sealed. The approval put
		// the state key in memory.
		if err := m.verifyBeforeChange(cur); err != nil {
			return fmt.Errorf("vaults: configure %s: %w", name, err)
		}
		cur.UnlockFor = next.UnlockFor
		if err := m.sealWindow(ctx, &cur, configureWindowReason(name, next.UnlockFor)); err != nil {
			return fmt.Errorf("vaults: configure %s: %w", name, err)
		}
	}
	fields := vaultFields(Options{MemoryMB: cur.MemoryMB, CPUs: cur.CPUs, UnlockFor: cur.UnlockFor})
	if opt.Label != nil && *opt.Label != cur.Label {
		cur.Label = *opt.Label
		fields["label"] = cur.Label
	}
	if err := storeVault(m.root, cur); err != nil {
		return fmt.Errorf("vaults: configure %s: %w", name, err)
	}
	if err := m.audit(name, name, AuditConfigured, fields); err != nil {
		return err
	}
	if windowChanged {
		return m.shortenOpenWindow(name, next.UnlockFor, max)
	}
	return nil
}

// shortenOpenWindow brings an open vault's end in to now plus its new
// window when that is sooner: 12 minutes left with the window changed to 5
// leaves 5. A longer window never extends the current unlock; the next
// unlock uses it. The caller holds m.mu and has approved the change.
func (m *Manager) shortenOpenWindow(name string, d, max time.Duration) error {
	m.expireDue()
	w := m.windows[name]
	if w == nil {
		return nil
	}
	dur, err := resolveWindow(d, max, true)
	if err != nil {
		return fmt.Errorf("vaults: configure %s: %w", name, err)
	}
	until := m.now().Add(dur)
	if !until.Before(w.until) {
		return nil
	}
	if err := m.audit(name, name, AuditWindowShortened, map[string]string{"for": dur.String()}); err != nil {
		return err
	}
	m.arm(name, until)
	m.emit(Event{Kind: EventUnlocked, Name: name, Until: until})
	return nil
}

// SetMaxUnlock changes the app-wide cap. d must be 1h, 8h, or 24h.
// Open windows keep their current end. The next Unlock uses the new cap.
func (m *Manager) SetMaxUnlock(d time.Duration) error {
	if m == nil {
		return errors.New("vaults: nil manager")
	}
	if d == 0 {
		d = DefaultMaxUnlock
	}
	if !allowedMax(d) {
		return fmt.Errorf("vaults: max unlock %s: must be 1h, 8h, or 24h", d)
	}
	m.mu.Lock()
	m.max = d
	m.mu.Unlock()
	return nil
}

// SetReminderLead changes how long before lock the Reminder event fires.
// Zero turns the reminder off. Open windows are re-armed with the new lead.
func (m *Manager) SetReminderLead(d time.Duration) error {
	if m == nil {
		return errors.New("vaults: nil manager")
	}
	if d < 0 || d > maxUnlockCap {
		return fmt.Errorf("vaults: reminder lead %s is outside 0 to 24h", d)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lead = d
	now := m.now()
	for name, w := range m.windows {
		if w == nil || !now.Before(w.until) {
			continue
		}
		m.arm(name, w.until)
	}
	return nil
}
