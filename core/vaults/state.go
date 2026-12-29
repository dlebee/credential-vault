package vaults

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/statemac"
)

// The parts of vault.json that decide access are the unlock window and
// shells being on. Each carries a MAC made with the state key. Memory,
// CPUs and the label do not decide access and are not covered.
//
// Both MACs also cover which vault this is: a digest of its sealed disk
// key, which is made once when the vault is created and never written
// again. A MAC kept from a vault that was destroyed does not fit a new
// vault of the same name, so "shells on" or a long window from the old
// one cannot be put back on the new one. Within one vault a MAC it once
// had still fits: an earlier window of the same vault can be put back by
// a program that kept the file (nothing on disk counts changes).

func vaultFile(name string) string { return "vaults/" + name + "/vault.json" }

func windowLabel(name string) string { return vaultFile(name) + "#window" }
func shellsLabel(name string) string { return vaultFile(name) + "#shells" }

// vaultInstance names one creation of a vault.
func vaultInstance(v storedVault) string {
	sum := sha256.Sum256(v.DiskKey)
	return hex.EncodeToString(sum[:16])
}

// Instance names this creation of a vault, for a MAC that must not fit a
// later vault of the same name.
func (m *Manager) Instance(name string) (string, error) {
	if m == nil {
		return "", nil
	}
	v, err := loadVault(m.root, name)
	if err != nil {
		return "", err
	}
	return vaultInstance(v), nil
}

func windowData(v storedVault) []byte {
	return statemac.Fields("v2", v.Name, v.UnlockFor.String(), vaultInstance(v))
}

func shellsData(v storedVault) []byte {
	return statemac.Fields("v2", v.Name, "shells=on", vaultInstance(v))
}

// earlierWindowData and earlierShellsData are what the two MACs covered
// before they named the vault's creation. A MAC in that form counts only
// while the installation's settings wait to be confirmed (an update from a
// release that wrote it): confirming seals every vault in the present
// form, and from then on the earlier form is refused like any other MAC
// that does not match.
func earlierWindowData(v storedVault) []byte {
	return statemac.Fields(v.Name, v.UnlockFor.String())
}

func earlierShellsData(v storedVault) []byte {
	return statemac.Fields(v.Name, "shells=on")
}

// verifySetting checks one protected setting of a vault. It is
// [statemac.Keyring.Verify] that also takes the earlier form of the MAC
// while the installation is not adopted.
func (m *Manager) verifySetting(vault, file, label string, data, earlier []byte, mac string) error {
	err := m.keys.Check(label, data, mac)
	if errors.Is(err, statemac.ErrMismatch) && !m.keys.Adopted() && m.keys.Check(label, earlier, mac) == nil {
		err = nil
	}
	switch {
	case err == nil:
		m.keys.ClearRefused([]string{file})
		return nil
	case errors.Is(err, statemac.ErrNoKey):
		return err
	}
	return m.keys.Refuse(vault, file, err)
}

func (m *Manager) verifyWindow(v storedVault) error {
	return m.verifySetting(v.Name, vaultFile(v.Name), windowLabel(v.Name), windowData(v), earlierWindowData(v), v.WindowMAC)
}

func (m *Manager) verifyShells(v storedVault) error {
	return m.verifySetting(v.Name, vaultFile(v.Name)+" (shells)", shellsLabel(v.Name), shellsData(v), earlierShellsData(v), v.ShellsMAC)
}

// Keys returns the state keyring this manager feeds.
func (m *Manager) Keys() *statemac.Keyring {
	if m == nil {
		return nil
	}
	return m.keys
}

// sealVault sets v's MACs for its current window and shells switch. When
// the key is not in memory and the installation has adopted MACs, it
// asks Touch ID with reason.
func (m *Manager) sealVault(ctx context.Context, v *storedVault, reason string) error {
	if err := m.sealWindow(ctx, v, reason); err != nil {
		return err
	}
	return m.sealShells(ctx, v, reason)
}

// sealWindow sets v's MAC for its current window and nothing else.
func (m *Manager) sealWindow(ctx context.Context, v *storedVault, reason string) error {
	mac, err := m.keys.Seal(ctx, windowLabel(v.Name), windowData(*v), reason)
	if err != nil {
		return err
	}
	v.WindowMAC = mac
	return nil
}

// sealShells sets v's MAC for shells being on (none when they are off)
// and nothing else.
func (m *Manager) sealShells(ctx context.Context, v *storedVault, reason string) error {
	v.ShellsMAC = ""
	if !v.Shells {
		return nil
	}
	mac, err := m.keys.Seal(ctx, shellsLabel(v.Name), shellsData(*v), reason)
	if err != nil {
		return err
	}
	v.ShellsMAC = mac
	return nil
}

// verifyBeforeChange checks v, as just read again after an approval,
// before one of its protected settings is changed and sealed: an approval
// names one setting and must not make the other one, as found on disk,
// count. A file that cannot be checked because no key is in memory is
// refused once the installation MACs its files; before that, files are
// not checked yet.
func (m *Manager) verifyBeforeChange(v storedVault) error {
	err := m.verifyVault(v)
	if errors.Is(err, statemac.ErrNoKey) && !m.keys.Adopted() {
		return nil
	}
	return err
}

// verifyVault checks v's MACs. ErrNoKey is returned when the key is not
// in memory; a refused file is reported and returned as a
// *statemac.RefusedError.
func (m *Manager) verifyVault(v storedVault) error {
	if err := m.verifyWindow(v); err != nil {
		return err
	}
	if v.Shells {
		if err := m.verifyShells(v); err != nil {
			return err
		}
	}
	return nil
}

// VerifyVault checks the stored settings of vault name with the state key.
func (m *Manager) VerifyVault(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	m.mu.Lock()
	v, err := loadVault(m.root, name)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	return m.verifyVault(v)
}

// unlockState is the keyring's unlocker: an approval by the unlock rule
// that unwraps the master key and keeps the state key. It approves an
// action, so a method that cannot show the reason is confirmed first.
func (m *Manager) unlockState(ctx context.Context, reason string) error {
	return m.approveState(ctx, "", reason, nil, false)
}

// TrustInfo is what the person is asked to trust when the files on disk
// are trusted as they are.
type TrustInfo struct {
	// Rule is the unlock rule in identity.json as it is now, in words:
	// "Touch ID only", "Touch ID and security key". The question shown to
	// the person must name it: a rule that another program put back in
	// place of a stricter one is then in front of them.
	Rule string
	// FirstRun is true when there is no vault at all: nothing depends on
	// the rule yet.
	FirstRun bool
	// Held is true when this app already holds identity.json to a rule
	// (it accepted or wrote one since it started). Trusting then needs
	// that same rule; see [Manager.ApproveTrust].
	Held bool

	rule []byte
}

// TrustInfo describes what [Manager.ApproveTrust] would trust now.
func (m *Manager) TrustInfo() (TrustInfo, error) {
	if m == nil {
		return TrustInfo{}, errors.New("vaults: nil manager")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	id, err := loadIdentity(m.root)
	if err != nil {
		return TrustInfo{}, err
	}
	if id == nil {
		return TrustInfo{}, ErrNoInstallation
	}
	names, err := listNames(m.root)
	if err != nil {
		return TrustInfo{}, err
	}
	return TrustInfo{
		Rule:     ruleWords(m.methods(), id),
		FirstRun: len(names) == 0,
		Held:     m.rulePin != nil,
		rule:     ruleData(id),
	}, nil
}

// ruleWords says an unlock rule in words for a prompt: "Touch ID only",
// "Touch ID or security key", "Touch ID and security key", "any 2 of:
// Touch ID; security key; iPhone passkey".
func ruleWords(impl map[string]Method, id *identityDisk) string {
	if !id.ruled() {
		return kindName(impl, MethodTouchID) + " only"
	}
	slots := make([]string, 0, len(id.Rule.Slots))
	for _, s := range id.Rule.Slots {
		var names []string
		seen := map[string]bool{}
		for _, o := range s.Options {
			rec, _ := findMethod(id.Methods, o.Method)
			n := kindName(impl, rec.Kind)
			if !seen[n] {
				seen[n] = true
				names = append(names, n)
			}
		}
		slots = append(slots, strings.Join(names, " or "))
	}
	switch {
	case len(slots) == 1 && !strings.Contains(slots[0], " or "):
		return slots[0] + " only"
	case len(slots) == 1:
		return slots[0]
	case id.Rule.K == len(slots):
		for i, s := range slots {
			if strings.Contains(s, " or ") {
				slots[i] = "(" + s + ")"
			}
		}
		return strings.Join(slots, " and ")
	}
	return fmt.Sprintf("any %d of: %s", id.Rule.K, strings.Join(slots, "; "))
}

// errRuleNotHeld is returned when the files are to be trusted while this
// app holds identity.json to another rule than the one in the file.
var errRuleNotHeld = errors.New("vaults: the unlock rule in identity.json is not the one Credential Vault has been using since it started, so it is not trusted from here. Quit and reopen Credential Vault to review it")

// ApproveTrust asks the person, with reason, to trust the files on disk as
// they are, by meeting the unlock rule in identity.json. It is the one
// approval that does not need that rule to carry a record: the caller
// seals everything right after (AdoptVaults), and the rule that was met is
// the one identity.json is held to from here on. vault is the vault the
// question came up for, or "".
//
// info is what the caller showed: reason must name info.Rule. When the
// rule in the file is no longer that one, nothing is asked. When this app
// already holds identity.json to a rule, only that rule can be trusted
// here: a rule changed while the app runs is not made good by an approval
// under the changed rule itself. Quitting and reopening shows it to the
// person through this same question. The master key must be the one in
// use, and before one is in use it must open every vault on disk.
func (m *Manager) ApproveTrust(ctx context.Context, vault, reason string, info TrustInfo) error {
	if info.rule == nil {
		return errors.New("vaults: trust: no rule was shown")
	}
	return m.approveState(ctx, vault, reason, info.rule, true)
}

// ApproveWithMaster is [Manager.ApproveTrust] for a caller that did not
// read [Manager.TrustInfo] first: the rule trusted is the one in the file
// when the prompt opens. Prefer ApproveTrust, which ties the approval to
// the rule the person was shown.
func (m *Manager) ApproveWithMaster(ctx context.Context, reason string) error {
	return m.approveState(ctx, "", reason, nil, true)
}

// approveState asks the unlock rule with reason by rebuilding the master
// key, and keeps the state key. With trust it is the approval that trusts
// the files as they are (see ApproveTrust; shown is the rule the caller
// showed, when it showed one); without, the rule must check out like for
// any approval.
func (m *Manager) approveState(ctx context.Context, vault, reason string, shown []byte, trust bool) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	if err := checkReason(reason); err != nil {
		return err
	}
	m.mu.Lock()
	id, err := loadIdentity(m.root)
	pin := m.rulePin
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if id == nil {
		return statemac.ErrNoInstallation
	}
	if id.ruled() {
		m.ruledSeen.Store(true)
	}
	if trust {
		if shown != nil && !bytes.Equal(shown, ruleData(id)) {
			return errors.New("vaults: trust: the unlock rule in identity.json changed after it was shown")
		}
		if pin != nil && !bytes.Equal(pin, ruleData(id)) {
			return errRuleNotHeld
		}
	}
	master, used, err := m.approveMaster(ctx, id, vault, reason)
	if err != nil {
		m.noteApproval(installLog, vault, "approve", err)
		return err
	}
	defer wipe(master)
	// This approval may be the one that decides the state key until the
	// app quits. A key that does not open this installation's vaults is
	// not kept: identity.json and its key files were swapped for another
	// program's, and its key would then be the one every file is checked
	// with.
	if !m.keys.HasKey() {
		if err := m.opensVaults(master); err != nil {
			m.noteApproval(installLog, vault, "approve", err)
			return err
		}
	}
	checked := id
	if trust {
		checked = nil
	}
	if err := m.keepMaster(master, checked); err != nil {
		m.noteApproval(installLog, vault, "approve", err)
		return err
	}
	if trust {
		// The person just met this rule to trust the files as they are:
		// it is the one identity.json is held to from here on.
		m.mu.Lock()
		if m.rulePin == nil {
			m.pinRule(id)
		} else if !bytes.Equal(m.rulePin, ruleData(id)) {
			m.mu.Unlock()
			return errRuleNotHeld
		}
		m.mu.Unlock()
		if id.ruled() {
			m.ruledSeen.Store(true)
		}
	}
	return m.auditApproved(vault, used)
}

// opensVaults fails with errOtherKey unless master opens the disk key of
// every vault on disk. A vault whose file cannot be read is passed over:
// it cannot say anything. With no vault there is nothing to check
// against, and the first approval decides the key as before.
func (m *Manager) opensVaults(master []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	names, err := listNames(m.root)
	if err != nil {
		return err
	}
	for _, name := range names {
		v, err := loadVault(m.root, name)
		if err != nil {
			continue
		}
		disk, err := openAES(master, v.DiskKey, diskAAD(name))
		wipe(disk)
		if err != nil {
			return errOtherKey
		}
	}
	return nil
}

// keepMaster feeds a freshly opened master key to the keyring, checks the
// installation's adopted mark with it, and checks the rule record of
// used, the identity that opened the key (nil when the recovery code
// opened it, or when the files are being trusted as they are).
//
// It fails, and the caller must stop, when the key is not the one already
// in memory: the first approval since the app started decides the state
// key, and identity.json has nothing else to vouch for it.
func (m *Manager) keepMaster(master []byte, used *identityDisk) error {
	if err := m.keys.SetMaster(master); err != nil {
		if errors.Is(err, statemac.ErrOtherKey) {
			return errOtherKey
		}
		return err
	}
	// An identity in the rule format opened the key in use: from here on
	// this app never goes back to the format before rules.
	m.noteRuled(used)
	m.mu.Lock()
	id, err := loadIdentity(m.root)
	m.mu.Unlock()
	if err == nil && id != nil && id.StateMark != "" {
		if err := m.keys.CheckAdoptedMark(id.StateMark); err != nil && !errors.Is(err, statemac.ErrNoKey) {
			// A mark this key did not make: say so.
			_ = m.keys.Refuse("", "identity.json", err)
		}
	}
	return m.checkRule(used)
}

// AdoptVaults writes MACs for every vault's current settings and for the
// unlock rule in identity.json, with its methods' records. The state key
// must be in memory, and the rule must be the one an approval that asked
// to trust the files as they are just went through ([Manager.ApproveTrust]):
// the engine calls it only right after one.
//
// When identity.json has no rule record that checks out, its method
// records are from before they named their keys: the ones without a public
// key or a MAC get them here (see methodrecord.go).
func (m *Manager) AdoptVaults() ([]string, error) {
	if !m.keys.HasKey() {
		return nil, statemac.ErrNoKey
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	id, err := loadIdentity(m.root)
	if err != nil {
		return nil, err
	}
	if id != nil {
		// Only the rule an approval just went through is sealed.
		if m.rulePin == nil {
			return nil, errors.New("vaults: no approval asked to trust the unlock rule in identity.json, so it is not recorded")
		}
		if err := m.heldRule(id); err != nil {
			return nil, err
		}
	}
	names, err := listNames(m.root)
	if err != nil {
		return nil, err
	}
	var done []string
	for _, name := range names {
		v, err := loadVault(m.root, name)
		if err != nil {
			return done, err
		}
		if err := m.sealVault(context.Background(), &v, "unused"); err != nil {
			return done, err
		}
		if err := storeVault(m.root, v); err != nil {
			return done, err
		}
		done = append(done, vaultFile(name))
	}
	// The unlock rule, as it is now, with the rest.
	if id != nil {
		if m.ruleRecordOf(id) != recordValid {
			m.fillKeys(id)
			if err := m.vouchUnmarked(id); err != nil {
				return done, err
			}
		}
		if err := m.sealRule(id); err != nil {
			return done, err
		}
		if err := storeIdentity(m.root, id); err != nil {
			return done, err
		}
		m.pinRule(id)
		m.noteRuled(id)
		m.keys.ClearRefused([]string{ruleFile})
		done = append(done, "identity.json")
	}
	return done, nil
}

// MarkAdopted records in identity.json that this installation MACs its
// state files, and marks the keyring adopted. The key must be in memory.
func (m *Manager) MarkAdopted() error {
	mark, err := m.keys.AdoptedMark()
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	id, err := loadIdentity(m.root)
	if err != nil {
		return err
	}
	if id == nil {
		return fmt.Errorf("vaults: mark adopted: %w", ErrNoInstallation)
	}
	id.StateMark = mark
	if err := storeIdentity(m.root, id); err != nil {
		return err
	}
	m.noteRuled(id)
	m.keys.SetAdopted(true)
	m.keys.ClearRefused([]string{"identity.json"})
	return nil
}

// AdoptedBefore reports whether the install log already holds a
// state.adopted entry (setup writes one). It is history for the screen
// only: the log is a file like the others, so nothing is decided from it
// and the question asked does not get milder when it is gone.
func (m *Manager) AdoptedBefore() (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, err := m.logger(installLog)
	if err != nil {
		return false, err
	}
	entries, err := l.Query(audit.Filter{Kind: statemac.KindAdopted}, 1)
	if err != nil {
		return false, err
	}
	return len(entries) > 0, nil
}

// Audit appends an entry to vault's log, or the installation log when
// vault is empty.
func (m *Manager) Audit(vault, kind string, fields map[string]string) error {
	dir := vault
	if dir == "" {
		dir = installLog
	}
	return m.note(dir, vault, kind, fields)
}
