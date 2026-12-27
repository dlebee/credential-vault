// Package vaults is the Mac-side lifecycle of credential vaults.
//
// One master key opens every vault: each vault has its own random disk
// key, sealed by that master key, and its own lock window. The global
// unlock rule (rule.go) says which methods open the master key: any K of
// its slots, Touch ID alone at first. Earlier installations had one Secure
// Enclave key wrap the master key directly; AdoptUnlockRule moves them
// (migrate.go). A recovery code wraps the master key a second time and is
// shown only when it is created. Unlock returns a vault's disk key only
// after a fresh approval.
package vaults

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/fido2"
	"github.com/dlebee/credential-vault/core/ports/passkey"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/statemac"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// SealerLabel is the label of the single sign-in key. Touch ID shows
	// the caller's reason; this label is what the sealer records as the
	// key's name, not the individual vault.
	SealerLabel = "credential-vault"

	// DefaultMemoryMB and DefaultCPUs size a vault when Options leaves them zero.
	DefaultMemoryMB = 2048
	DefaultCPUs     = 2

	// MinMemoryMB and MaxMemoryMB bound Options.MemoryMB. Zero means the default.
	MinMemoryMB = 512
	MaxMemoryMB = 32768

	// MinCPUs and MaxCPUs bound Options.CPUs. Zero means the default.
	MinCPUs = 1
	MaxCPUs = 16

	// DefaultUnlockFor is the per-vault window when Options.UnlockFor is zero.
	DefaultUnlockFor = 15 * time.Minute

	// DefaultMaxUnlock is the app-wide cap when Config.MaxUnlock is zero.
	// A vault's own window cannot be longer than this unless the app sets
	// a higher cap. The settings screen offers 1 hour, 8 hours, and 24 hours.
	DefaultMaxUnlock = 8 * time.Hour

	// DefaultReminderLead is how long before a lock the Reminder event fires
	// when Config.ReminderLead is zero.
	DefaultReminderLead = 2 * time.Minute

	installLog   = "_install"
	eventBuffer  = 64
	maxUnlockCap = 24 * time.Hour
)

// Allowed per-vault windows, matching the vault settings screen:
// 1, 2, 3, 4, 5, 7, 10, 15, 20, 25 and 30 minutes, 1 h, 1 h 30 and 2 h.
var unlockWindows = [...]time.Duration{
	time.Minute,
	2 * time.Minute,
	3 * time.Minute,
	4 * time.Minute,
	5 * time.Minute,
	7 * time.Minute,
	10 * time.Minute,
	15 * time.Minute,
	20 * time.Minute,
	25 * time.Minute,
	30 * time.Minute,
	time.Hour,
	90 * time.Minute,
	2 * time.Hour,
}

// Allowed app-wide caps, matching the general settings screen.
var maxUnlocks = [...]time.Duration{
	time.Hour,
	8 * time.Hour,
	24 * time.Hour,
}

// Audit record kinds. Fields never contain key material or a recovery code.
const (
	AuditCreated         = "vault.created"
	AuditUnlocked        = "vault.unlocked"
	AuditLocked          = "vault.locked"
	AuditKeptOpen        = "vault.kept-open"
	AuditDestroyed       = "vault.destroyed"
	AuditDestroyedAll    = "vaults.destroyed"
	AuditApprovalRefused = "approval.refused"
	AuditUnlockFailed    = "vault.unlock-failed"
	// AuditUnlocking: the key was released to open the disk; Opened or
	// AbortUnlock follows with the outcome.
	AuditUnlocking        = "vault.unlocking"
	AuditRecoveryCreated  = "recovery.created"
	AuditRecoveryRotated  = "recovery.rotated"
	AuditRecoveryUsed     = "recovery.used"
	AuditRecoveryRejected = "recovery.rejected"
	AuditRecovered        = "vault.recovered"
	AuditConfigured       = "vault.configured"
	// AuditWindowShortened: a shorter unlock window brought an open vault's
	// end in. Fields: for (the time left now).
	AuditWindowShortened = "vault.window-shortened"
	// AuditShells records the Allow shells switch: fields allow=true|false.
	AuditShells = "vault.shells"
	// AuditUnlockRuleAdopted records the move to the unlock rule format.
	AuditUnlockRuleAdopted = "unlock.rule-adopted"
	// AuditUnlockRuleSet records a new unlock rule: fields from, to.
	AuditUnlockRuleSet = "unlock.rule-set"
)

var (
	// ErrExists means a vault with that name is already on disk.
	ErrExists = errors.New("vault already exists")
	// ErrNotFound means no vault with that name is on disk.
	ErrNotFound = errors.New("no such vault")
	// ErrNotApproved means a fresh biometric prompt was not approved.
	// Unlock reports the sealer's own not-approved error, which is this
	// same value, so errors.Is matches either package.
	ErrNotApproved = sealer.ErrNotApproved
	// ErrBadName means the name is not [a-z0-9-] of length 1 to 32.
	ErrBadName = errors.New("invalid vault name")
	// ErrWindow means a duration is not one of the five unlock windows.
	ErrWindow = errors.New("unlock window must be 1, 2, 3, 4, 5, 7, 10, 15, 20, 25 or 30 minutes, 1 hour, 1 hour 30 minutes or 2 hours")
	// ErrAboveMax means a requested window is longer than the app-wide cap.
	ErrAboveMax = errors.New("unlock window is longer than the app maximum")
	// ErrOptions means memory or CPU is outside the accepted range.
	ErrOptions = errors.New("invalid vault options")
	// ErrLocked means KeepOpen was asked of a vault that is not open.
	ErrLocked = errors.New("vault is locked")
	// ErrMalformedCode means the recovery code is empty, the wrong length,
	// has a character that is not a recovery symbol, or fails its checksum.
	ErrMalformedCode = errors.New("recovery code is not valid")
	// ErrWrongCode means the code is well formed and is not this Mac's code.
	ErrWrongCode = errors.New("recovery code is not the one for this Mac")
	// ErrSealed means a wrapped key failed authentication.
	ErrSealed = errors.New("sealed data rejected")
	// ErrNoInstallation means there is no sign-in to recover or destroy.
	ErrNoInstallation = errors.New("there is no installation")
	// ErrNoSetup means Create was asked before Setup saved the recovery code.
	ErrNoSetup = errors.New("finish setup first")
)

// SetupFinishReason is the Touch ID sentence Setup uses to prove the
// sign-in key works after the recovery code is confirmed.
const SetupFinishReason = "Finish setting up Credential Vault"

// State is whether a vault's unlock window is open.
type State string

const (
	// StateLocked means the vault's window is closed.
	StateLocked State = "locked"
	// StateOpen means the vault's window is open until Vault.OpenUntil.
	StateOpen State = "open"
)

// EventKind is the kind of an [Event].
type EventKind string

const (
	// EventUnlocked means a vault's window opened or was extended.
	EventUnlocked EventKind = "unlocked"
	// EventReminder means the window will lock after the reminder lead.
	EventReminder EventKind = "reminder"
	// EventLocked means the window closed because the user locked it,
	// it expired, or recovery closed it.
	EventLocked EventKind = "locked"
	// EventDestroyed means the vault's folder was removed.
	EventDestroyed EventKind = "destroyed"
)

// Event is one lifecycle notification.
type Event struct {
	// Kind is Unlocked, Reminder, Locked, or Destroyed.
	Kind EventKind
	// Name is the vault the event is about.
	Name string
	// Time is the clock's UTC time when the event was emitted.
	Time time.Time
	// Until is the window end for Unlocked and Reminder, and the window
	// that just ended for Locked. It is zero for Destroyed.
	Until time.Time
}

// Vault is one vault's public description. It contains no key material.
type Vault struct {
	// Name is the vault's key: its directory name, used in exported file
	// names, commands and the audit log. It never changes.
	Name string
	// Label is the display name the app shows. Empty means Name. It can
	// be changed at any time.
	Label string
	// Created is when Create wrote the vault, in UTC.
	Created time.Time
	// MemoryMB is the guest memory in mebibytes, stored for the next boot.
	MemoryMB int
	// CPUs is the guest CPU count, stored for the next boot.
	CPUs int
	// UnlockFor is the vault's own window, before the app-wide cap.
	UnlockFor time.Duration
	// State is Locked, or Open while OpenUntil is in the future.
	State State
	// OpenUntil is the end of the current window. It is zero when State is Locked.
	OpenUntil time.Time
	// Shells is true when interactive shells are allowed in this vault.
	Shells bool
}

// Options is the per-vault configuration captured by [Manager.Create].
// Zero MemoryMB, CPUs, or UnlockFor select the defaults.
type Options struct {
	// MemoryMB is the guest memory in mebibytes, from 512 to 32768.
	MemoryMB int
	// CPUs is the guest CPU count, from 1 to 16.
	CPUs int
	// UnlockFor is one of the unlock windows and must not exceed the app-wide cap.
	UnlockFor time.Duration
	// Label is the display name. Empty shows the key. See [checkLabel].
	Label string
}

// ConfigureOpts is a partial update of a vault's stored settings.
// A nil field is left unchanged. Memory and CPUs apply at the next unlock.
// Changing UnlockFor asks Touch ID.
type ConfigureOpts struct {
	MemoryMB  *int
	CPUs      *int
	UnlockFor *time.Duration
	// Label sets the display name; "" goes back to showing the key. It
	// does not ask Touch ID: the key, files and rules stay the same.
	Label *string
}

// MaxLabel is the longest display name, in bytes.
const MaxLabel = 64

// checkLabel accepts an empty label or up to MaxLabel bytes of printable
// UTF-8 with no leading or trailing space.
func checkLabel(s string) error {
	if s == "" {
		return nil
	}
	if len(s) > MaxLabel || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return fmt.Errorf("vaults: display name must be 1 to %d characters with no leading or trailing space: %w", MaxLabel, ErrOptions)
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return fmt.Errorf("vaults: display name contains a control character: %w", ErrOptions)
		}
	}
	return nil
}

// Created is the result of [Manager.Create].
type Created struct {
	// Name is the vault that was created.
	Name string
	// RecoveryCode is unused. Setup shows the recovery code; Create never
	// returns it.
	RecoveryCode string
}

// Installation describes the shared sign-in. It contains no key material.
type Installation struct {
	// Created is when the sign-in was first written, in UTC.
	Created time.Time
	// RecoveryCreated is when the current recovery code was sealed, in UTC.
	RecoveryCreated time.Time
	// Vaults is how many vault folders are on disk.
	Vaults int
	// UnlockRule is true once the installation uses the unlock rule
	// format; false means Touch ID alone wraps the master key (version 1)
	// and [Manager.AdoptUnlockRule] can move it.
	UnlockRule bool
	// Rule describes the unlock rule when UnlockRule is true.
	Rule RuleInfo
}

// Clock is the time source. AfterFunc must not call f before AfterFunc
// returns; [time.AfterFunc] and [WallClock] follow that. f runs later,
// and it may call back into the [Manager].
type Clock interface {
	Now() time.Time
	AfterFunc(d time.Duration, f func()) Timer
}

// Timer cancels a callback scheduled by [Clock.AfterFunc].
// *time.Timer implements Timer.
type Timer interface {
	Stop() bool
}

// WallClock is the process clock.
var WallClock Clock = wallClock{}

type wallClock struct{}

func (wallClock) Now() time.Time { return time.Now() }

func (wallClock) AfterFunc(d time.Duration, f func()) Timer {
	return time.AfterFunc(d, f)
}

// Config opens a [Manager].
type Config struct {
	// Root is an absolute directory. The app uses ~/.cv.
	Root string
	// Sealer wraps the master key. Unwrap is the Touch ID prompt for
	// Unlock, a later Create, and NewRecoveryCode.
	Sealer sealer.Sealer
	// Approver is the Touch ID prompt for KeepOpen, Destroy, and DestroyAll.
	Approver biometric.Approver
	// ApprovalConfirm shows an approval's reason before a method that
	// cannot show it is asked (see [ApprovalConfirm]). Nil means such
	// methods cannot approve actions; they still unlock.
	ApprovalConfirm ApprovalConfirm
	// Clock is the time source. Nil means [WallClock].
	Clock Clock
	// MaxUnlock caps every window. Zero means [DefaultMaxUnlock].
	// It must be 1 hour, 8 hours, or 24 hours.
	MaxUnlock time.Duration
	// ReminderLead is how long before lock the Reminder event fires.
	// Zero means [DefaultReminderLead]. A lead at least as long as the
	// window suppresses the reminder for that window.
	ReminderLead time.Duration
	// Keys receives the state key each time Touch ID unwraps the master
	// key, and authenticates each vault's window and shells switch. Nil
	// makes a private keyring.
	Keys *statemac.Keyring
	// Passkey creates and asserts passkeys. Nil means the "passkey" unlock
	// method is not built in on this machine. PasskeyRP is the relying party
	// domain every passkey is registered for; empty keeps registration off.
	Passkey   passkey.Passkey
	PasskeyRP string
	// SecurityKeys talks to FIDO2 security keys. Nil means the "fido2"
	// unlock method is not built in on this machine.
	SecurityKeys fido2.Token
	// SecurityKeyPIN asks the user for a key's PIN, only when the key has one.
	SecurityKeyPIN fido2.PINFunc
	// MacPassword makes the keys of the Mac password unlock method; they are
	// then used through Sealer. Nil means the "macpassword" method is not
	// built in on this machine.
	MacPassword sealer.PasswordKeys
	// TouchID reports the Touch ID sensor without a prompt, so Touch ID can
	// be offered as a method to add (or not, with the reason). Optional.
	TouchID biometric.Checker
}

// Manager is the vault lifecycle for one root directory.
//
// A Manager must not be copied. Two Managers must not share a root: the
// audit log allows one open writer.
type Manager struct {
	root   string
	sealer sealer.Sealer
	// approver asks the installation's unlock rule (ruleApprover);
	// touchApprover is the Touch ID approver it falls back to before the
	// installation uses the rule format. confirm shows an approval's reason
	// before a method that cannot show it.
	approver      biometric.Approver
	touchApprover biometric.Approver
	confirm       ApprovalConfirm
	// ruledSeen is set once this Manager saw the rule format; from then
	// on approvals never fall back to touchApprover (see ruleApprover).
	ruledSeen atomic.Bool
	clock     Clock
	max       time.Duration
	lead      time.Duration
	passkey   passkey.Passkey
	passkeyRP string
	secKeys   fido2.Token
	secKeyPIN fido2.PINFunc
	macPw     sealer.PasswordKeys
	// touchCheck reports the Touch ID sensor without a prompt (optional).
	touchCheck biometric.Checker

	mu        sync.Mutex
	windows   map[string]*window
	gen       uint64
	logs      map[string]*audit.Log
	events    chan Event
	settingUp bool
	// pending is a begun setup waiting for FinishSetup (setup.go).
	pending *pendingSetup
	// setupKeep is the master key kept after setup for the wizard's backup key.
	// draft is a wizard step finished but not written (see WithDeferredSetup).
	draft *setupDraft
	keys  *statemac.Keyring
	// rulePin is the unlock rule (ruleData) identity.json is held to while
	// the app runs, once one was accepted or written with the state key in
	// memory (rulerecord.go). Nil until then.
	rulePin []byte

	// proved holds, by sealer key id, the public key an approved unwrap
	// used since the app started (methodrecord.go).
	provedMu sync.Mutex
	proved   map[string]string

	// testMethods adds method kinds in this package's tests only.
	testMethods map[string]Method
	// testWriteIdentity, when set (tests only), runs instead of each write
	// of identity.json by writeIdentity and can make it fail.
	testWriteIdentity func(*identityDisk) error
	// testConfigureRead, when set (tests only), runs after Configure first
	// read vault.json and before it reads it again.
	testConfigureRead func()
}

type window struct {
	until  time.Time
	gen    uint64
	remind Timer
	lock   Timer
	// pending is the reason of an UnlockPending whose disk has not opened
	// yet; Opened records it on vault.unlocked.
	pending string
}

// Open prepares root and returns a manager. Existing vaults are locked:
// a new process does not keep the previous window, because the disk key
// was not saved and the guest is not running.
func Open(cfg Config) (*Manager, error) {
	root := filepath.Clean(cfg.Root)
	if !filepath.IsAbs(root) || root == string(filepath.Separator) {
		return nil, errors.New("vaults: root directory must be an absolute path")
	}
	if cfg.Sealer == nil {
		return nil, errors.New("vaults: sealer is nil")
	}
	if cfg.Approver == nil {
		return nil, errors.New("vaults: approver is nil")
	}
	max := cfg.MaxUnlock
	if max == 0 {
		max = DefaultMaxUnlock
	} else if !allowedMax(max) {
		return nil, fmt.Errorf("vaults: max unlock %s: must be 1h, 8h, or 24h", max)
	}
	lead := cfg.ReminderLead
	if lead == 0 {
		lead = DefaultReminderLead
	} else if lead < 0 || lead > maxUnlockCap {
		return nil, fmt.Errorf("vaults: reminder lead %s is outside 0 to 24h", lead)
	}
	clock := cfg.Clock
	if clock == nil {
		clock = WallClock
	}
	m := &Manager{
		root:          root,
		sealer:        cfg.Sealer,
		touchApprover: cfg.Approver,
		confirm:       cfg.ApprovalConfirm,
		secKeys:       cfg.SecurityKeys,
		secKeyPIN:     cfg.SecurityKeyPIN,
		clock:         clock,
		max:           max,
		lead:          lead,
		windows:       map[string]*window{},
		logs:          map[string]*audit.Log{},
		events:        make(chan Event, eventBuffer),
		keys:          cfg.Keys,
		passkey:       cfg.Passkey,
		passkeyRP:     cfg.PasskeyRP,
		macPw:         cfg.MacPassword,
		touchCheck:    cfg.TouchID,
	}
	if m.keys == nil {
		m.keys = statemac.New()
	}
	m.approver = ruleApprover{m}
	if id, err := loadIdentity(m.root); err == nil && id.ruled() {
		m.ruledSeen.Store(true)
	}
	if err := ensureTree(m.root); err != nil {
		return nil, err
	}
	// A damaged identity is reported by the calls that need it, as before.
	if id, err := loadIdentity(m.root); err == nil && id != nil && id.StateMark != "" {
		m.keys.SetAdopted(true)
	}
	m.keys.SetUnlocker(m.unlockState)
	return m, nil
}

// Events returns the lifecycle channel. The channel stays open for the
// life of the manager. A slow reader drops the newest event once 64 are
// waiting; the window itself still locks on time.
func (m *Manager) Events() <-chan Event {
	if m == nil {
		return nil
	}
	return m.events
}

// Installation reports the shared sign-in. The boolean is false when
// Setup has not run yet, or after DestroyAll.
func (m *Manager) Installation() (Installation, bool, error) {
	if m == nil {
		return Installation{}, false, errors.New("vaults: nil manager")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	id, err := loadIdentity(m.root)
	if err != nil {
		return Installation{}, false, err
	}
	if id == nil {
		return Installation{}, false, nil
	}
	names, err := listNames(m.root)
	if err != nil {
		return Installation{}, false, err
	}
	inst := Installation{
		Created:         id.Created,
		RecoveryCreated: id.Recovery.Created,
		Vaults:          len(names),
		UnlockRule:      id.ruled(),
	}
	if id.ruled() {
		inst.Rule = ruleInfo(id)
	}
	return inst, true, nil
}

// List returns every vault, sorted by name. An empty root is an empty slice.
func (m *Manager) List() ([]Vault, error) {
	if m == nil {
		return nil, errors.New("vaults: nil manager")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.expireDue()
	names, err := listNames(m.root)
	if err != nil {
		return nil, err
	}
	out := make([]Vault, 0, len(names))
	now := m.now()
	for _, name := range names {
		v, err := loadVault(m.root, name)
		if err != nil {
			return nil, err
		}
		item := vaultInfo(v)
		if w := m.windows[name]; w != nil && now.Before(w.until) {
			item.State = StateOpen
			item.OpenUntil = w.until
		}
		out = append(out, item)
	}
	return out, nil
}

func vaultInfo(v storedVault) Vault {
	return Vault{
		Name:      v.Name,
		Label:     v.Label,
		Created:   v.Created,
		MemoryMB:  v.MemoryMB,
		CPUs:      v.CPUs,
		UnlockFor: v.UnlockFor,
		State:     StateLocked,
		Shells:    v.Shells,
	}
}

// Unlock returns the vault's disk key and opens its window for d.
// d of zero uses the vault's own window, shortened to the app-wide cap
// when the cap was lowered after the vault was created. Any other d must
// be one of the offered windows and must not exceed the cap, or be whole
// minutes shorter than the vault's own window.
//
// The caller owns the returned slice and should wipe it. The manager does
// not keep a copy. reason is the Touch ID sentence, passed unchanged to
// the sealer.
//
// On an installation whose unlock settings carry no record this app can
// check (see [ErrNeedsTrust]) the key is still returned, and
// Keys().Adopted() is false after the call: the caller must not use the
// key before [Manager.ApproveTrust] succeeded, and gives up the unlock
// (AbortUnlock, or Lock) when it does not.
func (m *Manager) Unlock(ctx context.Context, name, reason string, d time.Duration) ([]byte, error) {
	return m.unlock(ctx, name, reason, d, AuditUnlocked)
}

// UnlockPending is Unlock for a caller that still has to open the disk:
// the key release is audited as vault.unlocking (before the key leaves,
// so an audit failure still stops it), and the caller then reports the
// outcome with Opened (vault.unlocked) or AbortUnlock (vault.unlock-failed,
// window closed). A failed open is never recorded as an unlock or as a
// lock by the user.
func (m *Manager) UnlockPending(ctx context.Context, name, reason string, d time.Duration) ([]byte, error) {
	return m.unlock(ctx, name, reason, d, AuditUnlocking)
}

// Opened records that the vault's disk opened after UnlockPending. A vault
// locked while it was starting has its lock recorded already; there is
// nothing more to record, and the caller stops the VM.
func (m *Manager) Opened(name string) error {
	if m == nil {
		return errors.New("vaults: nil manager")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	w := m.windows[name]
	if w == nil {
		return nil
	}
	// The same fields as Unlock's entry: the window and who asked and why.
	reason := w.pending
	w.pending = ""
	return m.audit(name, name, AuditUnlocked, unlockedFields(w.until.Sub(m.now()).Round(time.Second), reason))
}

// AbortUnlock closes the window UnlockPending opened when the disk did not
// open. It audits vault.unlock-failed with the stage and the error, not a
// lock, and emits Locked so the UI shows the vault closed.
func (m *Manager) AbortUnlock(name, stage string, cause error) error {
	if m == nil {
		return errors.New("vaults: nil manager")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	w := m.windows[name]
	if w == nil {
		return nil
	}
	until := w.until
	stopTimer(w.remind)
	stopTimer(w.lock)
	delete(m.windows, name)
	fields := map[string]string{"cause": "open", "stage": stage}
	if cause != nil {
		msg := []rune(cause.Error())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		fields["error"] = string(msg)
	}
	err := m.audit(name, name, AuditUnlockFailed, fields)
	m.emit(Event{Kind: EventLocked, Name: name, Until: until})
	return err
}

func (m *Manager) unlock(ctx context.Context, name, reason string, d time.Duration, action string) ([]byte, error) {
	if err := m.ready(ctx); err != nil {
		return nil, err
	}
	if err := checkName(name); err != nil {
		return nil, err
	}
	if err := checkReason(reason); err != nil {
		return nil, fmt.Errorf("vaults: unlock %s: %w", name, err)
	}

	m.mu.Lock()
	m.expireDue()
	id, err := loadIdentity(m.root)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	if id == nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("vaults: unlock %s: %w", name, ErrNoInstallation)
	}
	v, err := loadVault(m.root, name)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	dur, err := m.chooseWindow(d, v.UnlockFor)
	if err != nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("vaults: unlock %s: %w", name, err)
	}
	saved := *id
	diskBlob := bytes.Clone(v.DiskKey)
	m.mu.Unlock()

	master, err := m.unwrapMaster(ctx, &saved, reason)
	if err != nil {
		m.noteApproval(name, name, "unlock", err)
		return nil, fmt.Errorf("vaults: unlock %s: %w", name, err)
	}
	defer wipe(master)

	// The master key must open this vault's disk key before it is kept as
	// the state key: a key that opens nothing here never checks a file.
	disk, err := openAES(master, diskBlob, diskAAD(name))
	if err != nil {
		_ = m.note(name, name, AuditUnlockFailed, map[string]string{"cause": "disk-key"})
		return nil, fmt.Errorf("vaults: unlock %s: %w", name, err)
	}
	// Until the checks below pass, the disk key goes nowhere.
	released := false
	defer func() {
		if !released {
			wipe(disk)
		}
	}()
	if len(disk) != keyLen {
		return nil, fmt.Errorf("vaults: unlock %s: disk key is %d bytes", name, len(disk))
	}
	if err := m.keepMaster(master, &saved); err != nil && !errors.Is(err, ErrNeedsTrust) {
		m.noteApproval(name, name, "unlock", err)
		return nil, fmt.Errorf("vaults: unlock %s: %w", name, err)
	}
	// With ErrNeedsTrust the installation now counts as not adopted, and
	// the caller asks the person to trust its settings before the key is
	// used (see Unlock).

	// The window and the shells switch decide access: check them now that
	// the state key is in memory, and take the window from the checked file.
	m.mu.Lock()
	checked, err := loadVault(m.root, name)
	m.mu.Unlock()
	if err != nil {
		return nil, fmt.Errorf("vaults: unlock %s: %w", name, err)
	}
	if err := m.verifyVault(checked); err != nil {
		return nil, fmt.Errorf("vaults: unlock %s: %w", name, err)
	}
	if checked.UnlockFor != v.UnlockFor {
		if dur, err = m.chooseWindow(d, checked.UnlockFor); err != nil {
			return nil, fmt.Errorf("vaults: unlock %s: %w", name, err)
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := loadVault(m.root, name); err != nil {
		return nil, fmt.Errorf("vaults: unlock %s: %w", name, err)
	}
	until := m.now().Add(dur)
	if err := m.audit(name, name, action, unlockedFields(dur, reason)); err != nil {
		return nil, err
	}
	m.arm(name, until)
	if action == AuditUnlocking {
		m.windows[name].pending = reason
	}
	m.emit(Event{Kind: EventUnlocked, Name: name, Until: until})
	released = true
	return disk, nil
}

// KeepOpen sets an open vault's window to d from now. Zero uses the vault's own
// window (capped by the app-wide maximum). Otherwise d must be one of the
// unlock windows and must not exceed the app-wide cap. The approval text is
// built here, because the caller does not supply a reason: "Keep vault
// <name> open for <duration>".
//
// The vault's own window comes from the checked file. After the approval
// the vault must still be open and its file must still give the time the
// prompt named; an answer that comes after ctx ended changes nothing.
//
// A locked vault returns [ErrLocked]. The caller unlocks it instead.
func (m *Manager) KeepOpen(ctx context.Context, name string, d time.Duration) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	if err := checkName(name); err != nil {
		return err
	}
	fail := func(err error) error { return fmt.Errorf("vaults: keep open %s: %w", name, err) }
	m.mu.Lock()
	dur, err := m.keepWindow(name, d)
	m.mu.Unlock()
	if err != nil {
		return fail(err)
	}

	if err := m.approve(ctx, name, keepReason(name, dur)); err != nil {
		m.noteApproval(name, name, "keep-open", err)
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if err := statemac.RunGate(ctx); err != nil {
		return fail(err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	// The vault must still be open, and its file must still give the time
	// the prompt named.
	now, err := m.keepWindow(name, d)
	if err != nil {
		return fail(err)
	}
	if now != dur {
		return fail(errors.New("the vault's unlock window changed during approval"))
	}
	until := m.now().Add(dur)
	if err := m.audit(name, name, AuditKeptOpen, map[string]string{"for": dur.String()}); err != nil {
		return err
	}
	m.arm(name, until)
	m.emit(Event{Kind: EventUnlocked, Name: name, Until: until})
	return nil
}

// keepWindow is how long KeepOpen keeps name open: d, or for 0 the vault's
// own window, taken from the checked file and capped by the app-wide
// maximum. A vault that is not open returns ErrLocked. The caller holds
// m.mu.
func (m *Manager) keepWindow(name string, d time.Duration) (time.Duration, error) {
	m.expireDue()
	dur := d
	if d != 0 {
		var err error
		if dur, err = resolveWindow(d, m.max, false); err != nil {
			return 0, err
		}
	}
	v, err := loadVault(m.root, name)
	if err != nil {
		return 0, err
	}
	if m.windows[name] == nil {
		return 0, ErrLocked
	}
	if d != 0 {
		return dur, nil
	}
	// The stored window decides how long: it counts only with a valid MAC.
	if err := m.verifyVault(v); err != nil {
		return 0, err
	}
	return resolveWindow(v.UnlockFor, m.max, true)
}

// Extend gives an open vault d more, counted from the approval, for an app
// that asked. It always asks for approval, showing reason unchanged. d is
// whole minutes up to the vault's own window, or 0 for that window. The
// time left is never shortened. A vault that locked while the prompt was up
// stays locked, and an answer that comes after ctx ended changes nothing.
func (m *Manager) Extend(ctx context.Context, name, reason string, d time.Duration) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	if err := checkName(name); err != nil {
		return err
	}
	fail := func(err error) error { return fmt.Errorf("vaults: extend %s: %w", name, err) }
	if err := checkReason(reason); err != nil {
		return fail(err)
	}
	m.mu.Lock()
	_, err := m.extension(name, d)
	m.mu.Unlock()
	if err != nil {
		return fail(err)
	}

	if err := m.approve(ctx, name, reason); err != nil {
		m.noteApproval(name, name, "extend", err)
		return fail(err)
	}
	if err := ctx.Err(); err != nil {
		return fail(err)
	}
	if err := statemac.RunGate(ctx); err != nil {
		return fail(err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	dur, err := m.extension(name, d)
	if err != nil {
		return fail(err)
	}
	w := m.windows[name]
	until := m.now().Add(dur)
	if !until.After(w.until) {
		return nil
	}
	if err := m.audit(name, name, AuditKeptOpen, unlockedFields(dur, reason)); err != nil {
		return err
	}
	m.arm(name, until)
	m.windows[name].pending = w.pending // still starting: Opened records it
	m.emit(Event{Kind: EventUnlocked, Name: name, Until: until})
	return nil
}

// extension is how long Extend may keep name open: d, or the vault's own
// window for 0. The window comes from the checked file. The caller holds
// m.mu.
func (m *Manager) extension(name string, d time.Duration) (time.Duration, error) {
	m.expireDue()
	v, err := loadVault(m.root, name)
	if err != nil {
		return 0, err
	}
	if m.windows[name] == nil {
		return 0, ErrLocked
	}
	if err := m.verifyVault(v); err != nil {
		return 0, err
	}
	own, err := resolveWindow(v.UnlockFor, m.max, true)
	if err != nil {
		return 0, err
	}
	if d == 0 {
		return own, nil
	}
	if d < time.Minute || d%time.Minute != 0 {
		return 0, fmt.Errorf("%s: %w", d, ErrWindow)
	}
	if d > own {
		return 0, fmt.Errorf("%s is longer than the vault's window %s: %w", d, own, ErrAboveMax)
	}
	return d, nil
}

// Lock closes the vault's window. It does not ask for approval.
// Locking a vault that is already locked is a success and emits nothing.
func (m *Manager) Lock(name string) error {
	if m == nil {
		return errors.New("vaults: nil manager")
	}
	if err := checkName(name); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := loadVault(m.root, name); err != nil {
		return fmt.Errorf("vaults: lock %s: %w", name, err)
	}
	if m.windows[name] == nil {
		return nil
	}
	if err := m.finishLock(name, "user"); err != nil {
		return fmt.Errorf("vaults: lock %s: %w", name, err)
	}
	return nil
}

func (m *Manager) chooseWindow(requested, stored time.Duration) (time.Duration, error) {
	if requested == 0 {
		return resolveWindow(stored, m.max, true)
	}
	if !allowedUnlock(requested) && requested >= time.Minute && requested%time.Minute == 0 {
		// An app may ask for less than the vault's own window, to the minute.
		if own, err := resolveWindow(stored, m.max, true); err == nil && requested < own {
			return requested, nil
		}
	}
	return resolveWindow(requested, m.max, false)
}

func (m *Manager) arm(name string, until time.Time) {
	if w := m.windows[name]; w != nil {
		stopTimer(w.remind)
		stopTimer(w.lock)
	}
	m.gen++
	gen := m.gen
	lockIn := until.Sub(m.now())
	if lockIn < 0 {
		lockIn = 0
	}
	w := &window{until: until, gen: gen}
	w.lock = m.clock.AfterFunc(lockIn, func() { m.onLock(name, gen) })
	// The reminder comes when the time left reaches 20% of the window or
	// 30 seconds, whichever is longer: the last minute of 5, the last 30
	// seconds of 1. The UI turns amber by the same rule. A zero lead
	// (reminders off) keeps it off.
	if m.lead > 0 && lockIn > 0 {
		lead := lockIn / 5
		if lead < 30*time.Second {
			lead = 30 * time.Second
		}
		if lockIn > lead {
			w.remind = m.clock.AfterFunc(lockIn-lead, func() { m.onRemind(name, gen) })
		}
	}
	m.windows[name] = w
}

func (m *Manager) onLock(name string, gen uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := m.windows[name]
	if w == nil || w.gen != gen {
		return
	}
	_ = m.finishLock(name, "expired")
}

func (m *Manager) onRemind(name string, gen uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w := m.windows[name]
	if w == nil || w.gen != gen {
		return
	}
	if !m.now().Before(w.until) {
		return
	}
	m.emit(Event{Kind: EventReminder, Name: name, Until: w.until})
}

func (m *Manager) finishLock(name, cause string) error {
	w := m.windows[name]
	if w == nil {
		return nil
	}
	until := w.until
	stopTimer(w.remind)
	stopTimer(w.lock)
	delete(m.windows, name)
	err := m.audit(name, name, AuditLocked, map[string]string{"cause": cause})
	m.emit(Event{Kind: EventLocked, Name: name, Until: until})
	return err
}

func (m *Manager) clearWindow(name string) {
	w := m.windows[name]
	if w == nil {
		return
	}
	stopTimer(w.remind)
	stopTimer(w.lock)
	delete(m.windows, name)
}

func (m *Manager) expireDue() {
	now := m.now()
	var due []string
	for name, w := range m.windows {
		if w != nil && !now.Before(w.until) {
			due = append(due, name)
		}
	}
	sort.Strings(due)
	for _, name := range due {
		_ = m.finishLock(name, "expired")
	}
}

func stopTimer(t Timer) {
	if t != nil {
		t.Stop()
	}
}

func (m *Manager) emit(e Event) {
	if e.Time.IsZero() {
		e.Time = m.now()
	}
	select {
	case m.events <- e:
	default:
	}
}

func (m *Manager) now() time.Time {
	if m == nil || m.clock == nil {
		return time.Now().UTC()
	}
	return m.clock.Now().UTC()
}

func (m *Manager) ready(ctx context.Context) error {
	if m == nil {
		return errors.New("vaults: nil manager")
	}
	if ctx == nil {
		return errors.New("vaults: nil context")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("vaults: %w", err)
	}
	return nil
}

func (m *Manager) approve(ctx context.Context, vault, reason string) error {
	if err := checkReason(reason); err != nil {
		return err
	}
	// Through the keyring: when the state key is not in memory the rule
	// is asked by unwrapping the master key, so the change that follows
	// can be MACed without a second round of prompts.
	res, err := m.keys.Approver(m.approver).Approve(ctx, biometric.Request{Vault: vault, Reason: reason})
	if err != nil {
		return fmt.Errorf("vaults: approval: %w", err)
	}
	if res != biometric.Approved {
		return fmt.Errorf("vaults: approval %s: %w", res, ErrNotApproved)
	}
	return nil
}

func (m *Manager) noteApproval(dir, vault, action string, err error) {
	if !errors.Is(err, ErrNotApproved) && !errors.Is(err, sealer.ErrKeyInvalidated) && !errors.Is(err, statemac.ErrOtherKey) {
		return
	}
	result := "not-approved"
	switch {
	case errors.Is(err, statemac.ErrOtherKey):
		// identity.json opened a key that is not the one in use.
		result = "other-key"
	case errors.Is(err, sealer.ErrKeyInvalidated):
		result = "key-invalidated"
	}
	fields := map[string]string{"action": action, "result": result}
	if vault != "" && dir != vault {
		fields["vault"] = vault
	}
	_ = m.note(dir, vault, AuditApprovalRefused, fields)
}

func (m *Manager) note(dir, vault, kind string, fields map[string]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.audit(dir, vault, kind, fields)
}

func (m *Manager) audit(dir, vault, kind string, fields map[string]string) error {
	l, err := m.logger(dir)
	if err != nil {
		return err
	}
	if _, err := l.Append(audit.Entry{Vault: vault, Kind: kind, Fields: fields}); err != nil {
		return fmt.Errorf("vaults: audit %s: %w", kind, err)
	}
	return nil
}

// Log returns the vault's audit log, opening it if needed. The engine
// shares this log with rules, the installer, channels, and egress.
func (m *Manager) Log(name string) (*audit.Log, error) {
	if m == nil {
		return nil, errors.New("vaults: nil manager")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.logger(name)
}

// logger opens or returns the cached audit log. Callers must hold m.mu.
func (m *Manager) logger(name string) (*audit.Log, error) {
	if l, ok := m.logs[name]; ok {
		return l, nil
	}
	l, err := audit.Open(filepath.Join(m.root, "audit", name), audit.WithClock(m.now), audit.WithKeys(m.keys))
	if err != nil {
		return nil, err
	}
	m.logs[name] = l
	return l, nil
}

func (m *Manager) abandonKey(ref sealer.KeyRef) {
	if ref.ID == "" {
		return
	}
	_ = m.sealer.Delete(context.Background(), ref)
}

func checkName(name string) error {
	if !validName(name) {
		return fmt.Errorf("vaults: name %q: %w", name, ErrBadName)
	}
	return nil
}

func validName(name string) bool {
	if len(name) < 1 || len(name) > 32 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9':
		case c == '-':
		default:
			return false
		}
	}
	return true
}

func checkReason(reason string) error {
	return biometric.Request{Reason: reason}.Validate()
}

// AllowedUnlock reports whether d is one of the per-vault unlock windows.
func AllowedUnlock(d time.Duration) bool { return allowedUnlock(d) }

func allowedUnlock(d time.Duration) bool {
	for _, w := range unlockWindows {
		if d == w {
			return true
		}
	}
	return false
}

func allowedMax(d time.Duration) bool {
	for _, w := range maxUnlocks {
		if d == w {
			return true
		}
	}
	return false
}

func resolveWindow(d, max time.Duration, capToMax bool) (time.Duration, error) {
	if !allowedUnlock(d) {
		return 0, fmt.Errorf("%s: %w", d, ErrWindow)
	}
	if d <= max {
		return d, nil
	}
	if !capToMax {
		return 0, fmt.Errorf("%s is longer than the maximum %s: %w", d, max, ErrAboveMax)
	}
	var best time.Duration
	for _, w := range unlockWindows {
		if w <= max && w > best {
			best = w
		}
	}
	if best == 0 {
		return 0, fmt.Errorf("maximum %s is below every unlock window: %w", max, ErrWindow)
	}
	return best, nil
}

func normalizeOptions(opt Options, max time.Duration) (Options, error) {
	if err := checkLabel(opt.Label); err != nil {
		return Options{}, err
	}
	if opt.MemoryMB == 0 {
		opt.MemoryMB = DefaultMemoryMB
	}
	if opt.MemoryMB < MinMemoryMB || opt.MemoryMB > MaxMemoryMB {
		return Options{}, fmt.Errorf("memory %d MB is outside %d-%d: %w", opt.MemoryMB, MinMemoryMB, MaxMemoryMB, ErrOptions)
	}
	if opt.CPUs == 0 {
		opt.CPUs = DefaultCPUs
	}
	if opt.CPUs < MinCPUs || opt.CPUs > MaxCPUs {
		return Options{}, fmt.Errorf("cpus %d is outside %d-%d: %w", opt.CPUs, MinCPUs, MaxCPUs, ErrOptions)
	}
	if opt.UnlockFor == 0 {
		opt.UnlockFor = DefaultUnlockFor
	}
	if _, err := resolveWindow(opt.UnlockFor, max, false); err != nil {
		return Options{}, err
	}
	return opt, nil
}

func human(d time.Duration) string {
	switch d {
	case time.Minute:
		return "1 minute"
	case time.Hour:
		return "1 hour"
	case 8 * time.Hour:
		return "8 hours"
	case 24 * time.Hour:
		return "24 hours"
	}
	if d >= time.Hour && d%time.Minute == 0 {
		n := int(d / time.Hour)
		hours := fmt.Sprintf("%d hours", n)
		if n == 1 {
			hours = "1 hour"
		}
		m := int((d % time.Hour) / time.Minute)
		switch m {
		case 0:
			return hours
		case 1:
			return hours + " 1 minute"
		default:
			return fmt.Sprintf("%s %d minutes", hours, m)
		}
	}
	n := int(d / time.Minute)
	if n == 1 {
		return "1 minute"
	}
	return fmt.Sprintf("%d minutes", n)
}

func keepReason(name string, d time.Duration) string {
	return "Keep vault " + name + " open for " + human(d)
}

func createReason(name string) string {
	return "Create vault " + name
}

// unlockedFields records the window and the reason the person approved:
// the Touch ID text, which says who asked and why (for an AI app, its
// paired name and its reason). It is never key material.
func unlockedFields(dur time.Duration, reason string) map[string]string {
	f := map[string]string{"for": dur.String()}
	reason = strings.TrimSpace(reason)
	if r := []rune(reason); len(r) > 300 {
		reason = string(r[:300])
	}
	if reason != "" {
		f["reason"] = reason
	}
	return f
}
