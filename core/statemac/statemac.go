// Package statemac authenticates the data files that decide what a vault
// may do: installed plugin records and their file digests, tool locks,
// network rules, MCP pairings, the publisher record, vault settings, and
// the app settings that need Touch ID to change.
//
// Any process running as the user can write under the data folder. A file
// written there by such a process must not change what the app does
// without Touch ID. So every such file carries a MAC made with the state
// key, and a file whose MAC does not match is refused: it is not used, the
// refusal is audited, and the caller shows a clear error.
//
// The state key is derived (HKDF-SHA256, its own label) from the master
// key, which only a Touch ID approval unwraps. The key therefore exists
// in memory only after the first approval since the app started: setup,
// creating or unlocking a vault, or any approval routed through
// [Keyring.Approver] while the key is missing. It is kept in the app's
// memory until the app quits. A process that can read the app's memory
// can forge state, but it can read open vaults too.
//
// Before the key is in memory, a file with a MAC cannot be checked yet.
// Callers treat such a file as unverified: they may show it, and they
// check it again before it decides anything (an unlock, a daemon start,
// an MCP unlock). A file with no MAC at all is refused once the
// installation has adopted MACs (see [Keyring.Adopted]); before that it
// is trusted as files were before this package existed.
package statemac

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// keyInfo is the HKDF label of the state key. No other key uses it.
const keyInfo = "credential-vault/v1/state-mac"

// adoptedLabel is the message whose MAC marks an installation as adopted.
const adoptedLabel = "credential-vault/v1/state-adopted"

// KindRefused is the audit kind written when a state file is refused.
const KindRefused = "state.refused"

// KindAdopted is the audit kind written when existing files are trusted
// for the first time (an upgrade from a build without state MACs).
const KindAdopted = "state.adopted"

// KindTrusted is the audit kind written when the person trusts files that
// were refused.
const KindTrusted = "state.trusted"

var (
	// ErrNoKey means the state key is not in memory yet: no Touch ID
	// approval has unwrapped the master key since the app started.
	ErrNoKey = errors.New("statemac: the state key is not available until an unlock method approves")
	// ErrMissing means a file that must carry a MAC has none.
	ErrMissing = errors.New("statemac: the file has no integrity check")
	// ErrMismatch means a file's MAC does not match its contents.
	ErrMismatch = errors.New("statemac: the file's integrity check does not match")
	// ErrOtherKey means a master key was offered that does not give the
	// state key already in memory. The key in memory is kept.
	ErrOtherKey = errors.New("statemac: the master key does not match the state key in use")
	// ErrNoInstallation is returned by an unlocker when there is no
	// master key yet (setup has not run). Nothing can be MACed then.
	ErrNoInstallation = errors.New("statemac: there is no installation yet")
)

// Refusal is one refused state file.
type Refusal struct {
	// Vault is the vault the file belongs to. Empty for app-wide files.
	Vault string
	// File is the path of the file, relative to the data folder.
	File string
	// Reason is why: ErrMissing or ErrMismatch in words.
	Reason string
}

// RefusedError is returned when a state file is refused.
type RefusedError struct {
	Refusal
	cause error
}

func (e *RefusedError) Error() string {
	what := "was changed outside Credential Vault"
	if errors.Is(e.cause, ErrMissing) {
		what = "has no integrity check"
	}
	return fmt.Sprintf("%s %s, so it is not used. If you did not change it, another program on this Mac did. Reinstall or remove what it belongs to, or use Trust changed files in Settings, Recovery once you have checked it.", e.File, what)
}

// Unwrap returns ErrMissing or ErrMismatch.
func (e *RefusedError) Unwrap() error { return e.cause }

// IsRefusedText reports whether msg is the text of a *RefusedError, for
// errors kept as strings (a plugin's last start error).
func IsRefusedText(msg string) bool {
	return strings.Contains(msg, "so it is not used")
}

// IsRefused reports whether err is (or wraps) a refused state file.
func IsRefused(err error) bool {
	var r *RefusedError
	return errors.As(err, &r)
}

// Keyring holds the state key once a Touch ID approval has produced it,
// and whether the installation has adopted state MACs. It is safe for
// concurrent use. Do not copy it.
type Keyring struct {
	mu       sync.Mutex
	key      []byte
	adopted  bool
	unlocker func(ctx context.Context, reason string) error
	reporter func(Refusal)
	reported map[string]string
	watchers []func()
	adopters []func() ([]string, error)
}

// New returns an empty keyring: no key, not adopted.
func New() *Keyring { return &Keyring{reported: map[string]string{}} }

// NewEphemeral returns a keyring with a random key that is never stored,
// marked adopted. A store opened with it trusts only what this process
// wrote. The app passes the engine's keyring instead.
func NewEphemeral() *Keyring {
	k := New()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic("statemac: random key: " + err.Error())
	}
	k.key = key
	k.adopted = true
	return k
}

// DeriveKey returns the state key for a master key.
func DeriveKey(master []byte) ([]byte, error) {
	if len(master) < 16 {
		return nil, errors.New("statemac: master key is too short")
	}
	return hkdf.Key(sha256.New, master, nil, keyInfo, 32)
}

// SetMaster derives the state key from master and keeps it. Watchers
// registered with OnKey run after the key is set, outside the lock.
//
// A key in memory is never replaced: the same master again changes
// nothing, and a master that gives another key returns ErrOtherKey. The
// first approval since the app started decides the key; only Clear (all
// vaults destroyed) makes room for another.
func (k *Keyring) SetMaster(master []byte) error {
	key, err := DeriveKey(master)
	if err != nil {
		return err
	}
	k.mu.Lock()
	if k.key != nil {
		same := hmac.Equal(k.key, key)
		k.mu.Unlock()
		wipe(key)
		if !same {
			return ErrOtherKey
		}
		return nil
	}
	k.key = key
	watchers := append([]func(){}, k.watchers...)
	k.mu.Unlock()
	for _, w := range watchers {
		w()
	}
	return nil
}

// Matches reports whether master gives the state key in memory. known is
// false when no key is in memory yet (or master is unusable): there is
// nothing to compare with, and ok is false.
func (k *Keyring) Matches(master []byte) (ok bool, known bool) {
	if k == nil {
		return false, false
	}
	key, err := DeriveKey(master)
	if err != nil {
		return false, false
	}
	defer wipe(key)
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.key == nil {
		return false, false
	}
	return hmac.Equal(k.key, key), true
}

// Clear forgets the key and the adopted mark (all vaults destroyed).
func (k *Keyring) Clear() {
	k.mu.Lock()
	wipe(k.key)
	k.key = nil
	k.adopted = false
	k.reported = map[string]string{}
	k.mu.Unlock()
}

// HasKey reports whether the state key is in memory.
func (k *Keyring) HasKey() bool {
	if k == nil {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.key != nil
}

// Adopted reports whether the installation has adopted state MACs. Once
// it has, a file with no MAC is refused.
func (k *Keyring) Adopted() bool {
	if k == nil {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.adopted
}

// SetAdopted records whether the installation has adopted state MACs.
func (k *Keyring) SetAdopted(on bool) {
	k.mu.Lock()
	k.adopted = on
	k.mu.Unlock()
}

// SetUnlocker sets the function that unwraps the master key with one
// Touch ID approval showing reason, and calls SetMaster. Ensure and the
// approver from Approver use it when the key is not in memory.
func (k *Keyring) SetUnlocker(fn func(ctx context.Context, reason string) error) {
	k.mu.Lock()
	k.unlocker = fn
	k.mu.Unlock()
}

// SetReporter sets where refusals are reported (the audit log).
func (k *Keyring) SetReporter(fn func(Refusal)) {
	k.mu.Lock()
	k.reporter = fn
	k.mu.Unlock()
}

// OnKey registers fn to run each time a new state key is set: stores
// that loaded files they could not check yet check them again.
func (k *Keyring) OnKey(fn func()) {
	if k == nil || fn == nil {
		return
	}
	k.mu.Lock()
	k.watchers = append(k.watchers, fn)
	k.mu.Unlock()
}

// AddAdopter registers fn, which writes MACs for the files a store owns
// as they are now and returns their paths. The engine runs every adopter
// after a Touch ID approval that asked to trust the files on disk.
func (k *Keyring) AddAdopter(fn func() ([]string, error)) {
	if k == nil || fn == nil {
		return
	}
	k.mu.Lock()
	k.adopters = append(k.adopters, fn)
	k.mu.Unlock()
}

// RunAdopters runs every adopter. The key must be in memory.
func (k *Keyring) RunAdopters() ([]string, error) {
	if !k.HasKey() {
		return nil, ErrNoKey
	}
	k.mu.Lock()
	fns := append([]func() ([]string, error){}, k.adopters...)
	k.mu.Unlock()
	var files []string
	for _, fn := range fns {
		f, err := fn()
		files = append(files, f...)
		if err != nil {
			return files, err
		}
	}
	for _, f := range files {
		k.clearReport(f)
	}
	return files, nil
}

// Ensure makes sure the state key is in memory, asking Touch ID with
// reason (one prompt) when it is not.
func (k *Keyring) Ensure(ctx context.Context, reason string) error {
	if k.HasKey() {
		return nil
	}
	k.mu.Lock()
	fn := k.unlocker
	k.mu.Unlock()
	if fn == nil {
		return ErrNoKey
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := fn(ctx, reason); err != nil {
		return err
	}
	if !k.HasKey() {
		return ErrNoKey
	}
	return nil
}

// Sum returns the MAC of data under label. label names the file and its
// place (for example "rules/prod.json"), so a file cannot be moved to
// another place and keep a valid MAC.
func (k *Keyring) Sum(label string, data []byte) (string, error) {
	k.mu.Lock()
	key := append([]byte(nil), k.key...)
	k.mu.Unlock()
	if len(key) == 0 {
		return "", ErrNoKey
	}
	defer wipe(key)
	return sum(key, label, data), nil
}

// Seal returns the MAC to store with data. When the key is not in memory
// and the installation has not adopted MACs yet, it returns "" and the
// file is written as before. When the installation has adopted MACs, it
// asks Touch ID with reason (one prompt) to get the key.
func (k *Keyring) Seal(ctx context.Context, label string, data []byte, reason string) (string, error) {
	if k.HasKey() {
		return k.Sum(label, data)
	}
	if !k.Adopted() {
		return "", nil
	}
	if err := k.Ensure(ctx, reason); err != nil {
		return "", err
	}
	return k.Sum(label, data)
}

// Check compares mac with data under label. It returns nil when they
// match; ErrMissing when mac is empty and the installation has adopted
// MACs (nil before that); ErrNoKey when the key is not in memory yet;
// ErrMismatch otherwise.
func (k *Keyring) Check(label string, data []byte, mac string) error {
	k.mu.Lock()
	key := append([]byte(nil), k.key...)
	adopted := k.adopted
	k.mu.Unlock()
	defer wipe(key)
	if mac == "" {
		if !adopted {
			return nil
		}
		return ErrMissing
	}
	if len(key) == 0 {
		return ErrNoKey
	}
	want, err := hex.DecodeString(mac)
	if err != nil {
		return ErrMismatch
	}
	got, _ := hex.DecodeString(sum(key, label, data))
	if !hmac.Equal(got, want) {
		return ErrMismatch
	}
	return nil
}

// Verify is Check that turns ErrMissing and ErrMismatch into a reported
// *RefusedError for file (relative to the data folder). ErrNoKey is
// returned as is: the caller decides whether an unverified file may be
// shown.
func (k *Keyring) Verify(vault, file, label string, data []byte, mac string) error {
	err := k.Check(label, data, mac)
	if err == nil {
		k.clearReport(file)
		return nil
	}
	if errors.Is(err, ErrNoKey) {
		return err
	}
	return k.Refuse(vault, file, err)
}

// Refuse reports a refused file once (until it checks out again) and
// returns the error to show.
func (k *Keyring) Refuse(vault, file string, cause error) error {
	reason := "integrity check does not match"
	if errors.Is(cause, ErrMissing) {
		reason = "no integrity check"
	} else if cause != nil && !errors.Is(cause, ErrMismatch) {
		reason = cause.Error()
	}
	r := Refusal{Vault: vault, File: file, Reason: reason}
	k.mu.Lock()
	fn := k.reporter
	seen := k.reported[file] == reason
	k.reported[file] = reason
	k.mu.Unlock()
	if fn != nil && !seen {
		fn(r)
	}
	if cause == nil {
		cause = ErrMismatch
	}
	return &RefusedError{Refusal: r, cause: cause}
}

// Refused lists the files refused since they last checked out, sorted.
func (k *Keyring) Refused() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	out := make([]string, 0, len(k.reported))
	for f := range k.reported {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

// ClearRefused drops files from the refused list once they were trusted
// (sealed as they are now) by a path other than Verify or the adopters.
func (k *Keyring) ClearRefused(files []string) {
	for _, f := range files {
		k.clearReport(f)
	}
}

func (k *Keyring) clearReport(file string) {
	k.mu.Lock()
	delete(k.reported, file)
	k.mu.Unlock()
}

// AdoptedMark returns the value stored to mark the installation adopted.
func (k *Keyring) AdoptedMark() (string, error) {
	return k.Sum(adoptedLabel, nil)
}

// CheckAdoptedMark reports whether mark is this installation's adopted mark.
func (k *Keyring) CheckAdoptedMark(mark string) error {
	if mark == "" {
		return ErrMissing
	}
	return k.Check(adoptedLabel, nil, mark)
}

func sum(key []byte, label string, data []byte) string {
	m := hmac.New(sha256.New, key)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(label)))
	m.Write([]byte("cv-state\x00"))
	m.Write(n[:])
	m.Write([]byte(label))
	binary.BigEndian.PutUint64(n[:], uint64(len(data)))
	m.Write(n[:])
	m.Write(data)
	return hex.EncodeToString(m.Sum(nil))
}

// Fields joins values into one MAC input, length-prefixed so that no two
// different lists give the same bytes.
func Fields(values ...string) []byte {
	var b strings.Builder
	for _, v := range values {
		fmt.Fprintf(&b, "%d:%s;", len(v), v)
	}
	return []byte(b.String())
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
