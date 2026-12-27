package vaults

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/core/ports/fido2"
	"github.com/dlebee/credential-vault/core/ports/sealer"
)

const (
	entropyLen = 16
	saltLen    = 16

	// codeWords is the number of words in a recovery code. 128 bits of
	// entropy plus a 4-bit SHA-256 checksum is 132 bits, which is 12
	// words of 11 bits from the BIP-39 English list.
	codeWords = 12

	recoveryKDFInfo = "credential-vault/recovery/v1"
	recoveryAAD     = "credential-vault/v1/recovery/master"
)

// bip39English is the BIP-39 English word list: 2048 words, sorted, each
// one told apart by its first four letters.
//
//go:embed bip39_english.txt
var bip39English string

var (
	wordList  []string
	wordIndex map[string]int
)

func init() {
	wordList = strings.Fields(bip39English)
	if len(wordList) != 2048 {
		panic(fmt.Sprintf("vaults: word list has %d words", len(wordList)))
	}
	wordIndex = make(map[string]int, 2*len(wordList))
	for i, w := range wordList {
		wordIndex[w] = i
		if len(w) > 4 {
			wordIndex[w[:4]] = i
		}
	}
}

func newCode() (string, []byte, error) {
	ent := make([]byte, entropyLen)
	if _, err := rand.Read(ent); err != nil {
		return "", nil, fmt.Errorf("vaults: recovery code: %w", err)
	}
	code, err := formatCode(ent)
	if err != nil {
		wipe(ent)
		return "", nil, err
	}
	return code, ent, nil
}

// formatCode encodes entropy as 12 lowercase words separated by single
// spaces, the BIP-39 way: the entropy bits, then the first 4 bits of its
// SHA-256, read 11 bits at a time.
func formatCode(entropy []byte) (string, error) {
	if len(entropy) != entropyLen {
		return "", fmt.Errorf("vaults: recovery code: entropy is %d bytes", len(entropy))
	}
	sum := sha256.Sum256(entropy)
	payload := make([]byte, entropyLen+1)
	copy(payload, entropy)
	payload[entropyLen] = sum[0]
	defer wipe(payload)

	words := make([]string, 0, codeWords)
	for i := 0; i < codeWords; i++ {
		words = append(words, wordList[bits11(payload, i*11)])
	}
	return strings.Join(words, " "), nil
}

// bits11 reads 11 bits of b starting at bit off, most significant first.
func bits11(b []byte, off int) int {
	v := 0
	for i := 0; i < 11; i++ {
		bit := off + i
		v = v<<1 | int(b[bit/8]>>(7-uint(bit%8))&1)
	}
	return v
}

// parseCode reads the 12 words back into entropy. Spaces, commas,
// hyphens, line breaks, numbering such as "3." and letter case do not
// matter, and each word may be cut to its first four letters.
func parseCode(code string) ([]byte, error) {
	words, err := codeFields(code)
	if err != nil {
		return nil, err
	}
	if len(words) != codeWords {
		return nil, fmt.Errorf("vaults: recovery code has %d words, want %d: %w", len(words), codeWords, ErrMalformedCode)
	}
	payload := make([]byte, entropyLen+1)
	defer wipe(payload)
	for i, w := range words {
		v, ok := wordIndex[w]
		if !ok {
			return nil, fmt.Errorf("vaults: recovery code word %d is not on the word list: %w", i+1, ErrMalformedCode)
		}
		for j := 0; j < 11; j++ {
			if v>>(10-uint(j))&1 == 1 {
				bit := i*11 + j
				payload[bit/8] |= 1 << (7 - uint(bit%8))
			}
		}
	}
	sum := sha256.Sum256(payload[:entropyLen])
	if subtle.ConstantTimeByteEq(payload[entropyLen]&0xF0, sum[0]&0xF0) != 1 {
		return nil, fmt.Errorf("vaults: recovery code checksum: %w", ErrMalformedCode)
	}
	out := make([]byte, entropyLen)
	copy(out, payload[:entropyLen])
	return out, nil
}

// codeFields splits a typed code into lowercase words, dropping
// separators and position numbers.
func codeFields(code string) ([]string, error) {
	if len(code) > 512 {
		return nil, fmt.Errorf("vaults: recovery code is too long: %w", ErrMalformedCode)
	}
	var words []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			words = append(words, cur.String())
			cur.Reset()
		}
	}
	for _, r := range code {
		switch {
		case r >= 'a' && r <= 'z':
			cur.WriteRune(r)
		case r >= 'A' && r <= 'Z':
			cur.WriteRune(r - 'A' + 'a')
		case r == ' ' || r == ',' || r == '-' || r == '\t' || r == '\n' || r == '\r' || r == '.' || (r >= '0' && r <= '9'):
			flush()
		default:
			return nil, fmt.Errorf("vaults: recovery code contains %q: %w", string(r), ErrMalformedCode)
		}
	}
	flush()
	if len(words) == 0 {
		return nil, fmt.Errorf("vaults: recovery code is empty: %w", ErrMalformedCode)
	}
	return words, nil
}

func sealRecovery(now time.Time, master []byte) (string, recoveryDisk, error) {
	code, entropy, err := newCode()
	if err != nil {
		return "", recoveryDisk{}, err
	}
	defer wipe(entropy)
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", recoveryDisk{}, fmt.Errorf("vaults: recovery salt: %w", err)
	}
	key, err := hkdf.Key(sha256.New, entropy, salt, recoveryKDFInfo, keyLen)
	if err != nil {
		wipe(salt)
		return "", recoveryDisk{}, fmt.Errorf("vaults: recovery: %w", err)
	}
	defer wipe(key)
	blob, err := sealAES(key, master, []byte(recoveryAAD))
	if err != nil {
		wipe(salt)
		return "", recoveryDisk{}, err
	}
	return code, recoveryDisk{Created: now.UTC(), Salt: salt, Blob: blob}, nil
}

func openRecovery(code string, rec recoveryDisk) ([]byte, error) {
	entropy, err := parseCode(code)
	if err != nil {
		return nil, err
	}
	defer wipe(entropy)
	if len(rec.Salt) != saltLen || !bytesHasMagic(rec.Blob) {
		return nil, fmt.Errorf("vaults: recovery record is damaged: %w", ErrSealed)
	}
	key, err := hkdf.Key(sha256.New, entropy, rec.Salt, recoveryKDFInfo, keyLen)
	if err != nil {
		return nil, fmt.Errorf("vaults: recovery: %w", err)
	}
	defer wipe(key)
	master, err := openAES(key, rec.Blob, []byte(recoveryAAD))
	if err != nil {
		if errors.Is(err, ErrSealed) {
			return nil, fmt.Errorf("vaults: recovery: %w", ErrWrongCode)
		}
		return nil, err
	}
	if len(master) != keyLen {
		wipe(master)
		return nil, fmt.Errorf("vaults: recovery produced a %d byte master key", len(master))
	}
	return master, nil
}

func bytesHasMagic(b []byte) bool {
	return len(b) >= magicLen && string(b[:magicLen]) == string(magic)
}

// RecoverReason is the sentence Recover uses to prove the new method.
const RecoverReason = "Recover your vaults"

// Recover sets up a new unlock method of kind method with the recovery code as
// proof, makes it the only one, and leaves every vault locked but available.
// The methods from before stop opening the vaults: the app cannot tell a lost
// security key from an unplugged one, so it does not judge them, and a key
// that was lost or stolen must not stay in the rule. The person chose this and
// can add the others again afterwards. The code already opens every vault on
// its own, so this grants nothing new, and it does not matter whether an old
// method still works.
//
// The code is checked before the new method asks anything. The new method must
// then open the master key before identity.json is written, once. A wrong
// code, a cancelled prompt or a failed write leaves the methods, the rule and
// the code as they were, and drops the new key.
//
// code is the 12 words from [Manager.Setup] or [Manager.NewRecoveryCode].
// Separators, numbering and letter case do not matter, and each word may
// be cut to its first four letters. The code is not replaced; call
// NewRecoveryCode to retire it.
func (m *Manager) Recover(ctx context.Context, code, method string) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	// Changing who can open the vaults always asks for the key's PIN, once.
	ctx, forgetPIN := WithKeyPINMemo(fido2.WithFreshPIN(ctx))
	defer forgetPIN()
	m.mu.Lock()
	id, err := loadIdentity(m.root)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if id == nil {
		return fmt.Errorf("vaults: recover: %w", ErrNoInstallation)
	}
	saved := *id
	if err := m.CanEnrol(ctx, method); err != nil {
		return fmt.Errorf("vaults: recover: %w", err)
	}

	var master []byte
	if err := stepped(ctx, StepApprove, func() (err error) {
		master, err = openRecovery(code, saved.Recovery)
		return err
	}); err != nil {
		cause := "mismatch"
		if errors.Is(err, ErrMalformedCode) {
			cause = "malformed"
		}
		_ = m.note(installLog, "", AuditRecoveryRejected, map[string]string{"cause": cause})
		return fmt.Errorf("vaults: recover: %w", err)
	}
	defer wipe(master)

	next, rollback, err := m.enrolAlone(ctx, saved, method, master, RecoverReason, "recover")
	if err != nil {
		// The words were right: every attempt that gets this far is audited.
		_ = m.note(installLog, "", AuditRecoveryRejected, map[string]string{"cause": "method-not-set-up", "method": method})
		return fmt.Errorf("vaults: recover: %w", err)
	}
	next.Methods[0].Added = m.now().UTC().Format(time.RFC3339)
	next.PreferredKey = ""
	// Before taking m.mu: keepMaster reads identity.json under it. The
	// code is the proof and the rule is replaced, so its record is not
	// checked; the key must still be the one in use.
	if err := m.keepMaster(master, nil); err != nil {
		m.noteApproval(installLog, "", "recover", err)
		rollback()
		return fmt.Errorf("vaults: recover: %w", err)
	}
	// The new method's record was made here, a moment ago.
	if err := m.vouch(&next.Methods[0]); err != nil {
		rollback()
		return fmt.Errorf("vaults: recover: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	cur, err := loadIdentity(m.root)
	if err != nil {
		rollback()
		return err
	}
	// A code replaced meanwhile retired the one typed here.
	if !sameInstallation(cur, &saved) || !bytes.Equal(cur.Recovery.Blob, saved.Recovery.Blob) {
		rollback()
		return errors.New("vaults: recover: installation changed")
	}
	names, err := listNames(m.root)
	if err != nil {
		rollback()
		return err
	}
	// Keep what changed meanwhile outside the keys (the adopted mark).
	next.StateMark = cur.StateMark
	if err := m.writeIdentity(next); err != nil {
		rollback()
		return err
	}
	// A kept version-1 copy names a Touch ID key that no longer counts.
	m.dropBackup()

	old, from := saved.Methods, describeRule(1, touchIDOnly())
	if saved.ruled() {
		from = describeRule(saved.Rule.K, saved.Rule.methodIDs())
	} else {
		old = []MethodRecord{{ID: MethodTouchID, Kind: MethodTouchID, Key: saved.Sealer}}
	}
	fields := map[string]string{"vaults": fmt.Sprintf("%d", len(names)), "method": method}
	impl := m.methods()
	for _, r := range old {
		// Background: the new key is already durable. A cancelled ctx must
		// not skip dropping the keys the installation no longer names.
		if meth, ok := impl[r.Kind]; ok {
			if err := meth.Forget(context.Background(), r); err != nil {
				fields["cause"] = "old-key-remains"
			}
		}
	}
	for _, name := range names {
		if m.windows[name] != nil {
			_ = m.finishLock(name, "recovered")
		}
		if err := m.audit(name, name, AuditRecovered, nil); err != nil {
			return err
		}
	}
	if err := m.audit(installLog, "", AuditUnlockRuleReset, map[string]string{
		"from": from,
		"to":   describeRule(next.Rule.K, next.Rule.methodIDs()),
		"by":   "recovery-code",
	}); err != nil {
		return err
	}
	return m.audit(installLog, "", AuditRecoveryUsed, fields)
}

// NewRecoveryCode replaces the recovery code after a fresh approval.
// show is called with the grouped code, then check, matching Setup.
// The identity is rewritten only after both succeed. A cancel or a
// failed check leaves the previous code in place. Vault disk keys
// are not rewritten.
func (m *Manager) NewRecoveryCode(ctx context.Context, reason string, show func(code string) error, check func(code string) error) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	if err := checkReason(reason); err != nil {
		return fmt.Errorf("vaults: new recovery code: %w", err)
	}
	if show == nil || check == nil {
		return errors.New("vaults: new recovery code: show and check are required")
	}
	m.mu.Lock()
	id, err := loadIdentity(m.root)
	if err != nil {
		m.mu.Unlock()
		return err
	}
	if id == nil {
		m.mu.Unlock()
		return fmt.Errorf("vaults: new recovery code: %w", ErrNoInstallation)
	}
	saved := *id
	m.mu.Unlock()

	master, _, err := m.approveMaster(ctx, &saved, "", reason)
	if err != nil {
		if errors.Is(err, ErrNotApproved) || errors.Is(err, sealer.ErrKeyInvalidated) {
			result := "not-approved"
			if errors.Is(err, sealer.ErrKeyInvalidated) {
				result = "key-invalidated"
			}
			_ = m.note(installLog, "", AuditApprovalRefused, map[string]string{
				"action": "new-recovery-code",
				"result": result,
			})
		}
		return fmt.Errorf("vaults: new recovery code: %w", err)
	}
	defer wipe(master)
	if err := m.keepMaster(master, &saved); err != nil {
		m.noteApproval(installLog, "", "new-recovery-code", err)
		return fmt.Errorf("vaults: new recovery code: %w", err)
	}

	code, rec, err := sealRecovery(m.now(), master)
	if err != nil {
		return err
	}
	codeBytes := []byte(code)
	defer wipe(codeBytes)

	if err := show(code); err != nil {
		return fmt.Errorf("vaults: new recovery code: %w", err)
	}
	if err := check(code); err != nil {
		return fmt.Errorf("vaults: new recovery code: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	cur, err := loadIdentity(m.root)
	if err != nil {
		return err
	}
	if !sameInstallation(cur, &saved) {
		return errors.New("vaults: new recovery code: installation changed")
	}
	previous := cur.Recovery
	cur.Recovery = rec
	if err := storeIdentity(m.root, cur); err != nil {
		return err
	}
	m.noteRuled(cur)
	if err := m.audit(installLog, "", AuditRecoveryRotated, nil); err != nil {
		cur.Recovery = previous
		_ = storeIdentity(m.root, cur)
		return err
	}
	return nil
}
