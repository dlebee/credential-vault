# vaults

Mac-side lifecycle of credential vaults. One Touch ID sign-in covers every vault. The package keeps the keys and the unlock windows. It does not start the guest or create the disk image; `Unlock` returns the disk key for the caller that does.

Tests use `core/fakes/sealer` and `core/fakes/biometric` with `-tags fakes`. This package does not import a fakes package.

```bash
go test -race -count=1 -tags fakes ./core/vaults/...
```

## API

```go
m, err := vaults.Open(vaults.Config{
    Root:     root,          // absolute; the app uses ~/.cv
    Sealer:   sealer,
    Approver: approver,
    Clock:    clock,         // nil uses vaults.WallClock
    MaxUnlock: 8 * time.Hour, // 0 uses the default; also 1h or 24h
})

err = m.Setup(ctx, show, check) // recovery code; no vault is created
created, err := m.Create(ctx, "prod", vaults.Options{
    MemoryMB:  2048,             // 0 uses 2048; range 512–32768
    CPUs:      2,                // 0 uses 2; range 1–16
    UnlockFor: 15 * time.Minute, // 0 uses 15m; also 1–5, 7, 10, 20, 25, 30m, 1h, 90m, 2h
})
// Create returns ErrNoSetup until Setup has saved the recovery code.

diskKey, err := m.Unlock(ctx, "prod", "unlock prod for kubectl", 0)
list, err := m.List() // Locked, or Open with OpenUntil
err = m.KeepOpen(ctx, "prod", 15*time.Minute)
err = m.Extend(ctx, "prod", reason, 5*time.Minute) // an app asked; always asks for approval
err = m.Lock("prod")
err = m.Destroy(ctx, "prod", "Destroy vault prod")
err = m.DestroyAll(ctx, "Destroy all vaults")
err = m.Configure(ctx, "prod", vaults.ConfigureOpts{
    UnlockFor: &window, // nil leaves the field unchanged
    MemoryMB:  &mem,
    CPUs:      &cpus,
})
err = m.SetMaxUnlock(time.Hour)            // 1h, 8h, or 24h; 0 uses 8h
err = m.SetReminderLead(0)                 // 0 turns the reminder off
err = m.Recover(ctx, code, vaults.MethodMacPassword) // a new method replaces every old one
err = m.NewRecoveryCode(ctx, reason, show, check) // show then check, then commit
events := m.Events()                       // Unlocked, Reminder, Locked, Destroyed
log, err := m.Log("prod")                  // the vault's audit log; share this pointer
```

`Unlock` with a zero duration uses the vault's window. Any other duration must be one of `1m`, `2m`, `3m`, `4m`, `5m`, `7m`, `10m`, `15m`, `20m`, `25m`, `30m`, `1h`, `90m`, `2h` and must not exceed the app-wide cap. A stored window that is longer than a cap lowered later is shortened to the longest allowed window that still fits.

`KeepOpen` asks the biometric approver, not the sealer. The sentence is `Keep vault <name> open for <duration>`. A locked vault returns `ErrLocked`.

`Configure` writes memory, CPUs, and the stored unlock window. A nil field is left unchanged. Memory and CPUs apply at the next unlock. Changing the unlock window asks Touch ID with `Change how long vault <name> stays open to <duration>`. Memory and CPUs do not ask. The change is audited as `vault.configured`.

`SetMaxUnlock` and `SetReminderLead` re-apply the app-wide cap and the reminder lead after settings change. `Open` treats a zero `ReminderLead` as the default 2 minutes; call `SetReminderLead(0)` to turn reminders off. Open windows keep their current end; reminder callbacks are re-armed.

## One sign-in

`Setup` makes the shared sign-in and does not create a vault:

1. A random 32-byte master key.
2. A sealer key labelled `credential-vault`. `Wrap` seals the master key to it. The label is the installation, not a vault name. The Touch ID sentence is the `reason` passed to `Unlock`, `Create`, `NewRecoveryCode`, or Setup's finish prompt.
3. A recovery code that seals the master key a second time.

`Setup` calls `show(code)` then `check(code)`. After both succeed, Setup unwraps the in-memory wrapped master with the new key and the reason `Finish setting up Credential Vault`. Only if that Touch ID proof succeeds is `identity.json` written and `recovery.created` audited. Any error removes the sealer key and leaves no identity file and no `recovery.created` entry. A refusal may still be recorded as `approval.refused`. Setup when an identity exists returns `ErrExists`.

Each vault then gets a random 32-byte disk key, sealed to the master key with AES-256-GCM. The seal is bound to the vault name, so a copied `diskKey` does not open under another name. `Create` unwraps the master key (one fresh approval) to seal the new disk key. The new vault stays locked. `Create` before Setup returns `ErrNoSetup` (`finish setup first`).

`Unlock` unwraps the master key, opens that vault's disk key, and returns a copy. Wipe the copy. The manager does not keep it. The window runs from the clock supplied to `Open`.

`Recover` takes the code and the kind of a new unlock method the person chose. The code opens the master key before the new method asks anything; the new method registers, seals the master key and proves it opens it (`Recover your vaults`); then `identity.json` is written once with that method alone, and the old methods' keys are dropped. Every vault is available again without rewriting disk keys. Open windows are locked. A wrong code, a cancelled prompt or a failed write changes nothing; a wrong code and a method that was not set up are audited as `recovery.rejected`. The same code still works until `NewRecoveryCode`.

`NewRecoveryCode` unwraps the master key (Touch ID), then calls `show(code)` and `check(code)`, matching Setup. The identity is rewritten only after both succeed. A cancel or a failed check leaves the previous code in place.

`Destroy` removes one vault folder. The sign-in stays. `DestroyAll` removes every vault folder, `identity.json`, and the sealer key. Audit logs stay.

## Unlock rule

The unlock credential is global: one rule for the installation, not one per vault. The rule splits the master key (Shamir, `internal/shamir`) into one share per slot; any `k` slots rebuild it, and a check in `identity.json` (HMAC of the rebuilt key) tells a wrong combination apart. A slot counts once toward `k` and can hold several options, each sealing the same share for one method, so a spare security key is a second option in the key's slot. Every vault keeps its own disk key and its own lock window; the rule only decides what opens the master key, which is what one Touch ID approval opened before.

Methods are built into the app (`Method` in `method.go`): Touch ID today, through the existing sealer port. Each method has its own `PromptOptions`; Touch ID keeps the password fallback off, as the native sheets do.

- Setup is two steps, recovery code first. `BeginSetup` makes the master key and the recovery code, shows and checks the code, and keeps both in memory only (for `PendingSetupTTL`, 15 minutes): nothing is written and no key is made. `FinishSetup(method)` enrols the chosen method (Touch ID is the only one today; any other is `ErrMethodNotAvailable`), proves it opens the master key, then writes the rule format with the rule "Touch ID alone" in one write. A failed method writes nothing and keeps the code waiting. `Setup` is both at once. The engine refuses to begin on a Mac whose prompt-free check says Touch ID is not available, so no code is shown for a setup that could not finish.
- `AdoptUnlockRule` moves an earlier installation (Touch ID wraps the master key) to the rule "Touch ID alone" with one Touch ID prompt. Only `identity.json` changes, in one atomic write, after a copy of it is kept as `identity.v1.json`. Vault files and the recovery record stay byte for byte. The app never reads the copy; a person can put it back by hand for an earlier build. The copy is dropped once the rule asks for more than Touch ID (it would open every vault with Touch ID alone) or when recovery replaces the methods. The engine offers the move at start; `CV_NO_MIGRATE` turns the offer and the move off.
- `SetUnlockRule` replaces the rule after meeting the current one.
- What vouches for the rule (rulerecord.go, methodrecord.go). `identity.json` carries a MAC of its rule, made with the state key, and each method record carries a MAC of the key it names, with the public key for Touch ID and the Mac password. That public key comes from the call that made the key; sealing goes to the recorded key only, never to what the key file names (`sealer.ErrKeyMismatch`), and nothing is sealed for a method whose record does not check out. While the app runs it holds `identity.json` to the rule it accepted or wrote. A newly started app accepts a rule whose record and adopted mark check out. With vaults on disk it accepts nothing less without asking: no record, no mark or a record in an earlier form make every approval `ErrNeedsTrust`, `Unlock` returns the key with `Keys().Adopted()` false, and the caller asks the person with `TrustInfo` (the rule in words) and `ApproveTrust`, then seals with `AdoptVaults` and `MarkAdopted`. An installation updated from a release without records is asked that once; its method records get their public keys then (from the unlock just approved, or for a method not used since the app started from the key file, that once).
- `Recover` replaces the whole rule with "the new method alone", with the recovery code as proof. The app cannot tell a lost security key from an unplugged one, so it does not judge the old methods or keep any: the person chooses to recover, and methods that still work are added again afterwards. A lost or stolen key stops opening the vaults at once only against someone who does not hold an older copy of `identity.json` and its key files: the master key is not changed, so that older copy still opens it under the old rule once the app has restarted (rulerecord.go). It is audited as `unlock.rule-reset` (`by=recovery-code`) and `recovery.used`.
- `ResetUnlockRule` replaces the rule with methods that are already registered, with the same proof and audit. The app does not offer it; `cv-fakekey` does.

- `MethodsUsable` reports, per registered method, its own prompt-free check (`Method.Usable`): whether its key is still intact. It does not say whether a sensor can be used right now, and an unplugged key reports usable.

Every rule change writes `identity.json` once; a failure leaves the previous rule and the recovery code as they were.

A Mac with no usable Touch ID (no sensor, none paired, no fingerprint enrolled) gets `sealer.ErrNoBiometry`, never `ErrNotApproved` or an OS status: setup stops before anything is written or shown; unlock fails and nothing is recovered while the key itself is intact, so it works again once Touch ID is back.

The Mac password (`macpassword`, when `Config.MacPassword` is set) is a second Secure Enclave method: its key is approved with the login password in the system sheet, which shows the reason, so it approves actions without a confirmation window. It is not bound to the fingerprints. Setup can start with it (`FinishSetup(ctx, MethodMacPassword)`), so a Mac without Touch ID can finish setup, and it can be added, stopped and used again like the other methods. Anyone who knows the login password can meet a rule it is in, for every vault.

`Recover` works whichever method was lost, as long as some method can be set up on this Mac. Limitation: on a Mac with no Touch ID, no login password and no security key at hand, the 12 words are still right but there is nothing to put in the rule, so recovery is refused with nothing changed.

## Recovery code

128 random bits, written as 12 words from the BIP-39 English list, the same words hardware wallets use. The last word carries a 4-bit SHA-256 checksum:

```
legal winner thank year wave sausage worth useful legal winner thank yellow
```

Typing accepts any separators (spaces, commas, hyphens, line breaks), numbering such as `3.`, any letter case, and each word cut to its first four letters. An unknown word, a wrong count or a bad checksum is `ErrMalformedCode`. A well-formed code that is not this installation's is `ErrWrongCode`.

The code is stretched with HKDF-SHA256 (`crypto/hkdf`, info `credential-vault/recovery/v1`, a random 16-byte salt stored next to the seal) to an AES-256-GCM key. The lab used Argon2id. This package stays in the standard library; 128 bits of entropy is not guessable with a fast KDF.

## Unlock windows

The clock is injected. `AfterFunc` must not run its callback before it returns (`time.AfterFunc` does not). A fake clock advances the time and then runs due callbacks, so tests do not sleep.

A window schedules two callbacks: `Reminder` at `until - lead` (default lead 2 minutes), and `Locked` at `until`. The reminder is skipped when the lead is at least as long as the window, which is the case for a 1 minute window and the default lead. `KeepOpen` replaces both callbacks. `Lock` does not ask for approval. A restart starts locked: the window is not written down, because the guest is gone and the disk key was not saved.

`Events` is one buffered channel. The newest event is dropped when 64 are unread. The lock still happens.

## On disk

```
<root>/
  identity.json                 0600
  vaults/<name>/vault.json      0600
  audit/<name>/                 per-vault log
  audit/_install/               sign-in events
```

Directories are `0700`. JSON is written to a temporary file in the same directory, synced, and renamed. `identity.json` (version 2) holds the registered methods, the unlock rule (each option's sealed share), the check, and the recovery salt and seal. Version 1 held the sealer `KeyRef` and the master key wrapped by the sealer instead of the methods and the rule; `identity.v1.json` is that file kept after the move. `vault.json` holds the name, resources, unlock window, and the disk key wrapped by the master key (`CVK1` || nonce || ciphertext).

Audit kinds include `vault.created`, `vault.configured`, `vault.unlocked`, `vault.locked`, `vault.kept-open`, `vault.destroyed`, `vaults.destroyed`, `approval.refused`, `vault.unlock-failed`, `recovery.created`, `recovery.rotated`, `recovery.used`, `recovery.rejected`, `vault.recovered`, `unlock.rule-adopted`, `unlock.rule-recorded`, `unlock.rule-set` and `unlock.rule-reset`. Fields are durations, sizes, and causes. A refusal is audited. A reminder is an event and is not an audit record.

## Decisions

- One sealer key for the installation, not one per vault. Recovery rewraps the master key and every disk key stays valid. That is the difference from `src/core/vault`, which sealed each disk key to its own enclave key and to the recovery phrase.
- The sealer prompts on `Unwrap` (unlock, later creates, new recovery code). Actions that do not need the master key (`KeepOpen`, `Destroy`, `DestroyAll`) use `biometric.Approver`. After an enrollment change the old sealer key is dead, and a new Touch ID prompt can still approve a destroy.
- `Create` takes a context. The brief's sketch omitted it. Every vault, including the first, cannot be sealed without an unwrapping prompt, and that prompt has to be cancellable. `KeepOpen` takes a context for the same reason.
- Setup is a separate step from Create. The recovery code is shown and checked before any vault exists.
- The app-wide cap is a `Config` value, not a file. The settings screen's choices are 1 hour, 8 hours, and 24 hours. 24 hours does not add a per-vault option; the longest vault window is 8 hours.
- `Recover` does not rotate the code. `e09` issued a new code on recovery. Here that is `NewRecoveryCode`, and it needs an approval, which exists only after the new sealer key is in place. The new code is shown and checked before it is committed, the same sheets as Setup.
- Changing the unlock window asks Touch ID. Memory and CPUs do not, because they apply at the next unlock.
- An explicit duration longer than the cap is an error. The stored default is shortened when the cap was lowered after `Create`, so an existing vault still opens.
- `Log` takes the manager lock while it opens or returns the cached audit log, so concurrent `Log`, `Unlock`, and `Lock` share one writer map.

## Open issues

- HKDF is not a memory-hard KDF. Argon2id from the recovery-code lab needs `golang.org/x/crypto`, which this brief does not allow. The 128-bit code is the barrier.
- Wiping key bytes is best-effort. `crypto/aes` and HKDF can retain copies.
- A dropped `Events` send is silent. A UI that falls behind should also call `List`.
- `Recover` deletes the old methods' keys after the new identity is durable. A failed delete leaves a key the file no longer names (`cause=old-key-remains` on the audit record).
- If auditing Setup fails, the identity and the new sealer key are removed. The audit line for that attempt can remain.
- Two `Manager` values on one root will break the audit log's single-writer rule.
