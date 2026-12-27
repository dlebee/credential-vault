# sealer

Secure Enclave sealer for `core/ports/sealer`. Each key is a CryptoKit
`SecureEnclave.P256.KeyAgreement.PrivateKey` created with
`SecAccessControl` flags `biometryCurrentSet` and `privateKeyUsage`,
the same construction as `src/macos/enclave`. The key's
`dataRepresentation` is an encrypted blob only this Mac's Secure
Enclave can use. That blob, the public key, and the label are stored
in a 0600 file `<root>/sealer/<KeyRef.ID>`. Root is `$CV_HOME` when
that is set, otherwise `~/.cv`.

```go
s := sealer.New(approver) // approver is biometric.New()
ref, err := s.CreateKey(ctx, "credential-vault")
blob, err := s.Wrap(ctx, ref, master)
plain, err := s.Unwrap(ctx, ref, blob, "unlock prod")
err = s.Delete(ctx, ref)
```

`CreateKey` and `Wrap` do not prompt. `Wrap` uses the public key:
ephemeral P-256 ECDH, HKDF-SHA256, AES-256-GCM (the same construction
as `src/core/seal`). The blob is `cvseal1\n` plus the ephemeral public
key, nonce, and ciphertext. The key label is the GCM additional data.

`CreateKey` returns the new key's public key in the `KeyRef`, from the
enclave's answer and not from the key file read back. `Wrap` seals to
the public key in the `KeyRef` it is given and to no other: the key
file can be rewritten by any process of the user, and sealing asks
nobody, so a file that names another public key is refused
(`ErrKeyMismatch`) and a `KeyRef` without one seals nothing
(`ErrNoPublicKey`). `UnwrapKey` is `Unwrap` that also returns the public
key the unwrap used (a blob opens only with the enclave key whose
public key it was sealed to), for references made before they carried
one; `StoredPublicKey` reads the key file and proves nothing.

`Unwrap` first asks the person: `LAContext.evaluatePolicy` with the
caller's reason (Touch ID only for a Touch ID key, the Mac password
sheet for a password key) must succeed. Only then is the enclave key
loaded, with that same context, for ECDH. The key file can be replaced
by any process of the user, so the prompt does not depend on the access
control of the key in it: a key made without one still asks. A new fingerprint
invalidates the key (lab e07, CryptoTokenKit -3). That maps to
`sealer.ErrKeyInvalidated`. `Delete` still removes the file.

`Wrap` does not probe the private key. Wrapping needs only the public
key, so an enrolment change is reported on unwrap.

No keychain access group is required. Ad hoc signing is enough.

## Key policies and detection

`CreateKey` makes a Touch ID key. `CreateKeyWithPolicy(ctx, label, policy)`
on the concrete `*Sealer` also offers the Mac login password
(`PolicyPassword`, its own key, one per unlock method). The policy is stored in the
key file (`policy`, absent for Touch ID keys, so older builds still read
them; other keys use a version 2 file an older build refuses) and decides whether the unlock sheet shows "Use Password…". Creating
and wrapping never prompt.

`ReadCapabilities` and `Detect` say which methods this Mac can offer,
without a prompt. Not yet tested on real hardware: the password path through a real
sheet, a Mac with no Touch ID, and a login password change.

## Build and test

```bash
make -C apps/macos/native sealer
go test -race -count=1 ./apps/macos/native/sealer
```

Without make, compile fails with:
`libcvsealer.a missing; run make -C apps/macos/native sealer`.

Automated tests fake the native create/agree calls, check the file
store under a temporary `CV_HOME`, and round-trip the wrap blob with a
software P-256 key. Manual create/wrap/unwrap/delete is
`TestManualCreateWrapUnwrapDelete` (`-tags manual`). Unwrap reasons
start with `LAB TEST: please TOUCH` and `LAB TEST: please CANCEL`.
The owner runs:

```bash
make -C apps/macos/native sealer
go test -tags manual -count=1 -timeout 3m ./apps/macos/native/sealer -run Manual
```

The manual test sets `CV_HOME` to a temporary directory so it does not
write into the live `~/.cv`.

## Label rules

- Label is required, valid UTF-8, at most 300 code points, no control
  characters. The installation label is `credential-vault`.
- `KeyRef.ID` is a random 16-byte hex name. The file is
  `<root>/sealer/<id>`. Lookup uses id and label together. A mismatch
  is `ErrUnknownKey`.
- Two keys may share a label (recovery creates a new key before the
  old one is deleted). The id distinguishes them.

## Decisions

- File blob, not the data protection keychain. The keychain needs
  `keychain-access-groups`, which macOS refuses for ad hoc signed
  binaries (killed at launch). The previous app already proved the
  file blob.
- Wrap is ECDH + HKDF + AES-GCM in Go, matching `src/core/seal`.
  Swift only creates the key and performs Touch ID ECDH.
- Unwrap does not call `approver.Approve` first. The native call asks
  once with its own `LAContext` and hands that context to the key, so
  the key's access control is met by the same approval and the person
  sees one dialog (`TestManualOneSheetPerUnwrap`). A password key on a
  Mac with Touch ID is the exception to check by hand: the first sheet
  may accept a fingerprint, and the key then still asks for the
  password. `New` still takes the biometric approver so the app can
  pass `biometric.New()`.
- Context cancel invalidates the `LAContext`, same as biometric.

## Open issues

- `core/vaults` still treats a failed `Wrap` as the signal that a key
  is unusable for recovery. Wrap with the public key succeeds after
  an enrolment change; unwrap is what reports `ErrKeyInvalidated`.
