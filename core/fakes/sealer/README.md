# sealer fake

Software Secure Enclave for tests. Built only with `-tags fakes`, so a release binary that omits the tag cannot link this package.

```go
enc := sealer.New(approver) // approver is port.Approver
ref, err := enc.CreateKey(ctx, "prod")
blob, err := enc.Wrap(ctx, ref, plaintext)
plain, err := enc.Unwrap(ctx, ref, blob, "unlock prod")
enc.SimulateEnrollmentChange() // every current key starts returning ErrKeyInvalidated
```

`New` takes the biometric approver. `*Enclave` implements `core/ports/sealer.Sealer`.

## API

| Symbol | Behaviour |
|---|---|
| `New(approver)` | Empty enclave. A nil approver still wraps; unwrap returns an error. |
| `CreateKey` | P-256 key bound to the current enrolment generation. Refuses an empty label. |
| `Wrap` | Public-key seal. The approver is not called. |
| `Unwrap` | One fresh `Approve` call. Opens the blob only for `Approved`. |
| `Delete` | Drops the key, including one already invalidated. |
| `SimulateEnrollmentChange` | Nils every private key and bumps the generation. Later `CreateKey` calls work. |
| `Keys` | Count of keys still held, including invalidated keys that have not been deleted. |

`Wrap` and `Unwrap` of an invalidated key return `ErrKeyInvalidated` and do not prompt. A reference that was never issued, or whose label does not match, is `ErrUnknownKey`.

## Decisions

- Same construction the macOS enclave lab settled on, implemented in software: ephemeral P-256 ECDH, HKDF-SHA256, AES-256-GCM. KDF info is `credential-vault/sealer/v1` (this package's own domain separation). Salt is ephemeral public key concatenated with the recipient public key. Associated data is the key id, a `0x00` byte, and the label.
- Blob layout: `CVS1`, 65-byte uncompressed ephemeral public key, 12-byte nonce, ciphertext with the 16-byte GCM tag. A second wrap of the same plaintext differs, because the ephemeral key and the nonce are random.
- Long-term private keys live in an in-memory map. `KeyRef` is a random 16-byte hex id plus the label. There is no export method. `Delete` and `SimulateEnrollmentChange` drop the `*ecdh.PrivateKey`.
- The approver runs without the enclave lock, so a prompt cannot stall `Wrap` or `CreateKey`. After approval the key is looked up again, so a delete or enrolment change during the prompt still wins.
- A blob with a bad header or an ephemeral point that is not on the curve is rejected before the prompt. A blob that parses, then fails GCM (flipped ciphertext, flipped nonce, wrong key), is rejected after the prompt. Those failures are `wrapped data rejected` and are not `ErrNotApproved`.
- `CreateKey`, `Wrap`, `Unwrap`, and `Delete` return the context error when `ctx` is already done, and they do not prompt in that case.

## Open issues

- This is a test double. Private keys are ordinary process memory. `crypto/ecdh` offers no wipe of a `PrivateKey`; dropping the pointer is as far as this fake goes. `wipe` on ECDH and HKDF outputs is best-effort.
- Keys vanish when the process exits. The real enclave port is what persists a handle across launches.
- The blob format is private to this fake. A macOS sealer can mirror the KDF and framing, but blobs are not exchanged with production.
- `SimulateEnrollmentChange` on a nil `*Enclave` returns without an error, because the method has no result. Every other method on a nil receiver returns an error.
- Id collisions are retried. A collision of 128-bit ids is untested because the test cannot force one without replacing `crypto/rand`.
