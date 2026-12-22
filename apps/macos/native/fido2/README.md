# fido2

Security keys (YubiKey and other FIDO2 keys) for `core/ports/fido2`, through
libfido2 with the hmac-secret extension. A key is registered once for the whole
installation, not per vault. For a 32-byte salt the key returns a 32-byte secret
that is produced inside it, only after a touch (and the PIN, when the key has one).

```go
tok := fido2.New()
c, err := tok.Enroll(ctx, "credential-vault.local", askPIN)       // one touch
secret, err := tok.Secret(ctx, "credential-vault.local", c, askPIN, salt) // one touch
```

`core/vaults` turns this into the `fido2` unlock method (`method_fido2.go`).

## Build

libfido2, libcbor and OpenSSL's libcrypto are linked **statically** (about
1.2 MB more in the binary, nothing extra to sign or notarize). Build them from
the pinned sources in `third_party/fido2/manifest.txt`:

```bash
make -C apps/macos/native fido2
```

That downloads the three tarballs, checks their sha256 and builds them for
this Mac's processor (`ARCH=arm64` or `amd64` picks one), macOS 13.3, into `libs/` (ignored by git). Without a network, copy
prebuilt archives instead: `CV_FIDO2_FROM="<prefix> <prefix>" make ...`.
`go build` without `libs/` fails at compile time with a message naming the target.
On Linux the tests use the distribution's libfido2 through pkg-config.

## Tests

```bash
go test -tags fakes -race -count=1 ./apps/macos/native/fido2/...
```

The real libfido2 runs against **software keys** (`internal/virt`, tag `fakes`)
through libfido2's I/O hooks. libfido2 does the CTAPHID framing, CBOR, ECDH, PIN
protocol and hmac-secret; only the key is software. No device, window, prompt or
root. The virtual key is never linked into a release build
(`apps/macos/packaging/check-nofakes.sh` checks that).

## Manual test with a real key

Needs a security key. The test registers a throw-away credential (not a
resident key; one credential slot), asks for secrets and checks them. Prompts say
`LAB TEST: please TOUCH the key`.

```bash
make -C apps/macos/native fido2
CV_LAB_PIN=<pin, only if the key has one> go test -tags manual -count=1 -timeout 5m -v ./apps/macos/native/fido2 -run Manual
```

## What is not tested here

The USB HID transport (IOKit) against hardware; real touch and blink timing;
cancelling a pending touch on a real key; two keys plugged in at once on a real
USB hub; a YubiKey Bio. All need a real key.
