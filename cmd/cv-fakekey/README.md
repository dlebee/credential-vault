# cv-fakekey: fake FIDO2 key test bench (TEST ONLY)

An interactive terminal to play a fake Touch ID and two fake security keys
(A and B) against the real unlock-rule code (`core/vaults`). Nothing is real.

```bash
go run -tags fakes ./cmd/cv-fakekey
```

Try: `setup`, `create dev`, `enroll keyA A`, `rule 2 touchid keyA`, `unlock dev`
(you answer the fake Touch ID and the blinking key), then `unplug A`,
`touch A off`, `pin A 1234`, `reset A`, `restart`, `reset-rule`. `help` lists all.

## What keeps it apart from the real app
- **Build tag `fakes`.** Without it nothing builds (`cmd/cv-fakekey` has no
  files). `apps/macos/packaging/check-nofakes.sh` also fails a binary that
  contains the bench banner, and already fails one that links `core/fakes/`.
- **Own data.** `~/.cache/cv-fakekey-sandbox` (or `-root`, whose name must start
  with `cv-fakekey-sandbox`). It is emptied at each start, but only when it holds
  the bench's marker file; a non-empty folder without it is refused, as is a
  symlink, the real `~/.cv`, `~/.cv-rewrite-setup`, `$CV_ROOT`, or anything
  inside or containing them.
- **No real anything.** A software enclave and in-memory keys: no Secure
  Enclave, Keychain, Touch ID, USB/HID, libfido2, network, or app settings. The
  binary links no cgo and no `apps/macos` packages.
- **Fake state lives in memory.** The fake enclave key and the fake security
  keys are gone when the process ends, so a new session starts clean (data
  folder emptied). `restart` reopens the app on the same files and keeps them.
