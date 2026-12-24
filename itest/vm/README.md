# vm

Real-VM tests for the official catalog plugins. The hypervisor is
`apps/macos/vz`. The kernel and initramfs come from `apps/macos/images`.
Touch ID is `core/fakes/biometric`. The Secure Enclave is
`core/fakes/sealer`. No dialog is shown. The owner's running Credential
Vault app is not started, stopped, or signalled.

```
make vm-plugins-test
```

That builds the images, builds each official plugin
(`make -C plugins/<id> dist`), compiles this package with
`-tags "vmtest fakes"`, ad hoc signs the test binary with
`apps/macos/vz/vm.entitlements`, and runs it. The target is opt-in and
is never part of `make test`.

A first run builds images (cached afterwards under
`apps/macos/images/cache`), boots one VM per plugin plus three
regression VMs, and downloads tools from the real sites. Expect about
20–40 minutes on a cold cache, and about 10–15 minutes when images and
plugin dists are already built. The first unlock of a new vault is a
real boot and a real LUKS format of the empty disk. The second unlock
reuses tools already on the encrypted disk and the engine download
cache under `<root>/cache/downloads`; the test requires that second
unlock to finish in under 30 seconds.

## What runs

`TestOfficialPlugins/<id>` for kubernetes, azure-cli, github-cli, git,
digitalocean, and linode:

1. Create a vault (`engine.CreateVault`, empty disk file).
2. Unlock (real VM boot, real LUKS format).
3. Install the plugin from `plugins/<id>/dist` through
   `releases.LocalFolder` with `Immutable` set, the same development
   source `apps/macos/app/devreleases.go` uses.
4. Run every tool's manifest `check` through `core/toolcheck.Run`.
5. Lock, unlock again (under 30 seconds), run the checks again (state
   survives).
6. Destroy.

Azure CLI is installed with optional kubelogin so that tool's check
runs too. Git is planned with `hosts: [github.com]`.

`TestHostAzThroughVault` turns on "Use this sign-in for az in Terminal"
(with a temporary HOME), then sends requests the way az on the Mac does.
A host without a rule is refused by name, a temporary rule opens it, and
removing the rule closes it again. No Azure account is used.

Regression tests, one VM each:

- `TestCreateVaultEmptyDiskUnlocks` — a vault made by `CreateVault`
  (empty disk file) unlocks.
- `TestLockDuringStartLeavesNoStaleSession` — `Lock` after
  `UnlockAfterApproval`'s callback, while the VM is starting, leaves
  the vault locked and the next `Unlock` works.
- `TestConfigureUnlockWindowThenRelock` — `Configure` of an open
  vault's unlock window, then lock and unlock again.

## Decisions

- The engine is the real `core/engine`. Sources are the public tool
  sites (`Sources` nil / zero `toolsrc.Resolver`). Daemon binaries are
  the linux assets in `dist/`; `DaemonFile` is unset.
- Fake Touch ID is scripted one approval at a time, matching the
  integration suite. Setup uses the fake native prompt, which confirms
  the recovery code by default.
- The hypervisor is wrapped so the test can pass the `vm.Machine` to
  `core/toolcheck.Run`. The engine does not call toolcheck on install
  in this round.
- Engine roots live under `/tmp` so a vault name stays short.
- `Tool.Check` is read from `spec/manifest`. Checks run through
  `core/toolcheck.Run`.

## Open issues

- Plugin daemons look up tools on `PATH` or in the guest tools
  directory. A check runs the tool by name through the agent, which is
  the contract; a daemon that cannot find the tool is a separate guest
  `PATH` issue.
- These tests need `darwin`, cgo, and the virtualization entitlement.
  They do not run on Linux.
