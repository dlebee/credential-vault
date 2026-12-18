# 2026-12-17: Feasibility lab

Before writing any code: can the building blocks on macOS (Apple Silicon, Darwin 25.6) do what the design needs? Throwaway sandboxes were deleted afterwards.

## Results

| # | Claim | Test | Result |
|---|---|---|---|
| 1 | A Secure Enclave key can be biometry-only, with no passcode fallback | CryptoKit P-256 SE key, `[.privateKeyUsage, .biometryCurrentSet]`, from an unsigned CLI. Unwrap tried with UI disallowed | **Pass.** Refused with "User interaction required", `AvailableMechanisms=(1)`: biometry only |
| 2 | The key can't be exported | Export attempted | **Pass.** Refused |
| 3 | Wrapping a disk key needs no prompt, unwrapping does | ECIES-wrapped a 32-byte key with the public key, then tried to unwrap | **Pass.** Wrap is silent, unwrap needs Touch ID |
| 4 | A copied key handle is useless without Touch ID | The 569-byte SE handle used by a second process, and a copy of it | **Pass.** Both refused without Touch ID |
| 5 | A same-user process can't read a VM's memory | `task_for_pid` / `task_read_for_pid` as the user on a libkrun VM process, a Virtualization.framework VM process, and a plain `sleep` | **Pass.** Refused for all three |
| 6 | The proxy hops cost little | Kubernetes API request (AKS), direct vs through two local TCP relays, 15 requests each | **Pass.** p50 221 ms vs 225 ms |
| 7 | Root can't read a running VM's memory with SIP on | — | **Untested.** Needs sudo and a SIP-on machine |

## Existing tools checked as vaults

None meets the "no use without Touch ID" rule as-is:

| Tool | Own kernel | Disk encrypted | Way in without Touch ID |
|---|---|---|---|
| NVIDIA OpenShell (libkrun) | Yes: a separate `boot_id` per sandbox | No: a marker written in the guest was found by grep in the host overlay file | The unencrypted mTLS client key file. A copy in another HOME opened a shell |
| Lima (vz) | Yes | No | The host-side ssh key |
| Tart | Yes | No | Guest agent (`tart exec`), VNC |
| UTM | Yes | No | `utmctl exec`, console |
| vfkit | Yes | No | Vsock exposed as host unix sockets |

Conclusion: a custom runner on Virtualization.framework, with no console, ssh or host-exposed sockets, is needed. Tart or Lima remain useful for building base images.

## Also noted

- `sudo` with `pam_tid` has a password fallback and timestamp caching, so it doesn't meet the rule.
- `sc_auth create-ctk-identity -k p-256-ne -t bio` creates SE-backed ssh identities. Whether `-t bio` falls back to the password is untested.
