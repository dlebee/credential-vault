# Source

Milestone 1 is in:

| Path | What it is |
|---|---|
| `cmd/cv/` | `cv`, the engine. The app runs `cv engine` and talks JSON lines to it. Its CLI commands are internal for now |
| `guest/agent/` | The vault's `/init` inside the VM: takes the disk key over vsock, opens the encrypted data disk, relays network to the Mac, runs commands |
| `macos/vm/` | Boots vault VMs on Virtualization.framework; the allowlisting, logging egress proxy |
| `core/runner/` | The per-OS interface for running a vault |
| `macos/app/` | The SwiftUI app: menu bar, onboarding wizard, vaults window, activity log |
| `core/vault/` | Vaults on disk: create, unlock window, lock, destroy |
| `core/seal/` | ECIES sealing (P-256 ECDH, HKDF-SHA256, AES-256-GCM), bound to the vault name |
| `core/recovery/` | The 12-word recovery phrase (BIP-0039 words and checksum), turned into a P-256 key pair with Argon2id |
| `core/keystore/fake/` | A software keystore for tests, so the tests need no Touch ID |
| `core/keystore/` | The one interface each OS implements: a biometric-only hardware key |
| `platform/` | Picks the keystore for the OS being built (Go build tags). Only macOS is implemented; other OSes compile and refuse |
| `core/audit/` | Append-only, hash-chained audit log |
| `macos/enclave/` | `enclave.swift`, the only native code (Secure Enclave key + Touch ID ECDH), built as a static library and linked into `cv` through cgo. There's no helper process |

The plan below is the target layout.

## Platforms

macOS comes first. Only macOS is being built now. Windows may come later, in its own folder, as a separate implementation (Windows Hello, the TPM, Hyper-V). Both share one Go core: the CLI, MCP server, providers and proxy. No local web UI. The one HTTP listener is the MCP endpoint (`127.0.0.1:7412/mcp`), on only while MCP is on, and every request needs a pairing's code as `Authorization: Bearer`. A native menu bar app (SwiftUI) may come later.

```
src/
  core/        shared Go: vault model, providers, proxy, MCP, CLI
  macos/       runner on Virtualization.framework + Secure Enclave / Touch ID helper
  windows/     later: Hyper-V + TPM / Windows Hello
  guest/       cv-agent inside the Linux VM (shared by both platforms)
```

The table below names the planned parts. The folders in the repo today are placeholders and will move under this layout once code lands.

## Language: Go, with one small native piece

Almost everything is Go. One `cv` binary on the host, and one `cv-agent` binary inside each vault (`linux/arm64`, static).

| Folder | Language | What it is |
|---|---|---|
| `cli/` | Go | `cv`, the user's command line, and `cv daemon`, which keeps unlock windows open and serves the local listeners. One binary, signed with a Developer ID, hardened runtime, `com.apple.security.virtualization` entitlement |
| `runner/` | Go + ~200 lines of Swift/Objective-C via cgo | Boots and stops VMs through Virtualization.framework (the Go bindings `github.com/Code-Hex/vz`), and talks over vsock. The native piece does **only** the Secure Enclave and Touch ID calls (CryptoKit / LocalAuthentication), kept tiny so it's easy to audit |
| `guest/` | Go | `cv-agent` inside the VM: the initramfs unlock hook, the vsock server, approval-signature checks, and hosting the providers |
| `mcp/` | Go | MCP server for AI agents (official Go MCP SDK): `list_vaults`, `request_unlock`, `run`. Output only, never secrets |
| `providers/` | Go | The built-in providers, compiled into `cv` and `cv-agent` |

Why Go: the Kubernetes proxy can use `client-go` and the standard library's upgrade-aware reverse proxy. Cross-compiling the guest agent is trivial. And one language keeps the audit surface small. Go can't reach the Secure Enclave without native code, which is why that one piece is Swift/Objective-C.

## Providers: built in now, plugins later

The supported providers (`azure-cli`, `kube-context`) live in this monorepo and are compiled in, so there's nothing to download. Each one implements a Go interface (`providers/provider.go`, planned):

```go
type Provider interface {
    Name() string
    // Guest side: set up tools and credentials inside the vault, then serve requests.
    Setup(ctx context.Context, v Vault) error
    Handle(ctx context.Context, req Request) (Response, error)
    // Host side: the stand-ins the user's own tools see (kubeconfig entries, shell shims).
    HostIntegration(v Vault) []Integration
    // Policy: classify each request as read / write / secret-read, and list denied commands.
    Classify(req Request) Class
}
```

Keeping that interface means outside plugins can be added later, for example as separately signed binaries, without changing the core.

## Releases

One version for everything. Each GitHub release ships the signed and notarized `cv` for macOS arm64, plus the base vault image with `cv-agent` inside. A Homebrew tap comes later.
