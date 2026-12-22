# credential-vault

**Status: early macOS app, version 0.2. Not audited, not for real credentials yet.**

What works today: a macOS app with a menu bar icon and a vaults window. The first-run wizard shows a 12-word recovery phrase once and makes you type two words back. You can create vaults, unlock them with Touch ID for a time window, lock and destroy them, recover them all after a fingerprint change, and see a hash-chained activity log. Unlocking boots the vault: a small Linux VM with no network card, whose data disk is encrypted with the key Touch ID releases. Inside it you can sign in to the Azure CLI (device code); its network goes only through an allowlisting proxy on the Mac, and every connection is logged. Kubernetes stand-in contexts come next.

```sh
make test                 # unit and integration tests (no Touch ID needed)
./scripts/build-images.sh # vault kernel and initramfs (agent, mke2fs, TLS roots); no base image, no Docker
./scripts/build-app.sh    # builds build/credential-vault.app
make vmtest e2etest       # boots real vault VMs
open build/credential-vault.app
```

## Why

Elevated credentials normally sit in plain files under your home folder (`~/.azure`, `~/.kube/config`, token caches). Any process running as you can read them: a malicious package, a compromised editor extension, or an AI agent following a prompt injection. Being admin doesn't help, because admin can read those files too.

credential-vault keeps them sealed:

- **Encrypted at rest with a key only your finger releases.** Each vault's disk key is wrapped by a Secure Enclave key marked biometry-only, with no password fallback. Copying the disk image, or reading it as root, gives nothing.
- **Your Mac never holds the credential.** Tools on the host get stand-ins: a kubeconfig with no token in it, an `az` that runs inside the vault. The real secret never leaves the VM.
- **Time-boxed unlocks.** One Touch ID opens a vault for a few minutes, then it locks and shuts down. Risky actions (writes, `exec`, reading secrets) can require a fresh touch every time.
- **Many vaults, one finger, separate unlocks.** Unlocking your dev vault doesn't open production. Each vault has its own key, window and rules.
- **Destroying is always allowed.** You can delete a vault without Touch ID. You can never *use* one without it.

## How it feels (planned)

```sh
cv create prod --provider kube-context --provider azure-cli
cv kube use prod                  # adds stand-in contexts cv/prod/* to ~/.kube/config (no credentials)
cv unlock prod --for 10m          # Touch ID prompt: "Unlock vault prod for 10 minutes"
kubectl --context cv/prod/prod-eastus get pods   # goes through the vault
az group list                     # with `cv shell-init`, az runs inside the vault; only the output comes back
cv lock prod                      # or wait for the window to close
cv destroy prod                   # no Touch ID needed
```

An MCP server lets an AI agent *ask* for an unlock. The agent gives a reason, and that reason is shown in the Touch ID prompt. The agent only ever sees command output, never the credentials.

## Repository layout

| Folder | What it holds |
|---|---|
| [src/](src/) | The code: the macOS runner, the guest side, the `cv` CLI, the MCP server, and one folder per provider |
| [docs/](docs/) | Architecture, threat model, known risks, vault configuration, providers |
| [audit/](audit/) | Security audits of the code in this repo, with evidence |

## Requirements (planned)

macOS on Apple Silicon or Intel with Touch ID, and Apple's Virtualization.framework. Linux guests have no per-host VM limit beyond RAM and CPU.

## Known limits

Read [docs/known-risks.md](docs/known-risks.md) before trusting this with anything. In short: while a vault is unlocked and running, an attacker with root or kernel-level control of your Mac could read its memory. Short windows and shutting the VM down at the end of each window keep that exposure small.

## License

[Apache-2.0](LICENSE). Free for anyone to use, change and share, commercially or not.
