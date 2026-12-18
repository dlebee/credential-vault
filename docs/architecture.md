# Architecture

## Pieces

```
 macOS host                                   vault VM (Linux, own kernel)
┌──────────────────────────────┐   vsock    ┌──────────────────────────────┐
│ cv daemon (signed, Go)       │◄──────────►│ cv-agent                     │
│  - Touch ID / Secure Enclave │            │  - unlocks LUKS disk at boot │
│  - boots VMs (VZ framework)  │            │  - checks signed approvals   │
│  - unlock windows, TTLs      │            │  - runs provider plugins     │
│  - 127.0.0.1 listeners       │            │  - holds the real credentials│
└──────▲───────────────▲───────┘            └──────────────────────────────┘
       │               │
   cv CLI         cv-mcp (MCP server for AI agents)
```

Everything is Go except a small Swift/Objective-C piece for the Secure Enclave and Touch ID (see [../src/README.md](../src/README.md)). `cv` and the runner ship as one signed binary. The runner lives in `cv daemon`, which `launchd` starts.

- **cv-runner** (`src/runner`): boots vaults on Apple's Virtualization.framework. It's the only thing that talks to a vault. It has no console, no ssh, no shared folders and no host-side sockets for the VM. It's signed with a Developer ID, uses the hardened runtime and library validation, and is installed root-owned.
- **cv-agent** (`src/guest`): runs inside the vault. An initramfs hook receives the disk key over vsock. After boot, the agent serves requests from the runner and loads the provider plugins.
- **cv** (`src/cli`): the user's command line. It talks to the runner.
- **cv-mcp** (`src/mcp`): an MCP server with tools such as `list_vaults`, `request_unlock(vault, reason, duration)` and `run(vault, command)`. It returns output only, never secrets.
- **Providers** (`src/providers/*`): one plugin per kind of credential. Each provider has a guest part (holds and uses the credential) and an optional host part (the stand-in the user's tools see).

## Keys and unlock

1. On `cv create`, the runner makes a random 32-byte disk key and formats the guest disk as LUKS2. It wraps the key (ECIES) to a new Secure Enclave P-256 key created with `[.privateKeyUsage, .biometryCurrentSet]`. The key can't be exported and has no passcode fallback. The host stores only the Secure Enclave handle and the wrapped key.
2. On `cv unlock`, the runner shows Touch ID with the vault's name and the reason, and unwraps the key in memory. It derives `disk_key = HKDF(unwrapped, sha256(kernel ‖ initrd))`, so a tampered boot image gets a wrong key. It boots the VM, sends the key over vsock to the initramfs (`cryptsetup open --key-file=-`), and zeroes its copy. The key never appears in argv, env, logs or files.
3. VM save/restore is never used, because it would write guest RAM, key included, to disk.
4. When the window ends, the runner closes listeners, cuts open streams and shuts the VM down.

## Step-up approvals

Inside a read window, sensitive requests need a fresh touch. Each vault's policy says which ones, for example writes, `exec`/`attach`/`port-forward` and reading secrets. The steps:

1. The agent sends a nonce and a short summary of the request.
2. The runner shows Touch ID with that summary and signs `(nonce, summary)` with a second Secure Enclave key (biometry, no caching).
3. The agent checks the signature against the public key stored on the encrypted disk.

Host root can't forge an approval without a finger, and a nonce can't be replayed.

## Per-vault limits

Each vault has its own Secure Enclave keys, disk and window. A stopped vault costs only disk space. A running one costs a few hundred MB to 2 GB of RAM, depending on what it holds.

## Pairing AI agents (MCP)

An agent can't just connect to `cv-mcp` and start asking for unlocks. It has to **pair** first:

1. The agent's MCP client asks to pair, giving its name.
2. `cv` shows a Touch ID prompt: "Pair agent *<name>* with vaults: dev, prod?". You pick the vaults and approve.
3. The agent gets its own token, scoped to those vaults and stored by its MCP client. Every later unlock or run is tagged with the agent's name, and that name appears in the Touch ID prompt.
4. `cv agents list` / `cv agents revoke <name>` show and remove pairings.

A paired agent can still only *ask*. Each unlock and each step-up request still needs your finger.
