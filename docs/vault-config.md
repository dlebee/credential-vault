# Vault configuration (draft)

Each vault is described by one file, `~/.cv/vaults/<name>.toml`. It contains no secrets. Secrets go in through `cv` after the vault is unlocked, and they never leave it.

```toml
[vault]
name = "prod"
description = "Production clusters and the elevated Azure login"
unlock_window = "10m"        # how long one Touch ID keeps the vault open
max_window = "30m"           # the longest window a caller (or agent) may ask for
memory = "1G"
network = "egress-only"      # no inbound from the host network

# Requests that need a fresh Touch ID, even inside an open window
step_up = ["write", "exec", "port-forward", "secrets-read"]

[[provider]]
type = "azure-cli"
tenant = "contoso.onmicrosoft.com"
deny = ["account get-access-token"]   # never print raw tokens

[[provider]]
type = "kube-context"
contexts = ["prod-eastus", "prod-westeu"]

[[provider]]
type = "azure-key-vault"
vaults = ["kv-prod-shared"]
reveal = "step-up"           # one secret at a time, fresh touch each time
```

## Suggested split

Split vaults by risk, not by tool: for example, `dev` (long windows, no step-up) and `prod` (short windows, step-up for anything that changes state). Each vault is unlocked separately, so opening `dev` leaves `prod` sealed.
