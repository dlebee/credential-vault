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

[[provider]]
type = "azure-cli"
tenant = "contoso.onmicrosoft.com"

[[provider]]
type = "kube-context"
contexts = ["prod-eastus", "prod-westeu"]
```

## Suggested split

Split vaults by risk, not by tool: for example, `dev` (long windows) and `prod` (short windows, signed in with an account that can do only what you need there). Each vault is unlocked separately, so opening `dev` leaves `prod` sealed.
