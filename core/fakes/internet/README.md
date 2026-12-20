# internet

A fake internet for credential-vault integration tests. It is built only with `-tags fakes`. Release builds leave the tag unset, so the servers are not compiled.

```
go test -race -tags fakes ./core/fakes/internet/...
```

## What it is

`Start` generates a CA and one `httptest` TLS server per hostname plugins dial:

| Host | What it serves |
|---|---|
| `github.com` | Device-code sign-in, git smart HTTP |
| `api.github.com` | `GET /user` |
| `login.microsoftonline.com` | Entra discovery, device code, token |
| `management.azure.com` | Subscriptions, tenants, AKS clusters, kubeconfig |
| `aks-prod-dns-1a2b.hcp.eastus.azmk8s.io` | Kubernetes API, including a watch |
| `api.digitalocean.com` | Account, DOKS clusters, kubeconfig |
| `api.linode.com` | Account, LKE clusters, kubeconfig |

Each certificate's DNS name is that host, signed by the process CA. `DialContext` connects `host:443` to the loopback server. A normal `net/http` client, given `CertPool` or `Client`, talks to the fakes by their real names and does not use DNS or a proxy.

Any other name, or any port other than 443, fails with `ErrUnknownHost`.

## API

```go
net, err := internet.Start(internet.Config{})
defer net.Close()

client := net.Client() // trusts the CA, dials through net.DialContext
```

`Config` replaces tokens. Empty fields keep the `Default*` constants. An empty `ARMToken` means ARM accepts the Entra token.

| Method | Behavior |
|---|---|
| `DialContext` | `tcp`/`tcp4`/`tcp6` to `Hosts()` on port 443. Names are matched case-insensitively, with one trailing dot ignored. |
| `CertPool` | Copy of the CA pool. Do not share one pool across goroutines that add certs. |
| `CACertPEM` | PEM of that CA. Kubeconfigs embed it. |
| `Transport` / `Client` | HTTPS client for the fakes. `Proxy` is forced off. `Client` has no timeout. |
| `SetRejectTokens(service, on)` | Authenticated calls to that service answer 401, including the right token. Device-code and token endpoints stay up. |
| `SetDelay(service, d)` | Wait before answering. The wait stops if the request is cancelled. Zero clears it. Negative returns an error. A non-zero per-service delay replaces the `ServiceAll` delay. |
| `SetCloseMidStream(service, on)` | When `service` is `ServiceAKS` or `ServiceAll`, the pod watch closes the TCP connection after the first event. |
| `ApproveGitHub` / `ApproveEntra` | The current device flow's next poll returns a token. A new device-code request goes back to pending. |

`service` is `ServiceAll`, `ServiceGitHub`, `ServiceEntra`, `ServiceARM`, `ServiceAKS`, `ServiceDigitalOcean`, or `ServiceLinode`. Anything else returns an error. Methods on a nil `*Internet` return an error and do not dial the real network.

Authenticated calls accept `Authorization: Bearer`, `Authorization: token` (GitHub), or HTTP Basic whose password is the token.

## Lab fixture

The constants match the component samples in `docs/rewrite/samples`.

| | |
|---|---|
| GitHub | login `lab-user`, user code `LAB1-CODE`, page `https://github.com/login/device`, token `gho_lab` |
| Entra | `lab@example.com`, tenant `Lab Tenant` (`11111111-1111-1111-1111-111111111111`), user code `LABCODE1`, page `https://microsoft.com/devicelogin`, token `entra-lab` |
| Azure | Subscription A `sub-a` has `aks-prod` (`rg-prod`, eastus, 1.29.7). Subscription B `sub-b` has `aks-staging` (`rg-staging`, eastus, 1.39.0). |
| AKS API | Bearer `aks-lab`. Namespaces `default` (pod `lab`, Running) and `kube-system` (no pods). |
| DigitalOcean | `lab@example.com`, cluster `doks-lab` in `nyc1` at 1.30.2 |
| Linode | `lab@example.com`, cluster id `101`, label `lke-dev`, `us-east`, 1.29.4 |

Both AKS kubeconfigs point at `AKSHost` and carry `DefaultAKSToken` plus the test CA. DOKS and LKE kubeconfigs name `DOKubeHost` and `LinodeKubeHost`; those names are not served.

## Decisions

- One server per hostname, instead of one server and SNI, so a connection is already bound to a service before TLS.
- Listeners are `127.0.0.1:0`. `httptest` sometimes falls back to IPv6; forcing IPv4 keeps `tcp4` dials working.
- Device flows do not advance with the clock. Polls return `authorization_pending` until `ApproveGitHub` or `ApproveEntra`. GitHub reports that error as HTTP 200. Entra reports it as HTTP 400. That is what `gh` and MSAL each look for.
- The Entra `id_token` is an ES256 JWT. `GET /{tenant}/v2.0/.well-known/openid-configuration` and `GET /{tenant}/discovery/v2.0/keys` publish the key. The access token itself is the opaque `EntraToken`, which is the string ARM checks. The tenant segment (`organizations`, `common`, a tenant id, v1 or v2 paths) is not compared to `EntraTenantID`.
- `listClusterUserCredential` returns a kubeconfig with a static bearer token, not a kubelogin exec block, so the fake API can check the same token. The request body is ignored.
- Git smart HTTP checks the token and returns a real pkt-line advertisement (`HEAD` and `refs/heads/main`) plus a short upload or receive result. It is not a repository.
- `SetRejectTokens` does not apply to the OAuth endpoints. A test can force 401s and still finish a sign-in.
- `Client` sets `Proxy` to a function that returns nil. A nil `Proxy` field would mean `ProxyFromEnvironment`, which could leave the machine.
- Standard library only.

## Open issues

- `graph.microsoft.com`, GitLab, Bitbucket and Azure DevOps are not hosted.
- No DOKS or LKE API server. Their kubeconfig server names fail in `DialContext`.
- Git responses are not a packfile, and there is no Git LFS, so `git clone` cannot check out a tree.
- The Entra access token is not a JWT. A client that reads `tid` from the access token, rather than from `id_token`, will not find it.
- The device-code `interval` is 5. The fake does not answer `slow_down` when a client polls faster.
- ARM does not require `api-version`.
- Both AKS clusters are served by the one API at `AKSHost`.
- `net/http` with `DialContext` speaks HTTP/1.1. A client that forces HTTP/2 has to dial with `DialContext` itself and set `ServerName` to the hostname.
