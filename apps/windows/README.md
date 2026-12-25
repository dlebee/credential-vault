# Windows app

A separate app from `apps/macos`; both share `core/`, `ui/` and the vault image. Windows 11, Home included, amd64.

## How it fits together

- **The service** (`cv-service.exe`, account `NT SERVICE\CredentialVault`) holds everything: engine, plugins, keys, disks
  and VMs. For each signed-in person it starts one process, and that one starts a process for every open vault.
- **The window** (`Credential Vault.exe`) runs as the person. It draws the page, the tray icon and the buddy, and asks
  Windows Hello or a security key when the service needs an approval. It holds no vault.
- **`cv.exe`** is the helper for git, MCP clients and shells, as on the Mac.
- An administrator is needed once, when the app is first set up: it copies the app to Program Files, makes the service
  and turns on Virtual Machine Platform. If that was off, Windows restarts once. The window checks all of it at every start.

| Folder | What |
|---|---|
| `build/` | Builds the whole app: `go run ./apps/windows/build`, into `dist/Credential Vault/`. Needs Go and Node |
| `cmd/credential-vault/` | The window, tray icon, buddy and first-run page |
| `cmd/cv-service/` | The service; also `install`, `remove [-all]`, `az-path` and `check` |
| `host/` | The engine in the service, and the window's connection to it |
| `install/`, `place/` | Setup and removal; where things are kept |
| `link/` | The named pipe between the two, and who may use it |
| `keys/`, `webauthn/` | Unlocking with Windows Hello and security keys; Windows' own prompts for them |
| `prompt/` | The app's own prompts: secrets, PINs, approvals, recovery code |
| `whp/`, `images/`, `plugins/` | The VM on the Windows Hypervisor Platform, its image, plugins for development versions |
| `loginbox/` | The throwaway browser: its VM in the service, its window in front of the person |
| `testdesk/` | Runs window tests on a desktop of their own |
| `fakeperson/`, `keys/simtest/` | Test stand-ins. Only builds with the `fakes` tag contain them |

## Tests

They need [fido2-simulator](https://github.com/dlebee/fido2-simulator) next to this repository, and Virtual Machine
Platform on. The simulated keys confirm by themselves; nobody has to be at the PC.

```sh
go test -tags fakes ./core/... ./spec/... ./cmd/cv ./apps/windows/...
go run ./apps/windows/images
go test -tags vmtest ./apps/windows/whp            # real VMs
go test -tags 'vmtest fakes' ./apps/windows/host   # the whole app: window, service, VMs, plugins, keys
```

The app's prompts (recovery words, secrets, approvals) are hidden from screen sharing and screenshots. To test by hand,
also over a remote screen, build with `go run ./apps/windows/build -test`: remote screens then see the prompts, "Check
your backup" has a "Skip (test build)" button as on the Mac, while fido2-simulator runs with
`-dir ~/.fido2-simulator/keys` its keys are the security keys, and every prompt says it is a test build. A build with
`-version` refuses it.

`CV_WINDOW_PICTURES` and `CV_PROMPT_PICTURES` name folders for pictures of the windows. To test an installed service,
put the `host` test program in the app's folder as `Credential Vault.exe`, install it, and run it with
`CV_TEST_INSTALLED=1` and `CV_FIDO2_SIMULATOR` naming a built simulator. What needs a person is in [MANUAL.md](MANUAL.md).

Point `TMP` and `TEMP` outside `AppData` when the tests are started from a packaged (MSIX) app such as Claude: Windows
gives those a private `AppData`, and Unix sockets do not connect in it. The app's own files are in
`C:\ProgramData\CredentialVault` for the same reason: a helper started by such an app must reach the socket.

## Facts that shape the design

- Windows runs one VM with memory per process (a second fails with `0xc0370008`), so each open vault has its own process.
- Any program of the same user can read another's memory, or start it and control it. So the VMs belong to a service with
  its own account (credential-vault-lab e32 and e33).
- That account may not look at the person's processes. The service reads who is on the pipe while it acts as them, and
  otherwise relies on the access lists of the pipe and the sockets.
- A normal user cannot make symlinks. `~/.kube/config` is a file the app keeps equal to the export
  (`core/engine/kubelink_windows.go`).
- Windows looks in the system PATH before a person's own, and Azure CLI is there. So "Use this sign-in for az" puts a folder
  with only our `az.exe` first on the system PATH (an administrator, once per PC; `install/az_windows.go`). Each person's
  own switch says whether it uses their vault; otherwise it just starts their az. Removing the app takes it off again.
- The throwaway browser is the Intel Mac app's image (`apps/macos/images/loginbox`), unchanged, in our own VM with a screen,
  keyboard, pointer and network card added. It reaches the internet through a router in its process (`whp/nat`), which
  refuses this PC's own addresses. Development versions offer the published image too; one built here
  (`apps/macos/images/loginbox/out/amd64`) goes along with the build and is used first. Its tests need an image:
  `CV_BOX_IMAGE` names its folder, and in `host` it may be `github`, to download it.
- The VM's CMOS clock answers in BCD: Linux on x86 reads it so whatever the clock says about itself.
- File modes mean nothing. Folders get access lists instead (`core/winsec`): the person may read exports, channel
  certificates and pairing codes, and connect to sockets, nothing else.
- Windows sometimes does not tell a waiting read that the other end of a unix socket closed. Reads go through
  `core/sockend`, which asks anew every second. TCP and pipes do not need it.

## Not there yet

- Only released versions are signed (`docs/releasing.md`). Setup does not check who made the copy it installs.
- No updates of itself. A newer MSI updates it; so does starting a newer copy from the zip ("Finish the update").
- The MSI (`packaging/windows/`) only places the files. The service comes from the same code as from the zip
  (`cv-service msi-install`). `packaging/windows/test-msi.ps1` tries an MSI on a test machine, and the pipeline runs it.
- The Mac's unlock with the account password has no counterpart.
