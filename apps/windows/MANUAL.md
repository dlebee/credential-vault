# Tests that need a person

Everything else runs by itself (README, Tests). Do these in order, at the PC, in a normal PowerShell.
Build first: `go run ./apps/windows/build`. Each line says what should happen; note what did not.
Section 1 already worked in a Windows 11 Home test VM; it has not run on a real PC.

## 1. Setup (administrator prompt)

1. Start `apps\windows\dist\Credential Vault\Credential Vault.exe`. It says "Set up Credential Vault".
2. Press **Set up…** and answer **No**. The page says nothing was changed, and the button works again.
3. Press it again and answer **Yes**. The app comes back by itself and shows first-run setup. If Virtual Machine Platform
   was off, it asks for a restart first.

Or with the MSI: open it, answer **Yes** once, press Finish, and the app opens. Open a newer one with the app running:
it closes by itself, no restart of Windows is asked for, and your vaults are still there.

## 2. Windows Hello

1. Write down the recovery code, choose **Windows Hello**, and confirm the prompts. They name Credential Vault.
2. Make a vault and unlock it with your face or finger. Lock it, and unlock it with your PIN.
3. Unlock and cancel the prompt: the vault stays locked and the page says so.

## 3. A real security key

1. Settings, Unlock methods, **Add a security key**. Windows asks for its PIN and two touches.
2. Unlock a vault with the key. Then try with the key pulled out: Windows asks for it, and cancelling works.
3. A key without a PIN, if you have one: the app says to set one.

## 4. Around the desktop

1. Tray icon: left click opens the window, right click shows the menu. The buddy can be dragged and stays on top; a right click on it does nothing. When it is not showing, **Show vault buddy** in the tray menu brings it back (not offered when Settings, Buddy, **Show** is Never). Settings, Buddy, **Size** Slim: it gets narrow at once and nothing is cut off; Normal brings it back.
2. Unlock a vault, then press Win+L. After signing in, it is locked. The same with sleep.
3. Settings, **Start at login**, on. Sign out and in: tray icon and buddy, no window.
4. Two screens with different scaling, if you have them: prompts and windows stay sharp.
5. **Quit** in the tray menu with a vault open: everything locks, and Task Manager shows no VM process.

## 5. Real accounts (these use your own logins)

1. GitHub: install github-cli and git in a vault, sign in, turn on "git on this PC", and push to a test repository.
2. Kubernetes, if you use it: sign in, and run `kubectl get ns` outside the vault.
3. Azure, if you use it: sign in on the plugin's tab, once with **Open in a throwaway browser** (the first time it
   downloads the browser), and turn on **Use this sign-in for az**. Windows asks for an
   administrator, the first time only. In a new PowerShell, `az account show` and `az group list` use the vault; with
   the vault locked they use your own login. Answering **No** changes nothing.
4. Settings, MCP: add Claude Code and Claude Desktop, and ask Claude which vaults you have.

## 6. Removal (administrator PowerShell)

From the MSI: Windows Settings, Apps, Credential Vault, Uninstall. The vaults stay. From the zip:
`& "$env:ProgramFiles\Credential Vault\cv-service.exe" remove` keeps the vaults; `remove -all` deletes them too.
Afterwards the system PATH no longer has `Credential Vault\bin`.

## On a Mac

`core/` and the image files changed too. Run its checks once: `make test`, `make ui-test`, build the images
and the app, and unlock a vault with Touch ID.
