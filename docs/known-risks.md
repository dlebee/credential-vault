# Open risks

What credential-vault does **not** fully defend against today. Each entry says what's exposed, when, and what narrows it.

## R1: Root or the kernel while a vault is unlocked

- **What:** while a vault VM runs, its memory, including the disk key and live tokens, belongs to a process on the host. Root can read it, or inject code into the runner and fake an unlock.
- **When:** only while a vault is unlocked and running.
- **Narrowed by:**
  - shutting the VM down at the end of each window;
  - keeping windows short;
  - System Integrity Protection on, which per Apple refuses task ports for hardened processes even to root (**untested**);
  - keeping `sudo` password-protected and not using it in terminals that agents use.
- **Not fixable on macOS** against a kernel-level attacker.

## R2: Same-user processes during a read window

- **What:** any process running as the user can send requests through an open vault's proxy or CLI.
- **Narrowed by:** short windows, and the vault's own sign-in staying inside: tools on the host hold a stand-in, and the vault adds the real credential to the request.
- **Not limited:** inside the window every request the sign-in allows goes through, writes, `exec` and secret reads included. Nothing asks again for single requests. What such a request brings back can outlive the window (R21).

## R3: Lookalike approval prompts

- **What:** the keys behind the unlock methods are files under `~/.cv`. The Touch ID key is a blob only this Mac's Secure Enclave can use, but any process running as you can load it and show its own Touch ID prompt, with any text it likes. A touch on that prompt releases that method's share of the master key to that process. When the unlock rule is one method alone, that is the master key, and with it every vault's disk key.
- **When:** any time, also while everything is locked. It still takes your touch.
- **Narrowed by:**
  - the app writes every sentence of its own prompts. They name the vault and the action; a plugin is named by its name in quotes and its id; words that come from a plugin or a paired app are cleaned the same way, shown in quotes as theirs, and left out when they can't be shown or read like prompt text;
  - a touch that unlocked the Mac a moment ago never counts for a prompt;
  - the app asks you itself before it uses a Secure Enclave key, so a key file swapped for one made without a Touch ID requirement still prompts;
  - an unlock rule that needs two methods means one touch on a lookalike prompt does not give the master key;
  - a share is sealed only to the public key the app recorded for its method (R8), so a key file swapped by another program is refused at the next rule change instead of being sealed to. For the limit of that record, see R16.
- **Not done:** the key is not bound to the app's code signature. That needs a keychain access group, which ad hoc builds can't have (see R8).

## R4: Secrets leaking through output

- **What:** output that holds a secret ends up on the host: an answer to a request, or text on the screen of a vault's Shell.
- **Narrowed by:** tools on the host never hold the vault's sign-in, so `kubectl -v=10`, `kubectl config view --raw`, `gh auth token`, `az account get-access-token` or git's trace options print a stand-in. The Shell is off for a vault until you switch it on, and opening one asks for approval.
- **Not covered:** in the Shell you can print any sign-in of that vault. Output is not searched for tokens and no command is refused for printing one.

## R5: Root can read the app's memory

- **What:** after an approval, keys sit in the memory of the Credential Vault process. Root, or code injected into the app, can read them:
  - the **master key**, rebuilt for every approval that goes through the unlock rule, and wiped as soon as that approval has used it;
  - a vault's **disk key**, from the approval that unlocks it until the vault has taken it. That covers the file checks and the VM's boot (the app waits up to 45 seconds for the vault's agent). The key is sent once, and the app's copies are wiped then, or when the start fails. From there on it lives in the VM's memory (R1). When the unlock has to ask the trust question first (R8), the disk key is already in the app's memory while that question is open;
  - the **state key** (R8), derived from the master key at the first approval after the app starts and kept until the app quits. It opens no vault, but whoever has it can write state files the app accepts.
- Wiping is best effort: Go's AES and HKDF code can keep copies the app can't reach.
- **Narrowed by:** none of these keys exist before an approval. Developer ID builds are signed with the hardened runtime, which stops non-root debuggers and code injection. Beyond that, root on the Mac is treated as game over, as R1 says.

## R6: The recovery code skips the unlock methods

- **What:** anyone with the 12-word recovery code *and* a copy of this Mac's `~/.cv` files can open every vault's disk, with no approval and on any computer: the code alone opens the master key sealed in `identity.json`, and the master key opens each vault's disk key. There's one code per installation, not one per vault: vaults keep tools apart from each other, they don't give each tool a different level of protection.
- **Narrowed by:**
  - the code is 128 random bits plus a 4-bit checksum. It is not stretched: the key comes from HKDF-SHA256 with a random salt, so the 128 bits are the whole barrier;
  - it is shown once and never stored; `identity.json` keeps only the master key sealed with it;
  - it is typed into a native prompt, never passed on a command line;
  - a wrong code and a used code are audited (`recovery.rejected`, `recovery.used`).
- **A new code does not retire the old one for someone who kept the old files.** Making a new recovery code seals the same master key again. An earlier copy of `identity.json` still opens with the earlier code.
- Keep the code off the Mac. Losing a vault only means signing in again.

## R7: A paired app's token is usable by any same-user process

- **What:** the MCP token sits in `~/.cv/mcp/<app>.token` (0600). Any process running as you can read it, connect to the app's socket (`~/.cv/run/app.sock`) and ask to unlock *as that app*, so the prompt would say "because Claude asked". Pairings aren't bound to the client's code signature (Claude.app's team ID, or the Claude Code binary), so the app can't tell the real client from a copy of its token. The same process can read vault names, account names and the allow-listed activity through the read tools (R9).
- **Narrowed by:**
  - every unlock still needs your approval, and the prompt names the pairing (never a name from the request) and quotes the cleaned reason;
  - an unlock request must give a reason, and the app's own notice that a paired app is asking is shown only once the request has become the vault's unlock, never for one that was turned away;
  - each pairing has one prompt at a time (`busy`), and three requests in a row that were refused, unanswered, withdrawn or failed pause it for 10 minutes (`paused`). Only an approval you gave starts the count again; an answer that showed no prompt does not. The pause is kept in memory: restarting the app ends it;
  - a pairing may lock a vault it got the approval to open, and 3 others in 10 minutes; after that `lock_vault` answers `paused`;
  - after 20 wrong codes on the socket, the answer to each further wrong code waits 3 seconds. A right code is looked up first and never waits behind wrong ones;
  - connections that have not shown a pairing code are counted apart from paired ones (32 at most, the oldest closed to make room), and each has 5 seconds in all to have its code accepted;
  - the audit records each connection with the client's own `clientInfo` and the peer pid (`mcp.connect`), each tool call and its result (`mcp.call`), a code nobody has (`mcp.refused`) and each pause (`mcp.paused`). Past 30 recorded calls a minute for one pairing, the rest of that minute is one entry with their number; calls that asked you or changed a vault are always recorded;
  - `get_vault_activity` returns only the kinds and fields on an allow-list, and nothing a plugin wrote about itself. An unlock says which paired app asked; the reason is returned only to the app that asked. A refused connection's host is returned only when it has the shape of a host name, and the plugin name the connection gave itself is not returned. Answers are read from the newest 2,000 entries of the log;
  - the pairing is looked up again for every message, so unpairing or switching it off takes effect on the next one.
- **What's left:** a copy of the token sees what the app itself sees, its own reasons included. A reason that names another paired app is refused with a message that names nobody, but the refusal still shows that some paired name matched. `cv shell` from a terminal has one approval at a time, and three unapproved in a row pause terminal shell requests for 10 minutes; the socket can't tell same-user programs apart, so any of them can cause that pause for all. Shells opened in the app's window are not paused.
- **Future work:** at pairing, record the code signature of the launcher's parent process and refuse sessions from another parent (lab needed: Claude Code can run under node or wrappers).

## R8: Data files are authenticated only from the first Touch ID on

The files under `~/.cv` that decide what a vault may do carry a MAC (`core/statemac`): each installed plugin's record with the SHA-256 of every file in its folder (`plugin.wasm`, the daemons, `cvplugin.yaml`, `SHA256SUMS`, `tools.lock`), the rules file, each vault's unlock window and shells switch, each vault's record of the tools installed in it (`installed.json`, R13), the unlock rule in `identity.json`, each unlock method's record with the public key its share is sealed to, the publisher record, each MCP pairing, MCP being on, the development-folder switch, each vault's switches for az, git, kubectl, wrangler, ssh, kvo and kvoadm in Terminal, and the order of the vaults. A file that doesn't match is refused (not used, a `state.refused` audit entry, a clear error), never reset. Settings, Recovery, **Trust changed files** re-MACs everything as it is, after Touch ID, and is audited as `state.trusted`. Independently, `plugin.wasm` and each daemon are compared with the release's `SHA256SUMS` and the asset digests in the installed `cvplugin.yaml` every time they're read.

Three rules hold from the moment the key is in memory:

- **The key is never replaced.** The first approval after the app starts decides it. A later approval whose files open another master key approves nothing (audited with result `other-key`). An unlock must open the vault's disk key with the master key before that key is kept, and an approval asked only to get the state key (a change made while everything is locked, the trust question) must open the disk key of every vault on disk before a first key is kept.
- **The unlock rule is pinned.** `identity.json` carries a MAC of its rule (which methods, how many, each sealed share, each method's public key). The app keeps the rule it accepted or wrote in its own memory and refuses any other `identity.json` until it quits, an earlier one of its own included. **Trust changed files** is refused before any prompt when the file's rule is not the pinned one: a rule changed while the app runs is not made good by an approval under the changed rule.
- **A setting is checked before it is sealed again.** Changing a vault's window or its shells switch checks the file as it is after the approval, and seals only the setting the prompt named. Both MACs also cover a digest of the vault's sealed disk key, so the settings of a destroyed vault don't fit a new vault of the same name. So do the MACs of the switches for az, git, kubectl, wrangler, kvo and kvoadm.
- **Nothing is sealed to a key the app did not record.** Each method's record names the public key its share is sealed to and carries its own MAC. Before a share is sealed for a registered method (adding it to the rule, changing or resetting the rule), the record must check out and the key file must name that same public key.

A rule is accepted without a question only when both its record and the installation's adopted mark check out, or when the installation has no vault yet. Anything less (no record, no mark, a record in an earlier form, the files of a release from before records) approves nothing, and the one way on is the trust question at the next unlock: "Trust the vault settings, plugins and network rules on this Mac as they are now? Unlock rule: …". The question names the rule being trusted, so a weaker rule put back by another program is in front of you, and it is refused if the rule on disk is no longer the one it showed. Nothing else on disk is asked whether a record ever existed: the installation's activity log decides nothing, since the program that removed a record can delete that too.

Each activity log's head (its last sequence number and hash) carries a MAC too, written whenever the key is in memory; the MAC also covers the number of the head that was MACed before it. Beside each log's folder the app keeps an anchor (`<name>.anchor.json`): the number and hash of the last MACed head, under a MAC of its own. Entries written while the key was not in memory are marked by a `log.unsealed` entry once it is, with their first and last numbers; a log that repaired its own files says so in a `log.repaired` entry. With an anchor that checks out, a log that is empty or missing, whose head has no MAC or a MAC that doesn't match, that was sealed before the anchor, or that holds another record at the anchor's place takes no more entries: plugins are refused secrets from that vault, and the vault's Activity page offers **Start a new activity log** (an approval; the old files are kept in a `set-aside-…` folder inside the log's folder, and the new log starts with a `log.started-over` entry that records the old head and anchor). For what the anchor can't show, see R18.

The MAC key is derived (HKDF, its own label) from the master key, which only a Touch ID approval unwraps. No other anchor works for both ad hoc and Developer ID builds: a keychain access group can't be used (ad hoc builds die with the entitlement, and `check-entitlements.sh` refuses it), the data-protection keychain needs an application identifier ad hoc builds don't have, a legacy-keychain ACL names the ad hoc build's changing hash (a password prompt after every rebuild), and a Secure Enclave key without biometry, like the sealer's, is a handle in a file that any process of the user can use (see R3).

What's left:

- **The first approval after the app starts decides the key.** Until then the state key is whatever master key the files on disk give, once you really approve. Nothing outside those files vouches for it, so a process that swapped `identity.json` and its key files before that approval has its own key accepted for as long as the app runs. It still needs your approval on a prompt of the app's. The check that the key opens every vault does not apply when there are no vaults, or when the first action is creating a vault or changing the unlock methods or rule: there the first approval decides the key as before.
- **Before the first Touch ID after the app starts, files can be read but not checked.** The key exists only in the app's memory, from the first approval (unlock, create, setup, or any approval while it's missing) until the app quits. Until then the app shows what it finds, and checks it again before it decides anything: an unlock checks the vault's settings, rules and installed list right after Touch ID and before the VM starts; each plugin file is checked as it's read; installing from a folder checks the switch first. So until that first touch a forged pairing or a forged "MCP on" can list vault names and activity through MCP (both readable from `~/.cv` anyway, R9) and show an unlock prompt naming itself (R7); the unlock is refused right after the touch, before the vault starts, and the forged files are refused from then on.
- **An update planned before the first approval can't check the installed copy it is compared with.** Only an outright mismatch is caught then. The copy is checked again after the approval, and the update stops if it was changed. An update whose installed copy was changed on this Mac says so in its approval and counts every tool and address as new.
- **Changing something while everything is locked, right after the app starts, may ask Touch ID once more** (for example blocking a rule): the change needs the key to be MACed.
- **Old versions can be put back.** A MAC proves the app wrote a file, not that it's the latest one. A process that kept an earlier copy of a file (with its MAC) can restore it: a rule you later blocked, a pairing you revoked, MCP or shells you turned off, a plugin version you updated away from, a switch for a tool in Terminal you turned off, an earlier order of the vaults. Nothing on disk can tell the copies apart without a counter kept somewhere other processes can't write.
- **An older unlock rule comes back after a restart.** While the app runs, an older `identity.json` is refused. After a restart the app has nothing in memory to hold it to, and a complete earlier set (an older `identity.json` with its own valid record and mark, and its older key files) is accepted without a question: nothing on disk tells it from the latest. So someone who kept those files, and can still meet the old rule, can undo a method you removed or a rule you made stricter. Anything less than a complete set gets the trust question, which names the rule.
- **A vault's window and shells MACs are bound to the vault's creation, not to a counter.** An earlier window or shells setting of the same vault can still be put back.
- **An activity log rolled back with its anchor is not noticed** (R18).
- **Deleting the publisher record isn't noticed.** It only loosens "first repository wins" for ids outside the catalog; each install still asks Touch ID and shows the repository. Deleting any other state file only takes access away.
- **Upgrade and the trust question.** An installation updated from a release without these records gets the trust question once, at its first unlock, as a second approval; the answer MACs what is there, audited as `state.adopted`, and after that a file without a MAC is refused. A process that deletes the mark or the rule record from `identity.json` (and strips the MACs) gets that same question asked again at the next unlock. It reads the same both times: the app can't tell an update from stripped files, so the sentence ends "If you did not just update Credential Vault, cancel". Read the unlock rule it names. While the question is open the vault's disk key is already in the app's memory (R5), files without a MAC are read as unchecked, and a yes seals them as they are. Until it is answered every other approval is refused.
- **Root, or a process that can read the app's memory, can forge state** while the key is in memory (R1, R5).
- **Dev builds** accept an installed plugin file that differs from its record when it equals the file in the app bundle's `dev-plugins` (dev builds copy those over installed plugins at start), and record it. A process that can write the dev app bundle can change those. Release builds don't do this.
- Not covered: memory, CPU count, labels, vault names, appearance and the other app settings, "Let paired apps see vault names", last-used times. None of them gives access.

## R9: The identity card is readable while locked

- **What:** `~/.cv/vaults/<v>/identity.json` holds account names and emails (GitHub login, Azure user plus subscription and tenant names, DigitalOcean and Linode emails, context names, git hosts). It must be readable while the vault is locked, so it isn't encrypted. Any process running as you can read it, as it can `vault.json`, and every paired app gets it through the tools.
- **Narrowed by:** names only, never tokens or tenant and subscription IDs; 0600; cleared on sign-out detection and plugin removal; removed with the vault.

## R10: gh in Terminal runs as any same-user process

- **What:** while a vault with the GitHub CLI is open and "gh in Terminal" is on (it is on by default), any process running as you can use the vault's GitHub sign-in: through `gh`, or by sending its own requests to the vault's socket (`~/.cv/sockets/<vault>/github-cli/api.sock`), to any endpoint the token allows. That's the same model as the stand-in kubeconfig and the git route: the unlock window is the consent.
- **Narrowed by:** a locked vault refuses; gh on the Mac holds a placeholder, so `gh auth token` prints that; the vault drops the caller's own credentials and adds the token only for `github.com`, `api.github.com` and `uploads.github.com`; the proxy sends on only the methods the API uses (TRACE and CONNECT are refused), undoes compression in the vault, and searches every answer (headers, early answers, trailers and the body as it passes) for the token it added: a small text answer is refused whole, any other is cut off before the token, and upgraded connections and files that arrive compressed against the request are not read; the sign-in itself is changed only from the plugin's tab. Switched off in that tab, the vault's socket serves no program at all; Git keeps its own way.
- **Not covered:** the activity log records that the socket was used, with byte counts, not each request. What GitHub hands out on request can outlive the window (R21).

## R11: az in Terminal runs as any same-user process

- **What:** while a vault with Azure CLI is open and "Use this sign-in for az in Terminal" is on, any process running as you can run `az`, or send its own requests with the exported placeholder, and act in Azure as the vault's account. That's the same model as gh and the stand-in kubeconfig: the unlock window is the consent. Changes in Azure aren't confirmed one by one.
- **Narrowed by:** off by default, and switching it on needs approval: each vault has its own switch, a record of the app's own, checked with the state key, so a line added to `~/.zshrc` by another program switches nothing on; switching it off stops that vault at once, without waiting for the plugin, and destroying the vault or removing Azure CLI from it switches it off; a locked vault answers nothing; the token never leaves the vault and goes only to Microsoft's own hosts for its audience; the proxy sends on only the methods the API uses and searches every answer for the token it added, as for gh (R10); while a vault serves az, az uses a Bicep that is on its PATH instead of downloading one and asks before it installs an extension, and what you ask for by name (`az bicep install`, `az extension add`) is fetched through the open vault; placeholders are signed, access placeholders end after an hour, a sign-out or switching off in an open vault ends every placeholder given before, and the files that hold them are 0600; the vault's network rules decide which hosts can be reached.
- **Which vault:** with several vaults open and on, az uses the top one in **All vaults**, so a command can act in another account than the one you had in mind. The tab and the list say which one is used; `CV_VAULT=<name>` names one. The same goes for gh, wrangler, and git and ssh for a host that two vaults have.
- **Not covered:** secrets that are a command's own answer (registry tokens, storage keys, SAS links, Key Vault secrets, AKS admin kubeconfigs, new passwords for app registrations, Azure DevOps session tokens) reach the Mac and outlive the unlock window (R21). az and its extensions run on the Mac, so a tampered one sees what it asks for, but not the token. If the vault's clock was behind when a placeholder was made, the vault can refuse it as expired while az on the Mac still counts it as good; az then fails with "expired. Run the command again" until its own expiry passes, up to an hour.

## R12: Plugins in one vault are not kept apart

- **What:** a vault is one VM. Every plugin's daemons run in it as root, with one shared home folder and one disk. Network rules belong to the vault: a host any plugin was allowed can be reached by every daemon in the vault, and the plugin and daemon names on a connection are what the daemon says about itself. So a compromised daemon can read the other plugins' sign-ins in that vault and send data to any host the vault may reach.
- **Narrowed by:** the approval for a network rule says the *vault* may reach the address and names the plugin only as the one that asked, by its name in quotes and its id; a plugin's files are checked against its release before they are used (R8); after an unlock only a plugin that started from checked files is served on its local ports (R14).
- Put credentials that must not meet in different vaults: the VM is the boundary, not the plugin. On the Mac the app writes the shared kubeconfig itself, and a vault's own file may name only that vault's port, certificates and contexts.

## R13: A compromised daemon can stay in an open vault's disk

- **What:** tools and runtime layers are read again at each unlock against the list of files the app kept from their install, outside the vault; files that changed are installed again (`tool.changed`). The app then sends the vault the full list of tools and layers its installed plugins need, and the vault removes everything else from the tools and runtimes folders: loose files, extra versions, entries that did not pass their check (`tool.unlisted.removed`, with the count). The root that programs run in is built only from checked layers, after that. Nothing vouches for the rest of the vault's disk: the shared home folder (shell profiles, tool configuration, the sign-ins themselves). A daemon that was compromised once can leave something there that runs again after the next unlock.
- **Narrowed by:** the app's record of each install (`installed.json`) is kept on the Mac, where nothing in the vault can write, and carries a MAC from the state key (R8); the vault's own helpers (`cryptsetup`, `mke2fs`, `mount`) are started by full path from the initramfs, never from the disk; destroying the vault and signing in again starts clean.
- **What's left:**
  - The vault's agent does the comparing. The app never reads the vault's files, so this guards against a tool or daemon that rewrites files between unlocks, not against a vault whose agent is compromised: an agent that lies is believed.
  - The vault's own answer about a tool is taken without a digest once per vault, for what was installed before the app kept a record. A record that is deleted, or whose MAC is missing or wrong, is set aside and gives that first-use trust once more; a wrong or missing MAC is recorded as `tool.record.reset`, a deleted file is not. Vaults made before this record get it once after updating.

## R14: Loopback ports while the app is not running, and the git channel

- **What:** tools on the Mac reach a vault through fixed addresses on `127.0.0.1` and Unix sockets. The app binds every port and socket of every installed plugin when it starts and keeps them bound until the plugin is removed or its vault destroyed: while the vault is locked, while a plugin is updated, and when a plugin could not start. They are served only while the vault is open and the plugin started from checked files; otherwise the port passes nothing to the vault and answers that the plugin is not running (503 on an http channel). While the app is **not running**, a port is free for any program, another account's included, and a tool that connects then talks to that program.
- **A port another program already holds when the app starts** is not taken and not moved. The app records `plugin.ports.not-held` in the vault's activity log and the vault's header says "Port … (plugin) is held by another program. Tools using it are not talking to this vault." The warning stays until the plugin starts, is removed, or the vault is destroyed. Until then a tool that does not check a certificate is talking to that program.
- The git channel is plain HTTP on `127.0.0.1` with a local token in an `X-CV-Token` header. The token is made once, kept in the vault and written into the git config on the Mac; it does not change. A program that holds the port when git connects receives the token with the request, and can use it against the real channel later while the vault is open, as any process running as you already can by reading the git config. The vault does not let the token travel further: a redirect from a git host to another host is not passed to git, and a request whose Host is not a loopback name is refused. Git LFS links carry a ticket instead of the token: for one address and one method, good for at most 24 hours (less when the git host says the link ends sooner) while the vault is open. A download link works with the ticket alone; upload and verify links also need the local token. The answer search works on one answer at a time: a hostile git host that repeats the request's Authorization and serves it in pieces over Range requests is not stopped.
- wrangler's address is plain HTTP on `127.0.0.1` too. If you set a Cloudflare token of your own in a terminal that already has the vault's address, wrangler sends that token there; while the app is not running, a program holding the port receives it. The address is the app's own; it passes each request on to one open vault whose switch is on, refuses a request whose Host is not a loopback name, and reads and adds no token. The placeholder is the same for every vault that is on. A vault takes it only while its own switch is on, a sign-out or off ends it there, and it is new once every vault was off.
- **Narrowed by:**
  - channels declared with TLS have a listener certificate from the vault's own CA and require a client certificate, so a tool that checks the certificate refuses a program on a taken port;
  - a taken port is reported and never moved silently to another one;
  - the local token is not the git host's credential, which stays in the vault;
  - any account on the Mac can connect to a loopback port, so what a connection can cost before it is let in is bounded: a refused http client is read for at most 64 KiB and 2 seconds, with 16 refusals answered at once on a channel and the rest closed without an answer; a plain tcp channel holds at most 32 connections that have sent nothing, the oldest closed to make room, and each is closed after 10 seconds of silence.
- **What's left:**
  - on Windows, `ssh` reaches the SSH plugin's agent through a named pipe with a fixed name. While the app is not running, another account's program can take that name. It learns which servers you log in to and makes those logins fail; it gets no key and no login;
  - an update that changes a channel's definition (for example its TLS setting) closes that channel and binds it again on the same port; for that moment the port is free;
  - on a plain tcp channel the tool has to speak first: a protocol where the server speaks first is cut after 10 seconds.
- **Future work:** TLS for the git channel.

## R15: The throwaway login box's image is checked once

- **What:** the throwaway login box (a short-lived VM with only a browser) boots a kernel, an initramfs and a disk from `~/.cv/loginbox`. They are checked against the release's checksums when the app downloads them, and not again at each start. A process running as you that rewrites them afterwards decides what runs in the box, and so sees what you type there (a provider sign-in, a new token).
- **Narrowed by:** the release must be immutable and every file must match its `SHA256SUMS` before anything is installed; the box gets nothing of a vault; its disk is read-only under a RAM overlay, so nothing from one session reaches the next. Vault images are different: packaged builds boot only the kernel and initramfs whose SHA-256 was linked into the app (R17).

## R16: The public keys of unlock methods are trusted on first use after updating

- **What:** each unlock method's record names the public key its share is sealed to, under a MAC (R8). Records written by a release from before that have neither. They get both at the one trust question after updating. A method used in that run of the app gets the key its approved unlock just used. A Touch ID or Mac password method not used since the app started (one the unlock did not need) gets the key in its key file, as it is, that once. A program that swapped that key file before the update, or that strips the records so the installation looks like one from before and gets the trust question accepted, has its own key recorded for such a method. The next rule change then seals a share to it.
- **When:** at the trust question only. After it, a record that does not check out seals nothing.
- **Narrowed by:** the trust question is an approval that names the unlock rule and says to cancel if you did not just update; a method whose record gets no key stays as it is and nothing can be sealed for it; on a new installation the public key comes from the call that created the key, never from a file read back.
- **Windows:** the key records are in a folder only the service can read or write, which is the first line there; the recorded-key check is a second one.

## R17: The checked boot files sit where your other programs can reach them (macOS)

- **What:** Virtualization.framework boots from paths, not from bytes the app holds. A packaged build copies the kernel and initramfs into a private folder, hashes the copies, boots them, and looks at the copies again before the disk key is sent (see [architecture](architecture.md)). Every folder you can write is open to every program running as you, so the check has to hold from the copy until the guest has read the files.
- **Narrowed by:**
  - each copy is read-only from the moment it exists, and changing its content or mode, renaming or replacing it moves a change time no program can set back;
  - the folder sits under folders that belong to root, on a filesystem the system mounted, and the start is refused on one you mounted or while anything is mounted at or below the folder;
  - a filesystem mounted over the folder and taken away again leaves no trace in it, so every mount, unmount and remount anywhere on the Mac is counted from before the folder exists. If there was one before the guest's first answer, the key is not sent and the start is done again, up to 3 times;
  - a copy whose change time was first read more than 1 millisecond after the copy was made is made again (up to 300 tries, since a busy disk makes most tries slow);
  - if the app was stopped and continued during a start (it received SIGCONT), the start is done again.
- **What's left:**
  - **The moment of the copy is narrowed, not closed.** The copy's change time is first read some tens of microseconds after the copy is made. A program of yours spinning on another core can change the copy's mode, open it for writing and change the mode back inside that gap, then change the content later through a mapping without moving any time stamp. Closing this needs a place other programs of the same user can't reach.
  - **SIGCONT is the only sign that the app was stopped.** A suspension that sends none is caught only by the 1 millisecond bound at copy time.
  - A program that keeps mounting and unmounting disks can keep vaults from starting. That takes access away; it gives none.
  - A development build with no digests linked in boots the files it is given.

## R18: What the activity log's anchor can't show

- **What:** the anchor beside each activity log (R8) lets the app refuse a log that was emptied, cut back or stripped of its MAC. The anchor is a file under `~/.cv` like the log, writable by any program running as you.
- **What's left:**
  - **A complete earlier set put back is not noticed.** An older copy of the log, its head and its anchor together is a log the app really wrote. Entries written since are gone without a trace.
  - **Deleting the anchor turns each refusal into a note.** Without an anchor the same things are only written as a `log.unsealed` entry with `anchor: missing` (or `mismatch`), and the log goes on.
  - **A log deleted together with its anchor** starts again at 1, like a new vault's.
  - **Entries written before the key is in memory** can be replaced until it is. The `log.unsealed` entry names that range; it can't say whether they were replaced.
  - **Any program running as you can make a log count as damaged**, for example by stripping the head's MAC. Plugins get no secrets from that vault, and the vault may refuse to unlock, until you approve starting a new log on the vault's Activity page. The old files are kept. The app's own log (`~/.cv/audit/_install`) can get into the same state; the engine can start it over too, but no page offers that yet.
  - A secret is not handed over when the log stopped taking entries while the prompt was open. If the log fails in the instant after a secret was handed over, only the app's in-memory log says so.

## R19: The app's pages are checked once, and only on macOS

- **What:** the app's window shows pages (HTML, scripts, styles) from files in the app's folder, and a script put there runs in the app's own window. A packaged macOS build is linked with one digest over all of them. It reads them once at start, refuses to start if they don't match, and serves them from memory from then on.
- **What's left:**
  - the check covers the page files, not the app's binary. What vouches for the binary is its code signature, which macOS checks, not the app;
  - the Windows app serves its pages from disk with no such check;
  - a development build with no digest linked in serves the files as they are;
  - the release workflow runs the page and boot-image checks when the app is built, before Developer ID signing, and does not repeat them on the signed app.

## R20: The proxy reads only the first TLS hello

- **What:** the egress proxy matches a connection's rule against the server name in its TLS hello, and refuses a hello that hides the name: Encrypted Client Hello, the codepoints its drafts used (0xfe08 to 0xfe0c) and the older encrypted server name extension (0xffce). It reads the first hello only.
- **What's left:** a second hello sent after the server's HelloRetryRequest is not inspected. On a rule that allows plain (non-TLS) streams, a TLS hello sent after a plaintext start (STARTTLS) is not inspected either. In both cases the connection still goes only to the address the rule allowed; what is not checked is the name asked for inside it, which matters for a host that serves many names.

## R21: What is made or read through an open vault outlives the window

- **What:** the vault keeps its own sign-in, not everything that sign-in can produce. While a vault is open, any process running as you can ask the service for a new credential or read a stored secret, and the answer is on the Mac. It works without the vault and after it locks, until it expires or you revoke it at the service. Examples:
  - Kubernetes: `kubectl create token`, certificate requests, the content of Secrets;
  - GitHub: runner registration tokens, deploy keys, SSH keys added to the account;
  - Azure: the list in R11;
  - Cloudflare: registry passwords for container images, and other keys wrangler can create.
  - SSH: any login on a server that knows one of the vault's keys, and what can be done there. A program running as you can ask the vault's agent directly, for every key in the vault, not only for the servers you chose. The agent signs logins and nothing else; a program that does not say which server a login is for (`session-bind`, which OpenSSH 8.9 and later send) is served without that check.
  - Kevaso: what your user may read or run there, such as a shell in a silo and the files and secrets in it, and tokens for service accounts (up to 90 days), which stay good after a sign-out. A sign-in certificate cannot be asked for: the vault does not pass that request on.
  - Kevaso Admin: all of that for the whole cluster, and new administrators (R24).
  In the vault's own shell, kvo, gh and kubectl can ask for the same things while the vault is open, and need no switch for it.
- **Why it is not refused:** this is what the sign-in is for. Refusing or confirming such requests would break everyday work, and the same thing can usually be asked for in more than one way.
- **Narrowed by:** short windows; signing in to a vault with an account that can do only what that vault is for; the service's own audit log, which names what was created.

## R22: A plugin can open the throwaway browser on any page

- **What:** while its vault is open, a plugin can open the throwaway browser on any https page, without a click of yours. The page can look like a provider's sign-in page. The box has its own network, not the vault's rules.
- **Narrowed by:** the window's title is the app's: it names the plugin with its id and the host the box was opened at. The bar inside also shows the host of the current page, but a page can cover the bar. The title names where the box was opened, not where the page is now: after a redirect it still names the first host, over a page of another one. Check the host before you type a password, and do not take the title's host for the page's when the sign-in sent you on.

## R23: 1Password's own question covers the whole account

- **What:** with the 1Password integration on, 1Password asks before `op` may read. What you allow there is every item `op` can reach in that account, for that terminal session, not the one item. The app's own approval is the one that names the item.
- **One answer for a whole choice:** when you choose an item in the app, 1Password asks once, before the list (by its documentation, which ties the answer to the session). That answer covers every `op` of that choice: the list, the item and a file in it. So while a choice is open, 1Password does not ask again before the secret is read; what guards that read is the app's own approval.
- **Narrowed by:** each choice, and each pasted reference, has a terminal session of its own, which ends with it and is not used again, so the answer serves no later one (1Password's documentation says so, and in a test on one Mac it asked for each of two sessions in a row). Only the app can start something in the session, through a pipe no other program has, and it starts at most four runs of `op` with fixed commands and checked IDs. The app reads only the item or reference you approved; `op`'s code signature is checked before it starts.
- **What's left:**
  - While you choose an item, the app gets the names of every item `op` can reach in that account, with their 1Password vaults, and other details `op` lists with them, which it does not use. That is before the app's own approval. They stay in the app's memory and its own windows, never in the web view, a plugin or a log.
  - While a choice is open (at most 10 minutes; one `op` at most 2), a program running as you that manages to attach to its terminal session might use the same approval, also while no `op` runs. This is 1Password's boundary; we did not test it.
  - `op`'s file can be swapped between the signature check and its start by a program that may write there. By its documentation 1Password checks the tool that connects to it as well, so the swapped one gets no secret. It would see the reference, and could hand the plugin a value of its own, such as someone else's token.
  - Any program running as you can turn the integration on, or name another of your accounts, in the app's settings file. That reads nothing: a read needs an item chosen, or a reference typed, in the app's prompt, and your approval, which names the account when it is known.
  - The reference (the names, not the value), or a chosen item's IDs, is an argument of `op`. Every user of this Mac can see it with `ps` while `op` runs.
  - For a pasted reference, the names in the approval are the ones in it. When two items have the same name, 1Password decides which one is meant, or refuses. A chosen item is read by its ID, but two with the same name in vaults with the same name look the same in the approval too.
  - A chosen item is in the app's memory, its fields whole, until you say which field or file; only an SSH Key item, chosen for a key, is not. The approval names the item, not the field or the file. Without a question, the field or file the app took is not named anywhere.
  - A reference with IDs instead of names, which names with other characters need, shows those IDs in the approval: it says what is read, but not in words you know.
  - With several 1Password accounts and none set in Settings, a pasted reference is read from the account `op` decides on, and the approval cannot name it. Set the account there, or choose the item in the app, which asks.

## R24: kvoadm is the whole cluster

- **What:** while a vault with Kevaso Admin is open and "Use this sign-in for kvoadm in Terminal" is on for a cluster, any process running as you can administer that cluster through the vault's socket. It can invite another administrator, or give a service account every right, and that outlives the window, the lock and a sign-out (R21): the code of an invite is the answer to the request, so the program that asked has it. The approval is for the switch, not for each request.
- **Narrowed by:** off by default; the approval names the cluster and the folder; the switch goes off each time the vault locks, however it locks, and at the app's next start after a crash, and on again needs a new approval; what you approved is in the app's memory, so a file another program writes or puts back adds nothing to it; a sign-out ends it, and signed in again it needs a new approval. The vault gives none of its own tokens away, and refuses kvoadm's paths for certificates, backups, encryption keys and join tokens.
- **In the vault itself there is no switch.** kvoadm in the vault's shell works while the vault is open, through a socket that only root in the vault can open. Everything in a vault is root there (R12): the shell, and the daemons and tools of every other plugin of that vault can use it too. They could read the sign-in from the vault's disk as well, so a switch would not keep them out. Keep Kevaso Admin in a vault of its own, or with plugins you trust as much.
- **What passes:** everything under the cluster's `/apis/`, with every method: silos and shells in them, the values of secrets, hosts, policies, roles, role bindings and tokens for service accounts. The refused paths are no limit on an administrator: whoever can make a role binding or a service account's token can keep every right in the cluster without the vault.
- **Not covered:** the activity log records that the switch went on and off, not each request. The cluster's own list of users and role bindings shows what was made: `kvoadm users list`.
- **What to do:** switch it off when you are done, and give the vault a short window. Use the Kevaso plugin with a plain user for everyday work.
- **Adding a cluster to the Kevaso plugin with Kevaso Admin** does not need the switch. One approval makes one user, `viewer`, `editor` or `cluster-admin` in every namespace, and signs the Kevaso plugin in as them. An existing user is taken too, when it is in no group and has no right but that role: one without any rights gets the role. The user and the role stay in the cluster after a sign-out, a lock and the plugin's removal: end them with `kvoadm users disable NAME`. When the vault locks, or the cluster goes away, between the invite and the sign-in, a user with that role and no sign-in can be left, and an invite that nobody has seen and that ends in 2 minutes. What the roles allow is the cluster's to say: an administrator can change them there.
- **The Kevaso plugin as an administrator** (`cluster-admin`, never the role it proposes) makes kvo as strong as kvoadm: all of "What passes" goes through its sockets too. Its switch for Terminal is one for all clusters of the vault, and it stays on when the vault locks, so at the next unlock any program running as you can administer that cluster again without a new approval. The approval of the switch says so when a sign-in is an administrator's, and so does the approval of an administrator while the switch is on. Leave that switch off if you want this only in the vault's shell.
- **Signing Kevaso Admin in** is one login over SSH, as root or as a user with `sudo` without a password, with a key of the SSH plugin.
  - The first time, nothing but you knows the machine's server key. The approval shows it: compare it. If you approve another machine's key, that machine gets no key of yours and cannot use the login anywhere else, but the vault then signs in to whatever cluster that machine says it is. The app refuses a key other than the one kvoadm has for that address, or that the last sign-in saw.
  - During that login the plugin's daemon is root on the control plane, through `sudo` too. It runs one fixed script, and has kevasod sign a certificate for one administrator. A daemon that somebody took over could do anything there that root can, once for each login you approve; it cannot get the key or a second login.
  - That certificate has a new name of its own and a key that never leaves the daemon's memory. It is used to make one invite and is then ended by a newer one of the same name, whose key is dropped at once: Kevaso ends certificates in no other way. The newer one is valid for 30 days and nobody has its key. The first one is too when the vault locks, or the machine goes away, before it is ended. A daemon that somebody took over could keep the key of either.
  - When the vault locks in the moment between the vault saving the sign-in and the app hearing of it, the activity says `kevaso.ssh.failed`, and the cluster is in the tab all the same at the next unlock. Its address may not be open then, so that it shows as not reachable. Sign in to it again under the same name, or sign out of it and end its user as below: a sign-out that does not reach the cluster leaves the sign-in valid there until it runs out.
  - The administrator made for the vault (`credential-vault-…`) stays in the cluster after a sign-out, a lock and the plugin's removal, without a sign-in: end them with `kvoadm users disable NAME`.
- An administrator's certificate that kvoadm made earlier works without the vault for as long as it is valid. The app does not touch it: the tab says how to end it.
