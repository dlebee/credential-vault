import SwiftUI

// The Git tab: SSH keys made in the vault, and/or git over HTTPS where the
// vault adds the token (lab e13). The app only shows the one-line include
// to paste in Terminal; it never edits ~/.gitconfig itself.
struct GitPanel: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    @State private var state: GitState?
    @State private var draft: GitState?
    @State private var keys: [String] = []
    @State private var sock = ""
    @State private var newHost = ""
    @State private var saving = false

    private var dirty: Bool {
        guard let s = state, let d = draft else { return false }
        return s.ssh != d.ssh || s.https != d.https || (s.hosts ?? []) != (d.hosts ?? []) ||
            (s.global ?? false) != (d.global ?? false) || (s.folders ?? []) != (d.folders ?? [])
    }

    var body: some View {
        GroupBox("Git") {
            VStack(alignment: .leading, spacing: 12) {
                if let d = draft {
                    HStack(spacing: 18) {
                        Toggle("SSH keys", isOn: bind(\.ssh)).toggleStyle(.checkbox)
                        Toggle("HTTPS", isOn: bind(\.https)).toggleStyle(.checkbox)
                        Spacer()
                        if dirty {
                            Button("Revert") { draft = state }
                            Button(saving ? "Saving…" : "Save") { Task { await save() } }
                                .buttonStyle(.borderedProminent).disabled(saving)
                        }
                    }
                    Text("Saving asks for Touch ID when it lets git reach more (a new host, pushing, a new scope).")
                        .font(.caption).foregroundStyle(.secondary)
                    if d.ssh { Divider(); sshSection }
                    if d.https { Divider(); httpsSection(d) }
                } else {
                    HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Loading…").foregroundStyle(.secondary) }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading).padding(6)
        }
        .task(id: vault.open) { await load() }
    }

    private func bind(_ kp: WritableKeyPath<GitState, Bool>) -> Binding<Bool> {
        Binding(get: { draft?[keyPath: kp] ?? false }, set: { draft?[keyPath: kp] = $0 })
    }

    // MARK: SSH

    @ViewBuilder private var sshSection: some View {
        Text("SSH keys").font(.headline)
        if !vault.open {
            Text("Unlock the vault to use its SSH keys. Private keys never leave the vault; your Mac only asks it to sign.").foregroundStyle(.secondary)
        } else if keys.isEmpty {
            HStack {
                Text("No SSH key in this vault yet.")
                Spacer()
                Button("Create SSH key") { Task { await createKey() } }
            }
        } else {
            Text("Public key: add it to GitHub (Settings → SSH and GPG keys)").font(.caption).foregroundStyle(.secondary)
            ForEach(keys, id: \.self) { k in CopyLine(text: k) }
            Text("Use it from any terminal:").font(.caption).foregroundStyle(.secondary)
            CopyLine(text: "export SSH_AUTH_SOCK=\"\(sock)\"")
        }
    }

    // MARK: HTTPS

    @ViewBuilder private func httpsSection(_ d: GitState) -> some View {
        Text("HTTPS").font(.headline)
        Text("git on your Mac sends HTTPS requests through the vault, which adds the token. Your Mac only gets a local access key that works while the vault is unlocked.")
            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        ForEach(Array((d.hosts ?? []).enumerated()), id: \.offset) { i, h in
            HStack(spacing: 10) {
                Text(h.host).font(.system(.body, design: .monospaced)).frame(minWidth: 120, alignment: .leading)
                Picker("Token", selection: hostBinding(i, \.token)) {
                    Text("GitHub CLI's sign-in").tag("gh")
                    Text("Token saved in the vault").tag("vault")
                }
                .frame(maxWidth: 260)
                Toggle("Allow push", isOn: hostBinding(i, \.push)).toggleStyle(.checkbox)
                Spacer()
                Button(role: .destructive) { draft?.hosts?.remove(at: i) } label: { Image(systemName: "minus.circle") }
                    .buttonStyle(.borderless)
            }
            if h.token == "gh" && !(vault.providers ?? []).contains("github-cli") {
                Text("Add the GitHub CLI plugin and sign in there; its token is used inside the vault and never leaves it.")
                    .font(.caption).foregroundStyle(.orange)
            }
            if h.token == "vault" {
                Text("Save the token in the vault's Shell tab (typed at a hidden prompt):").font(.caption).foregroundStyle(.secondary)
                CopyLine(text: "cv-git-token \(h.host)")
            }
        }
        HStack {
            TextField("Add a host, such as github.com", text: $newHost).textFieldStyle(.roundedBorder).frame(maxWidth: 260)
            Button("Add host") {
                let h = newHost.trimmingCharacters(in: .whitespaces).lowercased()
                guard !h.isEmpty, !(draft?.hosts ?? []).contains(where: { $0.host == h }) else { return }
                draft?.hosts = (draft?.hosts ?? []) + [GitHostInfo(host: h, push: false, token: h == "github.com" ? "gh" : "vault")]
                newHost = ""
            }
        }
        Divider()
        Text("Which repos use it").font(.headline)
        Toggle("Every https:// remote on these hosts, while this vault is unlocked", isOn: Binding(
            get: { draft?.global ?? false }, set: { draft?.global = $0 })).toggleStyle(.checkbox)
        Text("Locked, git goes back to your own login for them.").font(.caption).foregroundStyle(.secondary)
        if (state?.global ?? false), let line = state?.include?["global"] {
            includeLine(line)
        }
        Text("Repos in these folders:").font(.subheadline)
        ForEach(draft?.folders ?? [], id: \.self) { f in
            HStack {
                Text(f).font(.system(.callout, design: .monospaced))
                Spacer()
                Button(role: .destructive) { draft?.folders?.removeAll { $0 == f } } label: { Image(systemName: "minus.circle") }
                    .buttonStyle(.borderless)
            }
            if let line = state?.include?["folder:" + f] { includeLine(line) }
        }
        Button("Add folder…") { pickFolder() }
        if let alias = state?.alias, let line = state?.include?["alias"] {
            Text("Or name the vault in the remote itself:").font(.subheadline)
            includeLine(line)
            CopyLine(text: "git clone \(alias)owner/repo.git")
        }
        if dirty { Text("Save to see the lines for your changes.").font(.caption).foregroundStyle(.orange) }
    }

    private func includeLine(_ line: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Run once in Terminal (credential-vault doesn't edit your git config):").font(.caption).foregroundStyle(.secondary)
            CopyLine(text: line)
        }
    }

    private func hostBinding<T>(_ i: Int, _ kp: WritableKeyPath<GitHostInfo, T>) -> Binding<T> {
        Binding(get: { draft!.hosts![i][keyPath: kp] }, set: { draft?.hosts?[i][keyPath: kp] = $0 })
    }

    private func pickFolder() {
        let panel = NSOpenPanel()
        panel.title = "Repos in this folder use vault \(vault.name) for git over HTTPS"
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        if !(draft?.folders ?? []).contains(url.path) { draft?.folders = (draft?.folders ?? []) + [url.path] }
    }

    // MARK: engine

    private func load() async {
        if let r = await store.run(["op": "git-https", "vault": vault.name]), let g = r.git {
            state = g
            draft = g
        }
        if vault.open, let r = await store.run(["op": "git-keys", "vault": vault.name]) {
            keys = r.output ?? []
            sock = r.agent ?? ""
        } else {
            keys = []
        }
    }

    private func save() async {
        guard let d = draft else { return }
        saving = true
        defer { saving = false }
        let git: [String: Any] = [
            "ssh": d.ssh, "https": d.https, "global": d.global ?? false, "folders": d.folders ?? [],
            "hosts": (d.hosts ?? []).map { ["host": $0.host, "push": $0.push, "token": $0.token] },
        ]
        if let r = await store.run(["op": "git-set", "vault": vault.name, "git": git]), let g = r.git {
            state = g
            draft = g
        }
    }

    private func createKey() async {
        if await store.run(["op": "git-keygen", "vault": vault.name]) != nil { await load() }
    }
}

struct LinodePanel: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    @State private var account: String?
    @State private var checked = false

    var body: some View {
        GroupBox("Linode (linode-cli)") {
            VStack(alignment: .leading, spacing: 10) {
                if !vault.open {
                    Text("Unlock the vault to see your Linode sign-in. linode-cli and its token live only in the vault.").foregroundStyle(.secondary)
                } else if let account {
                    HStack {
                        Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                        Text("Signed in as \(account)")
                        Spacer()
                        Button("Refresh") { Task { await check() } }
                    }
                    AddClustersRow(vault: vault, provider: "linode")
                } else if checked {
                    HStack(alignment: .top) {
                        Image(systemName: "person.crop.circle.badge.questionmark").foregroundStyle(.orange)
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Not signed in to Linode in this vault.")
                            Text("Create a personal access token in Linode Cloud Manager (My Profile → API Tokens), then in the vault's Shell tab run this and paste the token when it asks:")
                                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                            CopyLine(text: "linode-cli configure --token")
                            Text("Linode has no device-code sign-in, so the token is pasted in the vault's own terminal; it never touches your Mac.")
                                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                            Button("Check again") { Task { await check() } }
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading).padding(6)
        }
        .task(id: vault.open) { if vault.open { await check() } else { account = nil; checked = false } }
    }

    private func check() async {
        var out: [String] = []
        if await store.run(["op": "linode-account", "vault": vault.name], onLine: { out.append($0) }) != nil,
           let first = out.first(where: { $0.contains("@") }) ?? out.first {
            account = first.trimmingCharacters(in: .whitespaces)
        } else {
            account = nil
            store.message = nil // not signed in is an answer, not an error
        }
        checked = true
    }
}
