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
    @State private var saving = false
    @State private var adding = false

    private var dirty: Bool {
        guard let s = state, let d = draft else { return false }
        return s.ssh != d.ssh || (s.hosts ?? []) != (d.hosts ?? []) ||
            (s.global ?? false) != (d.global ?? false) || (s.folders ?? []) != (d.folders ?? [])
    }

    var body: some View {
        GroupBox("Git") {
            VStack(alignment: .leading, spacing: 12) {
                if let d = draft {
                    HStack(spacing: 18) {
                        Toggle("SSH keys", isOn: bind(\.ssh)).toggleStyle(.checkbox)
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
                    Divider(); httpsSection(d)
                } else {
                    HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Loading…").foregroundStyle(.secondary) }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading).padding(6)
        }
        .task(id: vault.open) { await load() }
        .sheet(isPresented: $adding) {
            AddGitHostSheet(vault: vault, presets: state?.presets ?? [], existing: (draft?.hosts ?? []).map(\.host),
                            hasGitHubCLI: (vault.providers ?? []).contains("github-cli")) { host in
                Task { await addHost(host) }
            }
            .environmentObject(store)
        }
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
        HStack {
            Text("HTTPS hosts").font(.headline)
            Spacer()
            Button { adding = true } label: { Label("Add git host", systemImage: "plus") }
        }
        Text("git on your Mac sends HTTPS requests through the vault, which adds the token, and only for the hosts listed here. Your Mac only gets a local access key that works while the vault is unlocked. Nothing is installed in the vault for this.")
            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        if (d.hosts ?? []).isEmpty {
            Text("No git hosts yet.").foregroundStyle(.secondary)
        }
        ForEach(Array((d.hosts ?? []).enumerated()), id: \.offset) { i, h in
            let e = state?.entries?.first { $0.host == h.host }
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 10) {
                    Text(e?.name ?? h.host).fontWeight(.semibold).frame(minWidth: 100, alignment: .leading)
                    Text((h.patterns ?? e?.patterns ?? [h.host]).joined(separator: ", ")).font(.system(.callout, design: .monospaced))
                    Spacer()
                    Toggle("Allow push", isOn: hostBinding(i, \.push)).toggleStyle(.checkbox)
                    Button(role: .destructive) { draft?.hosts?.remove(at: i) } label: { Image(systemName: "minus.circle") }
                        .buttonStyle(.borderless).accessibilityLabel("Remove \(e?.name ?? h.host)")
                }
                Text(h.token == "gh" ? "Token: GitHub CLI's sign-in in this vault" : "Token: set in the vault's Shell").font(.caption).foregroundStyle(.secondary)
                if h.token == "gh" && !(vault.providers ?? []).contains("github-cli") {
                    Text("Add the GitHub CLI plugin and sign in there; its token is used inside the vault and never leaves it.")
                        .font(.caption).foregroundStyle(.orange)
                }
                if let cmd = e?.tokenCommand {
                    Text("In the vault's Shell, run this and paste the token at its hidden prompt (it's saved in \(e?.tokenFile ?? "the vault")):").font(.caption).foregroundStyle(.secondary)
                    CopyLine(text: cmd)
                    if !(vault.providers ?? []).contains("shell") {
                        Text("The vault has no Shell yet: add the Shell plugin first.").font(.caption).foregroundStyle(.orange)
                    }
                }
                if e?.wildcard == true, let a = e?.aliases?.first(where: { $0.path.isEmpty }) {
                    Text("git can't rewrite a wildcard host, so name the vault in the remote:").font(.caption).foregroundStyle(.secondary)
                    CopyLine(text: "git clone \(a.alias)<host>/owner/repo.git")
                }
            }
            .padding(.vertical, 4)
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
        if let line = state?.include?["alias"], let entries = state?.entries, !entries.isEmpty {
            Text("Or name the vault in the remote itself:").font(.subheadline)
            includeLine(line)
            ForEach(entries, id: \.self) { e in
                ForEach(e.aliases ?? [], id: \.self) { a in
                    CopyLine(text: "git clone \(a.alias)\(a.path.isEmpty ? "<host>/" : "")owner/repo.git")
                }
            }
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
        await send(d)
    }

    private func send(_ d: GitState) async {
        saving = true
        defer { saving = false }
        let git: [String: Any] = [
            "ssh": d.ssh, "global": d.global ?? false, "folders": d.folders ?? [],
            "hosts": (d.hosts ?? []).map(\.asRequest),
        ]
        if let r = await store.run(["op": "git-set", "vault": vault.name, "git": git]), let g = r.git {
            state = g
            draft = g
        }
    }

    // Adding a host saves at once (with the rest as it was saved): the
    // sheet already showed exactly which hosts get the token, and Touch ID
    // follows.
    private func addHost(_ h: GitHostInfo) async {
        guard var d = state else { return }
        d.hosts = (d.hosts ?? []) + [h]
        await send(d)
    }

    private func createKey() async {
        if await store.run(["op": "git-keygen", "vault": vault.name]) != nil { await load() }
    }
}

// "Add git host": pick a preset (or type a custom pattern), see exactly the
// hosts that will get the token, choose the token source and push, then
// Touch ID.
struct AddGitHostSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    let vault: VaultInfo
    let presets: [GitPreset]
    let existing: [String]
    let hasGitHubCLI: Bool
    let onAdd: (GitHostInfo) -> Void
    @State private var preset = "github"
    @State private var custom = ""
    @State private var token = "gh"
    @State private var push = false
    @State private var preview: GitEntry?
    @State private var problem: String?

    private var current: GitPreset? { presets.first { $0.id == preset } }
    private var tokens: [String] { preset == "custom" ? ["vault"] : (current?.tokens ?? ["vault"]) }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Add a git host to \(vault.name)").font(.title2).bold()
            Picker("Host", selection: $preset) {
                ForEach(presets) { p in Text(p.name).tag(p.id) }
                Text("Custom…").tag("custom")
            }
            .pickerStyle(.radioGroup)
            if preset == "custom" {
                TextField("git.example.com, *.example.com or **.example.com", text: $custom)
                    .textFieldStyle(.roundedBorder).frame(maxWidth: 360)
                Text("*.example.com covers one more label (git.example.com); **.example.com any depth (a.b.example.com).")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Picker("Token", selection: $token) {
                if tokens.contains("gh") { Text("GitHub CLI's sign-in in this vault").tag("gh") }
                Text("A token set in the vault's Shell").tag("vault")
            }
            .frame(maxWidth: 420)
            if token == "gh" && !hasGitHubCLI {
                Text("Add the GitHub CLI plugin and sign in there for this to work.").font(.caption).foregroundStyle(.orange)
            }
            Toggle("Allow push", isOn: $push).toggleStyle(.checkbox)
            GroupBox("The vault will add its token for these hosts, and only these") {
                VStack(alignment: .leading, spacing: 4) {
                    if let preview {
                        ForEach(preview.patterns ?? [preview.host], id: \.self) { Text($0).font(.system(.body, design: .monospaced)) }
                        if let note = current?.note, preset != "custom" {
                            Text(note).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        }
                    } else if let problem {
                        Text(problem).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                    } else {
                        Text(preset == "custom" ? "Type a host or a pattern." : "…").foregroundStyle(.secondary)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading).padding(4)
            }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                Button("Add with Touch ID") {
                    guard let preview else { return }
                    onAdd(GitHostInfo(host: preview.host, push: push, token: token, preset: preview.preset, patterns: preview.patterns))
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .disabled(preview == nil || existing.contains(preview?.host ?? ""))
            }
            if let p = preview, existing.contains(p.host) {
                Text("\(p.name) is already a git host in this vault.").font(.caption).foregroundStyle(.orange)
            }
        }
        .padding(24).frame(width: 520)
        .task(id: "\(preset)|\(custom)|\(token)") {
            if !tokens.contains(token) { token = tokens.first ?? "vault" }
            await check()
        }
    }

    // The engine says which hosts the entry covers (and refuses bad patterns).
    private func check() async {
        var h: [String: Any] = ["preset": preset, "token": token, "push": push]
        if preset == "custom" {
            guard !custom.trimmingCharacters(in: .whitespaces).isEmpty else { preview = nil; problem = nil; return }
            h["host"] = custom
        }
        do {
            guard let engine = store.engine else { return }
            let r = try await engine.send(["op": "git-host-check", "git": ["hosts": [h]]])
            preview = r.git?.entries?.first
            problem = nil
        } catch {
            preview = nil
            problem = error.localizedDescription
        }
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
                            Text("Create a personal access token in Linode Cloud Manager (My Profile → API Tokens), then in the vault's Shell (add the Shell plugin if the vault has none) run this and paste the token when it asks:")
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
