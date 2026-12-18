import SwiftUI

// The Git tab: git on this Mac uses the vault, over HTTPS (the vault adds
// the token, lab e13) and/or SSH keys made in the vault. Layout: a status
// line, the hosts as rows, one choice of which repos use it, SSH as a row,
// and everything technical folded under Advanced. Changes apply at once;
// the engine asks for Touch ID when one lets git reach more.
struct GitPanel: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    @State private var state: GitState?
    @State private var keys: [String] = []
    @State private var sock = ""
    @State private var saving = false
    @State private var adding = false
    @State private var removing: GitHostInfo?
    @State private var checks: [CheckItem] = []
    @State private var fixing = false
    /// The GitHub account gh is signed in as inside the vault; "" when it isn't signed in, nil before we know.
    @State private var ghUser: String?
    /// Per host: nil while checking or unknown, "" when its sign-in works, else what's wrong.
    @State private var hostCheck: [String: String] = [:]
    @State private var checkingHost: Set<String> = []
    @State private var editingOrgs: GitHostInfo?
    @State private var orgsText = ""
    private var problem: CheckItem? { checks.first { !$0.ok } }

    private enum Scope: Hashable { case all, folders, alias }
    private var scope: Scope {
        guard let s = state else { return .alias }
        if s.global == true { return .all }
        return (s.folders ?? []).isEmpty ? .alias : .folders
    }
    private var hosts: [GitHostInfo] { state?.hosts ?? [] }
    private var hasGH: Bool { (vault.providers ?? []).contains("github-cli") }
    private var hasShell: Bool { (vault.providers ?? []).contains("shell") }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if let s = state {
                status(s)
                hostsSection
                if !hosts.isEmpty { scopeSection }
                Divider()
                sshRow(s)
                Divider()
                DisclosureGroup("Advanced: include lines, commands, file paths") { advanced(s) }
                    .font(.callout)
            } else {
                HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Loading…").foregroundStyle(.secondary) }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .task(id: vault.open) { await load() }
        .sheet(isPresented: $adding) {
            AddGitHostSheet(vault: vault, presets: state?.presets ?? [], existing: hosts.map(\.host),
                            hasGitHubCLI: hasGH) { host in Task { await addHost(host) } }
                .environmentObject(store)
        }
        .sheet(item: Binding(get: { editingOrgs.map { IdentHost(h: $0) } }, set: { editingOrgs = $0?.h })) { x in
            VStack(alignment: .leading, spacing: 12) {
                Text("Azure DevOps organizations").font(.title3).bold()
                Text("Remotes like https://<org>.visualstudio.com/… for these organizations go through the vault. dev.azure.com URLs always do.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                TextField("gluwa, marketucan", text: $orgsText).textFieldStyle(.roundedBorder)
                HStack {
                    Spacer()
                    Button("Cancel") { editingOrgs = nil }
                    Button("Save") {
                        let orgs = orgsText.split(whereSeparator: { $0 == "," || $0 == " " }).map(String.init)
                        editingOrgs = nil
                        Task {
                            var d = state!
                            if let i = d.hosts?.firstIndex(where: { $0.host == x.h.host }) { d.hosts?[i].orgs = orgs }
                            await send(d)
                        }
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
            .padding(20).frame(width: 440)
        }
        .confirmationDialog("Stop using \(vault.name) for \(removing.map(name) ?? "")?", isPresented: Binding(
            get: { removing != nil }, set: { if !$0 { removing = nil } })) {
            Button("Remove host", role: .destructive) {
                if let h = removing { Task { var d = state!; d.hosts = hosts.filter { $0 != h }; await send(d) } }
            }
        }
    }

    // MARK: status

    @ViewBuilder private func status(_ s: GitState) -> some View {
        if let p = problem {
            PluginStatus(kind: .warn, text: p.name + (p.detail.map { ": " + $0 } ?? ""),
                         action: p.fix == true ? (fixing ? "Fixing…" : "Fix") : "Check again",
                         perform: { Task { p.fix == true ? await fix() : await check() } })
        } else if !vault.open {
            PluginStatus(kind: .info, text: "Unlock the vault to use git through it")
        } else if hosts.isEmpty && !s.ssh {
            PluginStatus(kind: .info, text: "Add a git host, or turn on SSH keys")
        } else if hosts.contains(where: { $0.token == "gh" }) && !hasGH {
            PluginStatus(kind: .warn, text: "GitHub hosts use GitHub CLI's sign-in: add GitHub CLI to this vault")
        } else if hosts.contains(where: { $0.token == "az" }) && !(vault.providers ?? []).contains("azure-cli") {
            PluginStatus(kind: .warn, text: "Azure DevOps uses the Azure CLI's sign-in: add Azure CLI to this vault")
        } else if hosts.contains(where: { $0.token == "gh" }) && ghUser == "" {
            PluginStatus(kind: .warn, text: "GitHub CLI isn't signed in in this vault: sign in from the GitHub CLI tab",
                         action: "Check again", perform: { Task { await loadGitHubUser() } })
        } else if let h = hosts.first(where: { $0.token == "vault" }), !hasShell {
            PluginStatus(kind: .warn, text: "\(name(h)) needs a token set in the vault's Shell: add the Shell first")
        } else {
            PluginStatus(kind: .ok, text: readyText(s), action: "Check setup", perform: { Task { await check() } })
        }
    }

    private func readyText(_ s: GitState) -> String {
        var parts: [String] = []
        if let u = ghUser, !u.isEmpty { parts.append("GitHub as \(u)") }
        if !hosts.isEmpty {
            let names = hosts.map(name).joined(separator: ", ")
            switch scope {
            case .all: parts.append("git uses \(vault.name) for \(names) in every repo")
            case .folders: parts.append("git uses \(vault.name) for \(names) in \((s.folders ?? []).count) folder\((s.folders ?? []).count == 1 ? "" : "s")")
            case .alias: parts.append("git uses \(vault.name) for vault-github: remotes")
            }
        }
        if s.ssh { parts.append(keys.isEmpty ? "SSH keys on, no key yet" : "SSH key ready") }
        return "Ready: " + parts.joined(separator: "; ")
    }

    // MARK: hosts

    @ViewBuilder private var hostsSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Hosts").font(.subheadline).foregroundStyle(.secondary)
            if !hosts.isEmpty {
                VStack(spacing: 0) {
                    ForEach(Array(hosts.enumerated()), id: \.offset) { i, h in
                        if i > 0 { Divider() }
                        hostRow(i, h)
                    }
                }
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(.separator, lineWidth: 0.5))
            }
            Button { adding = true } label: { Label("Add host", systemImage: "plus") }
                .disabled(!vault.open || saving)
        }
    }

    private func hostRow(_ i: Int, _ h: GitHostInfo) -> some View {
        let e = state?.entries?.first { $0.host == h.host }
        return HStack(spacing: 12) {
            Image(systemName: h.preset == "github" ? "chevron.left.forwardslash.chevron.right" : "server.rack")
                .foregroundStyle(.secondary).frame(width: 18)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 8) {
                    Text(name(h))
                    Text((h.patterns ?? e?.patterns ?? [h.host]).joined(separator: ", "))
                        .font(.system(.callout, design: .monospaced)).foregroundStyle(.secondary)
                        .lineLimit(1).truncationMode(.middle)
                }
                Text("\(h.push ? "Push on" : "Push off") · " + tokenText(h))
                    .font(.caption).foregroundStyle(.secondary)
                if let orgs = h.orgs, !orgs.isEmpty {
                    Text("Organizations: " + orgs.joined(separator: ", ")).font(.caption).foregroundStyle(.secondary)
                } else if h.preset == "azure-devops" {
                    Text("Add your organizations so <org>.visualstudio.com URLs use the vault too.").font(.caption).foregroundStyle(.orange)
                }
                if vault.open {
                    HStack(spacing: 6) {
                        if checkingHost.contains(h.host) {
                            ProgressView().controlSize(.mini); Text("Checking…").font(.caption).foregroundStyle(.secondary)
                        } else if let r = hostCheck[h.host] {
                            Image(systemName: r.isEmpty ? "checkmark.circle" : "exclamationmark.triangle")
                                .foregroundStyle(r.isEmpty ? Color.green : Color.orange).font(.caption)
                            Text(r.isEmpty ? "Sign-in works" : r).font(.caption)
                                .foregroundStyle(r.isEmpty ? Color.green : Color.orange).lineLimit(2)
                        }
                        Button("Check again") { Task { await checkHost(h) } }
                            .buttonStyle(.link).font(.caption).disabled(checkingHost.contains(h.host))
                    }
                }
            }
            Spacer()
            Menu {
                Button(h.push ? "Turn push off" : "Turn push on") {
                    Task { var d = state!; d.hosts?[i].push.toggle(); await send(d) }
                }
                let choices = state?.presets?.first { $0.id == h.preset }?.tokens ?? []
                if choices.count > 1 {
                    ForEach(choices.filter { $0 != h.token }, id: \.self) { t in
                        Button("Use " + (t == "az" ? "the Azure CLI's sign-in" : t == "gh" ? "GitHub CLI's sign-in" : "a token set in the Shell")) {
                            Task { var d = state!; d.hosts?[i].token = t; await send(d) }
                        }
                    }
                }
                if let cmd = e?.tokenCommand {
                    Button("Copy the token command for the Shell") { copy(cmd) }
                }
                if h.preset == "azure-devops" {
                    Button("Organizations…") { orgsText = (h.orgs ?? []).joined(separator: ", "); editingOrgs = h }
                }
                Divider()
                Button("Remove host…", role: .destructive) { removing = h }
            } label: { Image(systemName: "ellipsis.circle") }
            .menuStyle(.borderlessButton).fixedSize().disabled(saving)
            .accessibilityLabel("Options for \(name(h))")
        }
        .padding(.horizontal, 10).padding(.vertical, 8)
    }

    // MARK: which repos

    @ViewBuilder private var scopeSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Use it for").font(.subheadline).foregroundStyle(.secondary)
            Picker("", selection: Binding(get: { scope }, set: { setScope($0) })) {
                Text("All repos").tag(Scope.all)
                Text("Some folders").tag(Scope.folders)
                Text("Only vault-github: remotes").tag(Scope.alias)
            }
            .pickerStyle(.segmented).labelsHidden().fixedSize().disabled(saving || !vault.open)
            switch scope {
            case .all:
                Text("While \(vault.name) is unlocked. Locked, git goes back to your own login.")
                    .font(.caption).foregroundStyle(.secondary)
            case .folders:
                ForEach(state?.folders ?? [], id: \.self) { f in
                    HStack {
                        Image(systemName: "folder").foregroundStyle(.secondary)
                        Text(f).font(.system(.callout, design: .monospaced)).lineLimit(1).truncationMode(.middle)
                        Spacer()
                        Button { Task { var d = state!; d.folders?.removeAll { $0 == f }; await send(d) } } label: {
                            Image(systemName: "minus.circle")
                        }
                        .buttonStyle(.borderless).accessibilityLabel("Remove folder \(f)")
                    }
                }
                Button("Add folder…") { pickFolder() }
            case .alias:
                if let a = state?.entries?.first?.aliases?.first {
                    Text("Clone with the vault's name in the remote, for example:").font(.caption).foregroundStyle(.secondary)
                    CopyLine(text: "git clone \(a.alias)\(a.path.isEmpty ? "<host>/" : "")owner/repo.git")
                }
            }
        }
    }

    private func setScope(_ sc: Scope) {
        guard var d = state, sc != scope else { return }
        switch sc {
        case .all: d.global = true
        case .folders:
            d.global = false
            if (d.folders ?? []).isEmpty {
                guard let f = chooseFolder() else { return }
                d.folders = [f]
            }
        case .alias: d.global = false; d.folders = []
        }
        Task { await send(d) }
    }

    // MARK: SSH

    @ViewBuilder private func sshRow(_ s: GitState) -> some View {
        HStack(spacing: 12) {
            Image(systemName: "key").foregroundStyle(.secondary).frame(width: 18)
            Text("SSH keys")
            Text(!s.ssh ? "off" : keys.isEmpty ? "no key yet" : "\(keys.count) key\(keys.count == 1 ? "" : "s")")
                .font(.caption).foregroundStyle(.secondary)
            Spacer()
            if s.ssh {
                if vault.open && keys.isEmpty {
                    Button("Create key") { Task { await createKey() } }
                } else if let k = keys.first {
                    Button("Copy public key") { copy(k) }
                }
                Button("Turn off") { Task { var d = s; d.ssh = false; await send(d) } }.disabled(saving)
            } else {
                Button("Turn on") { Task { var d = s; d.ssh = true; await send(d) } }.disabled(saving || !vault.open)
            }
        }
    }

    // MARK: advanced

    @ViewBuilder private func advanced(_ s: GitState) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            if let lines = s.include, !lines.isEmpty {
                Text("credential-vault keeps these lines in your git config itself, and removes them when you turn this off:").font(.caption).foregroundStyle(.secondary)
                ForEach(lines.keys.sorted(), id: \.self) { k in CopyLine(text: lines[k]!) }
            }
            if s.ssh && !sock.isEmpty {
                Text("SSH from any terminal:").font(.caption).foregroundStyle(.secondary)
                CopyLine(text: "export SSH_AUTH_SOCK=\"\(sock)\"")
                ForEach(keys, id: \.self) { CopyLine(text: $0) }
            }
            ForEach(state?.entries ?? [], id: \.self) { e in
                if let cmd = e.tokenCommand {
                    Text("\(e.name): in the vault's Shell, run this and paste the token at its hidden prompt (saved in \(e.tokenFile ?? "the vault")):")
                        .font(.caption).foregroundStyle(.secondary)
                    CopyLine(text: cmd)
                }
            }
        }
        .padding(.top, 6)
    }

    // MARK: helpers

    private func tokenText(_ h: GitHostInfo) -> String {
        if h.token == "az" { return "from the Azure CLI's sign-in (az login)" }
        guard h.token == "gh" else { return "token from the vault's Shell" }
        switch ghUser {
        case .some(let u) where !u.isEmpty: return "as \(u), from GitHub CLI's sign-in"
        case .some: return "GitHub CLI isn't signed in"
        case .none: return vault.open ? "token from GitHub CLI" : "token from GitHub CLI (unlock to see the account)"
        }
    }

    private func checkHost(_ h: GitHostInfo) async {
        checkingHost.insert(h.host)
        defer { checkingHost.remove(h.host) }
        if h.token == "gh" { await loadGitHubUser() }
        if let r = await store.run(["op": "git-token-check", "vault": vault.name, "host": h.host]), let c = r.checks?.first {
            hostCheck[h.host] = c.ok ? "" : (c.detail ?? "Doesn't work")
        }
    }

    private func checkHosts() async {
        guard vault.open else { hostCheck = [:]; return }
        for h in hosts { await checkHost(h) }
    }

    private func loadGitHubUser() async {
        guard vault.open, hasGH, hosts.contains(where: { $0.token == "gh" }) else { ghUser = nil; return }
        var out: [String] = []
        let r = await store.run(["op": "github-status", "vault": vault.name], onLine: { out.append($0) })
        let all = out.joined(separator: " ")
        if r != nil, let m = all.range(of: #"account [A-Za-z0-9-]+"#, options: .regularExpression) {
            ghUser = String(all[m].dropFirst(8))
        } else {
            ghUser = ""
            store.message = nil // not signed in is an answer, not an error
        }
    }

    private func name(_ h: GitHostInfo) -> String { state?.entries?.first { $0.host == h.host }?.name ?? h.host }

    private func copy(_ s: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(s, forType: .string)
    }

    private func chooseFolder() -> String? {
        let panel = NSOpenPanel()
        panel.title = "Repos in this folder use vault \(vault.name) for git"
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        return panel.runModal() == .OK ? panel.url?.path : nil
    }

    private func pickFolder() {
        guard var d = state, let f = chooseFolder(), !(d.folders ?? []).contains(f) else { return }
        d.folders = (d.folders ?? []) + [f]
        Task { await send(d) }
    }

    // MARK: engine

    private func check() async {
        if let r = await store.run(["op": "git-check", "vault": vault.name]) { checks = r.checks ?? [] }
    }

    private func fix() async {
        fixing = true
        defer { fixing = false }
        if let r = await store.run(["op": "git-fix", "vault": vault.name]) { checks = r.checks ?? [] }
    }

    private func load() async {
        if let r = await store.run(["op": "git-https", "vault": vault.name]), let g = r.git { state = g }
        await check()
        await loadGitHubUser()
        await checkHosts()
        if vault.open, let r = await store.run(["op": "git-keys", "vault": vault.name]) {
            keys = r.output ?? []
            sock = r.agent ?? ""
        } else {
            keys = []
        }
    }

    private func send(_ d: GitState) async {
        saving = true
        defer { saving = false }
        let git: [String: Any] = [
            "ssh": d.ssh, "global": d.global ?? false, "folders": d.folders ?? [],
            "hosts": (d.hosts ?? []).map(\.asRequest),
        ]
        if let r = await store.run(["op": "git-set", "vault": vault.name, "git": git]), let g = r.git { state = g }
        await check()
        if d.ssh { await load() }
    }

    private func addHost(_ h: GitHostInfo) async {
        guard var d = state else { return }
        d.hosts = (d.hosts ?? []) + [h]
        await send(d)
    }

    private func createKey() async {
        if await store.run(["op": "git-keygen", "vault": vault.name]) != nil { await load() }
    }
}

/// One line at the top of a plugin tab: ready, something to fix, or a hint.
struct PluginStatus: View {
    enum Kind { case ok, warn, info }
    let kind: Kind
    let text: String
    var action: String? = nil
    var perform: (() -> Void)? = nil

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: kind == .ok ? "checkmark.circle" : kind == .warn ? "exclamationmark.triangle" : "info.circle")
                .foregroundStyle(color)
            Text(text).foregroundStyle(kind == .info ? Color.secondary : color)
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
            if let action, let perform { Button(action, action: perform) }
        }
        .padding(.horizontal, 12).padding(.vertical, 9)
        .background(color.opacity(kind == .info ? 0.0 : 0.12), in: RoundedRectangle(cornerRadius: 8))
        .overlay(RoundedRectangle(cornerRadius: 8).stroke(kind == .info ? Color.secondary.opacity(0.3) : .clear, lineWidth: 0.5))
    }

    private var color: Color { kind == .ok ? .green : kind == .warn ? .orange : .secondary }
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
                if tokens.contains("az") { Text("Azure CLI's sign-in in this vault (az login)").tag("az") }
                Text("A token set in the vault's Shell").tag("vault")
            }
            .frame(maxWidth: 420)
            if token == "gh" && !hasGitHubCLI {
                Text("Add the GitHub CLI plugin and sign in there for this to work.").font(.caption).foregroundStyle(.orange)
            }
            if token == "az" && !(vault.providers ?? []).contains("azure-cli") {
                Text("Add the Azure CLI plugin and sign in there for this to work.").font(.caption).foregroundStyle(.orange)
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
        Group {
            VStack(alignment: .leading, spacing: 10) {
                if !vault.open {
                    Text("Unlock the vault to see your Linode sign-in. linode-cli and its token live only in the vault.").foregroundStyle(.secondary)
                } else if let account {
                    HStack {
                        Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                        Text("Signed in as \(account)")
                        Spacer()
                        Button("Refresh") { Task { await check() } }
                    }.statusBar(.ok)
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
                    }.statusBar(.warn)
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

extension View {
    /// The tinted status line used at the top of plugin tabs.
    func statusBar(_ kind: PluginStatus.Kind) -> some View {
        let c: Color = kind == .ok ? .green : kind == .warn ? .orange : .secondary
        return self.padding(.horizontal, 12).padding(.vertical, 9)
            .background(c.opacity(kind == .info ? 0 : 0.12), in: RoundedRectangle(cornerRadius: 8))
    }
}

private struct IdentHost: Identifiable {
    let h: GitHostInfo
    var id: String { h.host }
}
