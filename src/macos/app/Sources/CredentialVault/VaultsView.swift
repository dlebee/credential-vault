import SwiftUI

struct VaultsView: View {
    @EnvironmentObject var store: Store
    @Environment(\.openWindow) private var openWindow
    @State private var selection: String?
    @State private var tab = 0
    @State private var showNew = false
    @State private var audit: [AuditEntry] = []

    var body: some View {
        NavigationSplitView {
            List(selection: $selection) {
                Section {
                    ForEach(store.vaults) { v in
                        HStack {
                            Text(v.name)
                            Spacer()
                            Text(store.remaining(v) ?? "locked").font(.caption).monospacedDigit()
                                .foregroundStyle(v.open ? .green : .secondary)
                        }
                        .tag(v.name)
                    }
                } header: {
                    HStack(spacing: 10) {
                        Text("Vaults")
                        Spacer()
                        Button { showNew = true } label: { Image(systemName: "plus") }
                            .buttonStyle(.borderless).help("New vault").accessibilityLabel("New vault")
                    }
                }
            }
            .safeAreaInset(edge: .bottom, spacing: 0) {
                // Pinned to the bottom, not scrolling with the vaults.
                VStack(spacing: 0) {
                    Divider()
                    Button { selection = VaultsView.settingsTag } label: {
                        Label("Settings", systemImage: "gearshape")
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 10).padding(.vertical, 6)
                            .background(selection == VaultsView.settingsTag ? Color.accentColor.opacity(0.18) : .clear,
                                        in: RoundedRectangle(cornerRadius: 6))
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .padding(8)
                }
                .background(.bar)
            }
            .navigationSplitViewColumnWidth(min: 200, ideal: 220)
        } detail: {
            if selection == VaultsView.settingsTag {
                VStack(spacing: 0) {
                    AskingBanner()
                    SettingsView()
                }
            } else {
                vaultDetail
            }
        }
        .task {
            await store.refresh()
            if !store.initialized { openWindow(id: "onboarding") }
            if store.showSettings { selection = VaultsView.settingsTag; store.showSettings = false }
            if selection == nil { selection = store.vaults.first?.name }
        }
        .onChange(of: store.showSettings) { _, show in
            if show { selection = VaultsView.settingsTag; store.showSettings = false }
        }
        .onChange(of: store.vaults) { _, vs in if selection == nil { selection = vs.first?.name } }
        .onChange(of: tab) { _, t in if t == 1 || t == 3 { Task { await loadAudit() } } }
        .onChange(of: hasShell) { _, has in if !has && tab == 2 { tab = 0 } }
        .onChange(of: selection) { _, _ in if !hasShell && tab == 2 { tab = 0 } }
        .sheet(isPresented: $showNew) { NewVaultSheet().environmentObject(store) }
    }

    /// The sidebar's Settings row (vault names can't contain ":").
    static let settingsTag = ":settings"

    @ViewBuilder private var vaultDetail: some View {
            VStack(alignment: .leading, spacing: 0) {
                AskingBanner()
                ForEach(store.expiringSoon) { v in ExpiryBanner(vault: v) }
                if let v = store.vaults.first(where: { $0.name == selection }) {
                    VaultBar(vault: v)
                    Divider()
                }
                Picker("", selection: $tab) {
                    Text("Vault").tag(0)
                    // No Shell plugin, no bash in the vault: no Shell tab.
                    if hasShell { Text("Shell").tag(2) }
                    Text("Network").tag(3)
                    Text("Activity").tag(1)
                    Text("Settings").tag(4)
                }
                .pickerStyle(.segmented).frame(width: 460).padding()
                ZStack(alignment: .topLeading) {
                    Color.clear.frame(maxWidth: .infinity, maxHeight: .infinity)
                    // Shells stay alive while other tabs are shown.
                    ForEach(store.vaults) { v in
                        ShellTabs(vault: v)
                            .opacity(tab == 2 && selection == v.name ? 1 : 0)
                            .allowsHitTesting(tab == 2 && selection == v.name)
                    }
                    if tab == 0 { ScrollView { detail } }
                    if tab == 3 { network }
                    if tab == 1 { activity }
                    if tab == 4, let v = store.vaults.first(where: { $0.name == selection }) {
                        ScrollView { VaultSettings(vault: v) { selection = nil; tab = 0 } }
                    }
                }
            }
    }

    private var hasShell: Bool {
        store.vaults.first(where: { $0.name == selection })?.providers?.contains("shell") ?? false
    }

    @ViewBuilder private var detail: some View {
        if let v = store.vaults.first(where: { $0.name == selection }) {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(v.name).font(.largeTitle).bold()
                        Text(v.open ? "Open, \(store.remaining(v) ?? "") left" : "Locked · disk key sealed to the Secure Enclave")
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                PluginTabs(vault: v).id(v.name + "-plugins")
                SignsInAs(vault: v)
                Text("One touch opens it for \(v.windowMinutes) minutes, then it locks and powers off. Change it in the Settings tab.")
                    .font(.caption).foregroundStyle(.secondary)
                Spacer()
            }
            .padding(24)
            .frame(maxWidth: 760, alignment: .leading)
        } else {
            ContentUnavailableView("No vault selected", systemImage: "lock", description: Text("Create one with the + button above the vault list."))
        }
    }

    @State private var networkView = 0

    @ViewBuilder private var network: some View {
        if let v = store.vaults.first(where: { $0.name == selection }) {
            VStack(alignment: .leading, spacing: 16) {
                Text("What \(v.name) can reach").font(.title2).bold()
                Text("The vault has no network card. These rules are its only way out; everything else is refused.")
                    .foregroundStyle(.secondary)
                Picker("", selection: $networkView) {
                    Text("Rules").tag(0)
                    Text("Activity").tag(1)
                }
                .pickerStyle(.segmented).labelsHidden().frame(width: 260)
                if networkView == 0 {
                    HStack {
                        Text("*.example.com matches one level (a.example.com); **.example.com any depth.")
                            .font(.caption).foregroundStyle(.secondary)
                        Spacer()
                        Text("\((v.rules ?? []).count) rules").font(.caption).foregroundStyle(.secondary)
                    }
                    Table(v.rules ?? []) {
                        TableColumn("Host") { r in
                            Text(r.host).font(.system(.callout, design: .monospaced))
                                .lineLimit(1).truncationMode(.middle).textSelection(.enabled).help(r.host)
                        }.width(min: 220, ideal: 420)
                        TableColumn("Why") { r in Text(r.reason).lineLimit(1).help(r.reason) }.width(min: 160, ideal: 320)
                        TableColumn("Plugin") { r in Text(r.from).foregroundStyle(.secondary) }.width(min: 80, ideal: 110)
                    }
                    .frame(minHeight: 300, maxHeight: .infinity)
                } else {
                    HStack {
                        Text("Every connection the vault opened or was refused, newest first.").font(.caption).foregroundStyle(.secondary)
                        Spacer()
                        Button("Refresh") { Task { await loadAudit() } }
                    }
                    Table(connections(v.name)) {
                        TableColumn("Time") { c in Text(c.time, format: .dateTime.hour().minute().second()).monospacedDigit() }.width(80)
                        TableColumn("Destination") { c in Text(c.target).font(.system(.callout, design: .monospaced)).textSelection(.enabled) }
                        TableColumn("Result") { c in
                            Label(c.result, systemImage: c.ok ? "checkmark.circle.fill" : "xmark.octagon.fill")
                                .foregroundStyle(c.ok ? Color.green : Color.red)
                        }.width(95)
                        TableColumn("Sent") { c in Text(c.sent).monospacedDigit() }.width(70)
                        TableColumn("Received") { c in Text(c.received).monospacedDigit() }.width(75)
                        TableColumn("Duration") { c in Text(c.duration).monospacedDigit() }.width(70)
                    }
                    .frame(minHeight: 300, maxHeight: .infinity)
                }
            }
            .padding(24)
        }
    }

    private struct Connection: Identifiable {
        let id: Int
        let time: Date
        let target: String
        let ok: Bool
        let result: String
        let sent: String
        let received: String
        let duration: String
    }

    private func connections(_ vault: String) -> [Connection] {
        let bytes: (String?) -> String = { s in
            guard let s, let n = Double(s) else { return "" }
            return ByteCountFormatter.string(fromByteCount: Int64(n), countStyle: .file)
        }
        return audit.filter { $0.event == "vault.network" && $0.vault == vault }.reversed().map { e in
            Connection(id: e.seq, time: e.time, target: e.detail?["target"] ?? "",
                       ok: e.result == "ok",
                       result: e.result == "ok" ? "allowed" : (e.result == "denied" ? "refused" : e.result),
                       sent: bytes(e.detail?["sent"]), received: bytes(e.detail?["received"]),
                       duration: e.detail?["duration"] ?? "")
        }
    }

    private var activity: some View {
        Table(audit.reversed()) {
            TableColumn("Time") { e in Text(e.time, format: .dateTime.month().day().hour().minute().second()) }.width(140)
            TableColumn("Event") { e in Text(e.event) }.width(110)
            TableColumn("Vault") { e in Text(e.vault ?? "") }.width(80)
            TableColumn("Result") { e in Text(e.result).foregroundStyle(e.result == "ok" ? Color.primary : Color.orange) }.width(80)
            TableColumn("Detail") { e in Text(e.detail?["error"] ?? e.detail?["until"] ?? "").foregroundStyle(.secondary) }
        }
        .padding([.horizontal, .bottom])
    }

    private func loadAudit() async {
        if let r = await store.run(["op": "audit"]) { audit = r.audit ?? [] }
    }
}

struct NewVaultSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    var body: some View {
        Form {
            TextField("Name", text: $name)
            Text("A new vault starts empty and can't reach anything. Add plugins from its + tab.")
                .font(.caption).foregroundStyle(.secondary)
            if let m = store.message { Text(m).foregroundStyle(.orange) }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                Button("Create") {
                    Task {
                        if await store.run(["op": "create", "vault": name.lowercased(), "providers": [String]()]) != nil { dismiss() }
                    }
                }
                .buttonStyle(.borderedProminent).disabled(name.isEmpty)
            }
        }
        .padding(20).frame(width: 380)
    }
}

struct RecoverSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    @State private var phrase = ""
    @State private var result: String?
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Recover your vaults").font(.title2).bold()
            Text("After a fingerprint change, type your 12 recovery words. Every vault gets a new Touch ID key. Your words stay the same.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            SecureField("12 words, separated by spaces", text: $phrase).textFieldStyle(.roundedBorder)
            if let result { Text(result).foregroundStyle(.green) }
            if let m = store.message { Text(m).foregroundStyle(.orange) }
            HStack {
                Spacer()
                Button("Close") { dismiss() }
                Button("Recover") {
                    Task {
                        if let r = await store.run(["op": "recover", "phrase": phrase]) {
                            result = "Recovered: \((r.recovered ?? []).joined(separator: ", "))"
                            phrase = ""
                        }
                    }
                }
                .buttonStyle(.borderedProminent).disabled(phrase.split(separator: " ").count != 12)
            }
        }
        .padding(20).frame(width: 460)
    }
}

struct AzurePanel: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    @State private var lines: [String] = []
    @State private var signingIn = false
    @State private var checking = false
    @State private var deviceURL: URL?
    @State private var deviceCode: String?
    @State private var account: (user: String, subscription: String)?
    @State private var checked = false

    var body: some View {
        Group {
            VStack(alignment: .leading, spacing: 10) {
                if !vault.open {
                    Text("Unlock the vault to see your Azure sign-in. The Azure CLI runs inside the vault, and its login never leaves it.")
                        .foregroundStyle(.secondary)
                } else if checking && !signingIn {
                    HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Checking your Azure sign-in…").foregroundStyle(.secondary) }
                } else if let account {
                    HStack(spacing: 10) {
                        Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Signed in as \(account.user)").fontWeight(.medium)
                            Text(account.subscription).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Refresh") { Task { await check() } }
                    }.statusBar(.ok)
                    AddClustersRow(vault: vault, provider: "azure-cli")
                } else if checked || signingIn {
                    if !signingIn {
                        HStack {
                            Image(systemName: "person.crop.circle.badge.questionmark").foregroundStyle(.orange)
                            Text("Not signed in to Azure in this vault.")
                            Spacer()
                            Button("Sign in to Azure") { Task { await signIn() } }.buttonStyle(.borderedProminent)
                        }.statusBar(.warn)
                    } else {
                        Text("Waiting for you to sign in…").foregroundStyle(.secondary)
                    }
                    if let deviceCode, let deviceURL {
                        HStack(spacing: 12) {
                            Text(deviceCode).font(.system(.title2, design: .monospaced)).bold().textSelection(.enabled)
                            Button("Copy code") {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(deviceCode, forType: .string)
                            }
                            Button("Open sign-in page") { NSWorkspace.shared.open(deviceURL) }
                        }
                        Text("Enter the code on the Microsoft page, sign in, and come back. This vault keeps the login; your Mac never sees it.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    if !lines.isEmpty {
                        ScrollView {
                            Text(lines.joined(separator: "\n")).font(.system(.caption, design: .monospaced))
                                .frame(maxWidth: .infinity, alignment: .leading).textSelection(.enabled)
                        }
                        .frame(maxHeight: 90).padding(6).background(.quaternary, in: RoundedRectangle(cornerRadius: 6))
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading).padding(6)
        }
        .task(id: vault.open) {
            if vault.open { await check() } else { account = nil; checked = false; lines = [] }
        }
    }

    private func signIn() async {
        signingIn = true; lines = []; deviceCode = nil
        _ = await store.run(["op": "azure-login", "vault": vault.name]) { line in
            lines.append(line)
            if let m = line.range(of: #"https://\S+"#, options: .regularExpression) {
                deviceURL = URL(string: String(line[m]))
            }
            if let m = line.range(of: #"code ([A-Z0-9]{6,})"#, options: .regularExpression) {
                deviceCode = String(line[m].dropFirst(5))
            }
        }
        signingIn = false; deviceCode = nil
        await check()
        if account != nil { lines = [] }
    }

    private func check() async {
        checking = true
        defer { checking = false; checked = true }
        var out: [String] = []
        let r = await store.run(["op": "azure-account", "vault": vault.name], onLine: { out.append($0) })
        if r != nil, let data = out.joined(separator: "\n").data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            let user = (obj["user"] as? [String: Any])?["name"] as? String ?? "unknown"
            account = (user, obj["name"] as? String ?? "")
        } else {
            account = nil
            // "Not signed in" is an answer, not an error.
            if out.joined().contains("az login") { store.message = nil }
        }
    }
}

struct ResetSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    var onDone: () -> Void
    @State private var typed = ""
    @State private var finalCheck = false
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Reset credential-vault").font(.title2).bold()
            Text("This powers off and deletes every vault and everything inside them, and deletes your recovery phrase's key from this Mac. Your old 12 words won't work anymore. You'd sign in to your tools again after setting up.")
                .fixedSize(horizontal: false, vertical: true)
            Text("No Touch ID is needed, like destroying a single vault. The activity log is kept.")
                .font(.caption).foregroundStyle(.secondary)
            TextField("Type reset to confirm", text: $typed).textFieldStyle(.roundedBorder)
            if let m = store.message { Text(m).foregroundStyle(.orange) }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Erase everything", role: .destructive) { finalCheck = true }
                    .disabled(typed.trimmingCharacters(in: .whitespaces).lowercased() != "reset")
            }
        }
        .padding(20).frame(width: 460)
        .alert("This can't be undone", isPresented: $finalCheck) {
            Button("Erase everything now", role: .destructive) {
                Task {
                    if await store.run(["op": "reset"]) != nil { dismiss(); onDone() }
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("All vaults and your recovery phrase's key will be deleted now.")
        }
    }
}

struct KubePanel: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    @State private var contexts: [String] = []
    @State private var exampleContext: String?
    /// The cluster the example command uses: the one clicked, else the first.
    private var shownContext: String {
        if let c = exampleContext, contexts.contains(c) { return c }
        return contexts.first ?? ""
    }
    @State private var pending: [String] = []
    @State private var kubeconfig = ""
    @State private var loading = false

    var body: some View {
        Group {
            VStack(alignment: .leading, spacing: 10) {
                if !vault.open {
                    Text("Unlock the vault to use its clusters. kubectl, k9s and Lens on your Mac go through the vault; the cluster credentials never leave it.")
                        .foregroundStyle(.secondary)
                } else if loading {
                    HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Reading the vault's kubeconfig…").foregroundStyle(.secondary) }
                } else if contexts.isEmpty {
                    Text("No clusters in this vault yet.").foregroundStyle(.secondary)
                    HStack {
                        Button("Add clusters…") { picking = true }.buttonStyle(.borderedProminent)
                        Button("Import kubeconfig…") { importKubeconfig() }
                        Button("Check again") { Task { await load() } }
                    }
                    Text("Add clusters lists them from the Azure CLI, DigitalOcean and Linode plugins in this vault.")
                        .font(.caption).foregroundStyle(.secondary)
                } else {
                    if !pending.isEmpty {
                        VStack(alignment: .leading, spacing: 6) {
                            Label("New cluster addresses in this vault's kubeconfig", systemImage: "network.badge.shield.half.filled").foregroundStyle(.orange)
                            ForEach(pending, id: \.self) { h in Text(h).font(.system(.caption, design: .monospaced)) }
                            Text("The vault can't reach them until you allow it. Allow only clusters you added yourself.").font(.caption).foregroundStyle(.secondary)
                            Button("Allow with Touch ID") {
                                Task {
                                    if await store.run(["op": "approve-hosts", "vault": vault.name, "hosts": pending]) != nil { await load() }
                                }
                            }
                        }
                        .padding(8).background(Color.orange.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                    }
                    VStack(alignment: .leading, spacing: 2) {
                        ForEach(contexts, id: \.self) { c in
                            HStack {
                                Label("cv/\(vault.name)/\(c)", systemImage: "square.stack.3d.up")
                                    .font(.system(.body, design: .monospaced))
                                    .foregroundStyle(c == shownContext ? Color.primary : Color.secondary)
                                Spacer()
                                Button("Remove…") { removing = c }.buttonStyle(.borderless)
                            }
                            .padding(.vertical, 4).padding(.horizontal, 6)
                            .background(c == shownContext ? Color.accentColor.opacity(0.12) : Color.clear, in: RoundedRectangle(cornerRadius: 6))
                            .contentShape(Rectangle())
                            .onTapGesture { exampleContext = c }
                        }
                    }
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Try it (click a cluster above to use it here):").font(.caption).foregroundStyle(.secondary)
                        CopyLine(text: "kubectl --kubeconfig \"$HOME/.cv/kube/\(vault.name).kubeconfig\" --context cv/\(vault.name)/\(shownContext) get ns")
                    }
                    VStack(alignment: .leading, spacing: 4) {
                        Text("This vault's kubeconfig, for other apps and SDKs (only its clusters):").font(.caption).foregroundStyle(.secondary)
                        CopyLine(text: kubeconfig.isEmpty ? NSHomeDirectory() + "/.cv/kube/\(vault.name).kubeconfig" : kubeconfig)
                        Text("Every vault's clusters in one file (shared):").font(.caption).foregroundStyle(.secondary)
                        CopyLine(text: NSHomeDirectory() + "/.cv/kube/config")
                    }
                    DisclosureGroup("For k9s, Lens or every terminal") {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Add this vault's contexts next to your own, for example in ~/.zshrc:").font(.caption).foregroundStyle(.secondary)
                            CopyLine(text: exportLine)
                            Text("Or every vault's clusters at once, in one file:").font(.caption).foregroundStyle(.secondary)
                            CopyLine(text: "export KUBECONFIG=\"$HOME/.kube/config:$HOME/.cv/kube/config\"")
                        }
                        .padding(.top, 4)
                    }
                    HStack {
                        Button("Add clusters…") { picking = true }
                        Button("Import kubeconfig…") { importKubeconfig() }
                        Spacer()
                        Button("Refresh") { Task { await load() } }
                    }
                    if let imported { Text(imported).font(.caption).foregroundStyle(.secondary) }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading).padding(6)
        }
        .task(id: vault.open) { if vault.open { await load() } else { contexts = [] } }
        .sheet(isPresented: $picking) {
            ClusterPicker(vault: vault) { Task { await load() } }.environmentObject(store)
        }
        .confirmationDialog("Remove cluster \(removing ?? "")?",
                            isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } })) {
            if let c = removing {
                Button("Remove \(c)", role: .destructive) {
                    Task {
                        if let r = await store.run(["op": "cluster-remove", "vault": vault.name, "context": c]) {
                            contexts = r.contexts ?? []
                        }
                        await load()
                    }
                }
            }
        } message: {
            Text("Its context, cluster and credentials are deleted from the vault's kubeconfig.")
        }
    }

    @State private var picking = false
    @State private var removing: String?

    // $HOME, not ~: zsh doesn't expand ~ after the colon in KUBECONFIG.
    private var exportLine: String {
        let p = kubeconfig.isEmpty ? "$HOME/.cv/kube/\(vault.name).kubeconfig" : kubeconfig.replacingOccurrences(of: NSHomeDirectory(), with: "$HOME")
        return "export KUBECONFIG=\"$HOME/.kube/config:\(p)\""
    }

    @State private var imported: String?

    private func importKubeconfig() {
        let panel = NSOpenPanel()
        panel.title = "Import a kubeconfig into vault \(vault.name)"
        panel.message = "Its clusters and credentials move into the vault. Delete the file from your Mac afterwards."
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = true
        guard panel.runModal() == .OK, let url = panel.url,
              let data = try? Data(contentsOf: url), data.count < 1_000_000,
              let text = String(data: data, encoding: .utf8) else { return }
        Task {
            if let r = await store.run(["op": "kube-import", "vault": vault.name, "content": text]) {
                contexts = r.contexts ?? []
                imported = "Imported \(url.lastPathComponent). Now delete it from your Mac: the vault has the credentials."
                await load()
            }
        }
    }

    private func load() async {
        loading = true
        defer { loading = false }
        if let r = await store.run(["op": "kube-contexts", "vault": vault.name]) {
            contexts = r.contexts ?? []
            pending = r.pending ?? []
            kubeconfig = r.kubeconfig ?? ""
        }
    }
}

// A command shown in full, wrapping, with a Copy button.
struct CopyLine: View {
    let text: String
    @State private var copied = false
    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Text(text).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(8).background(.quaternary, in: RoundedRectangle(cornerRadius: 6))
            Button(copied ? "Copied" : "Copy") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(text, forType: .string)
                copied = true
                DispatchQueue.main.asyncAfter(deadline: .now() + 2) { copied = false }
            }
        }
    }
}

// Several shells per vault, as sub-tabs. Each starts with a fresh Touch ID.
// The tab bar stays at the top; the terminal fills the rest.
struct ShellTabs: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    @State private var sessions: [UUID] = []
    @State private var current: UUID?

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                ForEach(Array(sessions.enumerated()), id: \.element) { i, id in
                    HStack(spacing: 4) {
                        Button("Shell \(i + 1)") { current = id }
                            .buttonStyle(.plain).fontWeight(current == id ? .semibold : .regular)
                        Button { close(id) } label: { Image(systemName: "xmark").font(.caption2) }
                            .buttonStyle(.plain).accessibilityLabel("Close shell \(i + 1)")
                    }
                    .padding(.horizontal, 10).padding(.vertical, 5)
                    .background(current == id ? Color.accentColor.opacity(0.15) : Color.clear, in: RoundedRectangle(cornerRadius: 6))
                }
                Button { add() } label: { Label("New shell", systemImage: "plus") }
                    .disabled(!vault.open || !hasShell)
                Spacer()
                Text("Each shell asks for Touch ID; every command is logged").font(.caption).foregroundStyle(.secondary)
            }
            .padding(.horizontal, 12).padding(.vertical, 8)
            Divider()
            Group {
                if !hasShell {
                    Text("Vault \(vault.name) has no shell. Add the Shell plugin from its Vault tab (+) to get bash and its tools.")
                        .foregroundStyle(.secondary).padding(.top, 40)
                } else if !vault.open {
                    VStack(spacing: 10) {
                        Text("Vault \(vault.name) is locked. Unlock it to open a shell.").foregroundStyle(.secondary)
                        Button("Unlock with Touch ID") { Task { await store.unlock(vault.name) } }.buttonStyle(.borderedProminent)
                    }
                    .padding(.top, 40)
                } else if sessions.isEmpty {
                    VStack(spacing: 10) {
                        Text("No shell open in vault \(vault.name).").foregroundStyle(.secondary)
                        Button("New shell") { add() }.buttonStyle(.borderedProminent)
                    }
                    .padding(.top, 40)
                } else {
                    ZStack(alignment: .topLeading) {
                        ForEach(sessions, id: \.self) { id in
                            ShellSession(vault: vault.name)
                                .opacity(current == id ? 1 : 0)
                                .allowsHitTesting(current == id)
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
        .onChange(of: vault.open) { _, open in if !open { sessions = []; current = nil } }
        .onChange(of: hasShell) { _, has in if !has { sessions = []; current = nil } }
    }

    private var hasShell: Bool { (vault.providers ?? []).contains("shell") }

    private func add() { guard hasShell else { return }; let id = UUID(); sessions.append(id); current = id }
    private func close(_ id: UUID) {
        sessions.removeAll { $0 == id }
        if current == id { current = sessions.last }
    }
}

// Shown above every tab: which vault, its state, and Unlock / Lock.
struct VaultBar: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    @State private var busy = false
    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: vault.open ? "lock.open.fill" : "lock.fill")
                .foregroundStyle(vault.open ? Color.green : Color.secondary)
            Text(vault.name).font(.headline)
            Text(vault.open ? "open · \(store.remaining(vault) ?? "") left" : "locked")
                .foregroundStyle(.secondary).monospacedDigit()
            if let m = store.message { Text(m).font(.caption).foregroundStyle(.orange).lineLimit(1) }
            Spacer()
            if vault.open {
                Button("Lock") { Task { await store.lock(vault.name) } }
            } else {
                Button(busy ? "Waiting for Touch ID…" : "Unlock with Touch ID") {
                    Task { busy = true; await store.unlock(vault.name); busy = false }
                }
                .buttonStyle(.borderedProminent).disabled(busy)
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 10)
    }
}

// One vault's settings, as a tab in the vault window. Plugins are added and
// removed in the Vault tab, not here.

struct VaultSettings: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    var onDestroyed: () -> Void
    @State private var confirmDestroy = false
    private let windows = [5, 10, 15, 30, 60]

    var body: some View {
        Form {
            Section("Unlock") {
                Picker("Stays open for", selection: Binding(
                    get: { vault.windowMinutes },
                    set: { m in Task { await store.run(["op": "set-window", "vault": vault.name, "minutes": m]) } })) {
                    ForEach(windows.contains(vault.windowMinutes) ? windows : (windows + [vault.windowMinutes]).sorted(), id: \.self) { m in
                        Text("\(m) minutes").tag(m)
                    }
                }
                Text("Changing this asks for Touch ID.").font(.caption).foregroundStyle(.secondary)
            }
            Section("Size") {
                Picker("Memory", selection: Binding(
                    get: { vault.memoryMB ?? 1024 },
                    set: { m in Task { await store.run(["op": "set-resources", "vault": vault.name, "memoryMB": m, "cpus": vault.cpus ?? 2]) } })) {
                    ForEach([512, 1024, 2048, 4096, 8192], id: \.self) { m in Text(m < 1024 ? "\(m) MB" : "\(m / 1024) GB").tag(m) }
                }
                Picker("CPUs", selection: Binding(
                    get: { vault.cpus ?? 2 },
                    set: { c in Task { await store.run(["op": "set-resources", "vault": vault.name, "memoryMB": vault.memoryMB ?? 1024, "cpus": c]) } })) {
                    ForEach([1, 2, 4, 8], id: \.self) { c in Text("\(c)").tag(c) }
                }
                Text("Applies the next time the vault unlocks.").font(.caption).foregroundStyle(.secondary)
            }
            Section("Danger zone") {
                HStack {
                    VStack(alignment: .leading) {
                        Text("Destroy vault \(vault.name)")
                        Text("No Touch ID needed. Everything inside is gone for good; you'd sign in to those tools again in a new vault.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Destroy…", role: .destructive) { confirmDestroy = true }
                }
            }
        }
        .formStyle(.grouped)
        .frame(maxWidth: 640)
        .confirmationDialog("Destroy vault \(vault.name)?", isPresented: $confirmDestroy) {
            Button("Destroy \(vault.name)", role: .destructive) {
                Task { await store.run(["op": "destroy", "vault": vault.name]); onDestroyed() }
            }
        } message: { Text("Everything inside it is gone for good.") }
    }
}

struct GitHubPanel: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    @State private var status: String?
    @State private var signedIn = false
    @State private var checked = false
    @State private var busy = false
    @State private var code: String?
    @State private var url: URL?

    var body: some View {
        Group {
            VStack(alignment: .leading, spacing: 10) {
                if !vault.open {
                    Text("Unlock the vault to see your GitHub sign-in. gh runs inside the vault; its token never leaves it.").foregroundStyle(.secondary)
                } else if busy && code == nil {
                    HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Starting GitHub sign-in…").foregroundStyle(.secondary) }
                } else if signedIn, let status {
                    HStack {
                        Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                        Text(status)
                        Spacer()
                        Button("Refresh") { Task { await check() } }
                    }.statusBar(.ok)
                    Text("Use gh in the vault's Shell tab, or in Terminal (below).").font(.caption).foregroundStyle(.secondary)
                } else if checked {
                    if let code, let url {
                        HStack(spacing: 12) {
                            Text(code).font(.system(.title2, design: .monospaced)).bold().textSelection(.enabled)
                            Button("Copy code") { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(code, forType: .string) }
                            Button("Open sign-in page") { NSWorkspace.shared.open(url) }
                        }
                        Text("Enter the code on GitHub and approve. The token stays in the vault.").font(.caption).foregroundStyle(.secondary)
                    } else {
                        HStack {
                            Image(systemName: "person.crop.circle.badge.questionmark").foregroundStyle(.orange)
                            Text("Not signed in to GitHub in this vault.")
                            Spacer()
                            Button("Sign in to GitHub") { Task { await signIn() } }.buttonStyle(.borderedProminent)
                        }.statusBar(.warn)
                    }
                }
                Divider().padding(.vertical, 4)
                GhInTerminal()
            }
            .frame(maxWidth: .infinity, alignment: .leading).padding(6)
        }
        .task(id: vault.open) { if vault.open { await check() } else { checked = false; signedIn = false } }
    }

    private func signIn() async {
        busy = true; code = nil
        _ = await store.run(["op": "github-login", "vault": vault.name]) { line in
            if let m = line.range(of: #"https://github\.com/login/device"#, options: .regularExpression) { url = URL(string: String(line[m])) }
            if let m = line.range(of: #"[A-Z0-9]{4}-[A-Z0-9]{4}"#, options: .regularExpression) { code = String(line[m]) }
        }
        busy = false; code = nil
        await check()
    }

    private func check() async {
        var out: [String] = []
        let r = await store.run(["op": "github-status", "vault": vault.name], onLine: { out.append($0) })
        let all = out.joined(separator: " ")
        if r != nil, let m = all.range(of: #"account [A-Za-z0-9-]+"#, options: .regularExpression) {
            signedIn = true
            status = "Signed in to GitHub as " + String(all[m].dropFirst(8))
        } else {
            signedIn = false; status = nil
            if all.contains("not logged") { store.message = nil }
        }
        checked = true
    }
}

struct DOPanel: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    @State private var account: String?
    @State private var checked = false

    var body: some View {
        Group {
            VStack(alignment: .leading, spacing: 10) {
                if !vault.open {
                    Text("Unlock the vault to see your DigitalOcean sign-in. doctl and its API token live only in the vault.").foregroundStyle(.secondary)
                } else if let account {
                    HStack {
                        Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                        Text("Signed in as \(account)")
                        Spacer()
                        Button("Refresh") { Task { await check() } }
                    }.statusBar(.ok)
                    AddClustersRow(vault: vault, provider: "digitalocean")
                } else if checked {
                    HStack(alignment: .top) {
                        Image(systemName: "person.crop.circle.badge.questionmark").foregroundStyle(.orange)
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Not signed in to DigitalOcean in this vault.")
                            Text("Create an API token in DigitalOcean (API → Tokens), then in the vault's Shell (add the Shell plugin if the vault has none) run this and paste the token at its hidden prompt:")
                                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                            CopyLine(text: "doctl auth init")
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
        if await store.run(["op": "do-account", "vault": vault.name], onLine: { out.append($0) }) != nil,
           let first = out.first?.split(separator: "\t").first ?? out.first?.split(separator: " ").first {
            account = String(first)
        } else {
            account = nil
            store.message = nil // not signed in is an answer, not an error
        }
        checked = true
    }
}

/// Shown at the top of the window while a vault has two minutes or less left.
struct ExpiryBanner: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    @State private var busy = false
    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "timer").foregroundStyle(.orange)
            Text("Vault \u{201C}\(vault.name)\u{201D} locks in \(store.remaining(vault) ?? "")")
                .monospacedDigit()
            Spacer()
            Button(busy ? "Waiting for Touch ID…" : "Keep open \(vault.windowMinutes) more minutes") {
                Task { busy = true; await store.extend(vault.name); busy = false }
            }
            .buttonStyle(.borderedProminent).disabled(busy)
            Button("Lock now") { Task { await store.lock(vault.name) } }
        }
        .padding(.horizontal, 16).padding(.vertical, 8)
        .background(Color.orange.opacity(0.12))
    }
}

/// "gh in Terminal": the shim (~/.cv/bin/gh) and its PATH line, with
/// Check/Fix like the git config lines. gh typed in Terminal then runs in
/// the open vault that has the GitHub CLI (lab e19).
struct GhInTerminal: View {
    @EnvironmentObject var store: Store
    @State private var on = false
    @State private var checks: [CheckItem] = []
    @State private var loaded = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("gh in Terminal").font(.headline)
            if !loaded {
                ProgressView().controlSize(.small)
            } else if !on {
                PluginStatus(kind: .info, text: "Run gh in any Terminal window and it runs here, in the open vault, with this vault's sign-in.",
                             action: "Turn on") { Task { await run("cli-fix") } }
            } else if checks.allSatisfy(\.ok) {
                HStack {
                    PluginStatus(kind: .ok, text: "gh in a new Terminal window runs in the open vault with the GitHub CLI.")
                    Menu {
                        Button("Turn off", role: .destructive) { Task { await run("cli-remove") } }
                    } label: { Image(systemName: "ellipsis") }
                        .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                }
            } else {
                ForEach(checks.filter { !$0.ok }, id: \.self) { c in
                    PluginStatus(kind: .warn, text: c.name + (c.detail.map { ": " + $0 } ?? ""),
                                 action: (c.fix ?? false) ? "Fix" : nil) { Task { await run("cli-fix") } }
                }
            }
            if on {
                Text("No Touch ID while the vault is open; changing the sign-in (gh auth login, refresh) asks for one. With two vaults open, say which: CV_VAULT=name gh …. Commands that would print the token are refused.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
        }
        .task { await run("cli-check") }
    }

    private func run(_ op: String) async {
        if let r = await store.run(["op": op]) {
            on = r.cliOn ?? false
            checks = r.checks ?? []
        }
        loaded = true
    }
}
