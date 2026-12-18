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
                Section("Vaults") {
                    ForEach(store.vaults) { v in
                        HStack {
                            Text(v.name)
                            Spacer()
                            Text(store.remaining(v) ?? "locked").font(.caption).monospacedDigit()
                                .foregroundStyle(v.open ? .green : .secondary)
                        }
                        .tag(v.name)
                    }
                }
            }
            .safeAreaInset(edge: .bottom) {
                VStack(alignment: .leading, spacing: 6) {
                    Button { showNew = true } label: { Label("New vault", systemImage: "plus") }
                    SettingsLink { Label("Settings…", systemImage: "gear") }
                }
                .buttonStyle(.plain).padding(12)
            }
            .navigationSplitViewColumnWidth(min: 200, ideal: 220)
        } detail: {
            VStack(alignment: .leading, spacing: 0) {
                Picker("", selection: $tab) {
                    Text("Vault").tag(0)
                    Text("Activity").tag(1)
                }
                .pickerStyle(.segmented).frame(width: 220).padding()
                if tab == 0 { ScrollView { detail } } else { activity }
            }
        }
        .task {
            await store.refresh()
            if !store.initialized { openWindow(id: "onboarding") }
            if selection == nil { selection = store.vaults.first?.name }
        }
        .onChange(of: store.vaults) { _, vs in if selection == nil { selection = vs.first?.name } }
        .onChange(of: tab) { _, t in if t == 1 { Task { await loadAudit() } } }
        .sheet(isPresented: $showNew) { NewVaultSheet().environmentObject(store) }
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
                    if v.open {
                        Button("Lock now") { Task { await store.lock(v.name) } }
                    } else {
                        Button("Unlock with Touch ID") { Task { await store.unlock(v.name) } }
                            .buttonStyle(.borderedProminent)
                    }
                }
                if (v.providers ?? []).contains("azure-cli") {
                    AzurePanel(vault: v).id(v.name)
                }
                if (v.providers ?? []).contains("kube-context") {
                    KubePanel(vault: v).id(v.name + "-kube")
                }
                DisclosureGroup("Network rules: what this vault can reach") {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(v.rules ?? [], id: \.self) { r in
                            HStack(alignment: .firstTextBaseline) {
                                Text(r.host).font(.system(.caption, design: .monospaced)).frame(width: 230, alignment: .leading)
                                Text("\(r.reason) · \(r.from)").font(.caption).foregroundStyle(.secondary)
                            }
                        }
                        Text("Everything else is refused, and every connection, allowed or refused, is in Activity. The vault has no network card: this list is its only way out.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    .padding(.top, 4)
                }
                Text("One touch opens it for \(v.windowMinutes) minutes, then it locks and powers off. Change it in Settings.")
                    .font(.caption).foregroundStyle(.secondary)
                if let m = store.message { Text(m).foregroundStyle(.orange) }
                Spacer()
                HStack {
                    Button { openWindow(id: "shell", value: v.name) } label: { Label("Open shell", systemImage: "terminal") }
                        .disabled(!v.open)
                    Text(v.open ? "A shell inside the vault, in this app. Asks for Touch ID again; every command is logged." : "Unlock the vault to open a shell in it.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            .padding(24)
            .frame(maxWidth: 760, alignment: .leading)
        } else {
            ContentUnavailableView("No vault selected", systemImage: "lock", description: Text("Create one with New vault."))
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

    private func openShell(_ name: String) {
        let cv = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/cv").path
        let dir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".cv/run")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let script = dir.appendingPathComponent("shell-\(name).command")
        let body = "#!/bin/sh\nclear\nexec '\(cv)' shell '\(name)'\n"
        try? body.write(to: script, atomically: true, encoding: .utf8)
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: script.path)
        NSWorkspace.shared.open(script)
    }

    private func loadAudit() async {
        if let r = await store.run(["op": "audit"]) { audit = r.audit ?? [] }
    }
}

struct NewVaultSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var azure = true
    @State private var kube = true
    var body: some View {
        Form {
            TextField("Name", text: $name)
            Toggle("Azure CLI", isOn: $azure)
            Toggle("Kubernetes contexts", isOn: $kube)
            if kube && !azure {
                Text("AKS clusters sign in through the Azure CLI (kubelogin). Keep Azure CLI on unless your clusters use another login.")
                    .font(.caption).foregroundStyle(.orange)
            }
            if let m = store.message { Text(m).foregroundStyle(.orange) }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                Button("Create") {
                    Task {
                        var p: [String] = []
                        if azure { p.append("azure-cli") }
                        if kube { p.append("kube-context") }
                        if await store.run(["op": "create", "vault": name.lowercased(), "providers": p]) != nil { dismiss() }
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
        GroupBox("Azure CLI") {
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
                    }
                } else if checked || signingIn {
                    if !signingIn {
                        HStack {
                            Image(systemName: "person.crop.circle.badge.questionmark").foregroundStyle(.orange)
                            Text("Not signed in to Azure in this vault.")
                            Spacer()
                            Button("Sign in to Azure") { Task { await signIn() } }.buttonStyle(.borderedProminent)
                        }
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
    @State private var pending: [String] = []
    @State private var kubeconfig = ""
    @State private var loading = false

    var body: some View {
        GroupBox("Kubernetes") {
            VStack(alignment: .leading, spacing: 10) {
                if !(vault.providers ?? []).contains("azure-cli") {
                    HStack(alignment: .top, spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                        VStack(alignment: .leading, spacing: 6) {
                            Text("AKS clusters sign in through the Azure CLI (kubelogin), so this vault needs the Azure CLI too.")
                            Button("Add Azure CLI to this vault") {
                                Task { await store.run(["op": "set-providers", "vault": vault.name, "providers": (vault.providers ?? []) + ["azure-cli"]]) }
                            }
                        }
                    }
                }
                if !vault.open {
                    Text("Unlock the vault to use its clusters. kubectl, k9s and Lens on your Mac go through the vault; the cluster credentials never leave it.")
                        .foregroundStyle(.secondary)
                } else if loading {
                    HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Reading the vault's kubeconfig…").foregroundStyle(.secondary) }
                } else if contexts.isEmpty {
                    Text("No clusters in this vault yet. Open a shell and run, for example:").foregroundStyle(.secondary)
                    Text("az aks list -o table\naz aks get-credentials -g <resource-group> -n <cluster>")
                        .font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                    Button("Check again") { Task { await load() } }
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
                    ForEach(contexts, id: \.self) { c in
                        VStack(alignment: .leading, spacing: 4) {
                            Label("cv/\(vault.name)/\(c)", systemImage: "square.stack.3d.up").font(.system(.body, design: .monospaced))
                            CopyLine(text: "kubectl --kubeconfig \"$HOME/.cv/kube/config\" --context cv/\(vault.name)/\(c) get ns")
                        }
                    }
                    DisclosureGroup("For k9s, Lens or every terminal") {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Add the vault's contexts next to your own, for example in ~/.zshrc:").font(.caption).foregroundStyle(.secondary)
                            CopyLine(text: exportLine)
                        }
                        .padding(.top, 4)
                    }
                    HStack {
                        Spacer()
                        Button("Refresh") { Task { await load() } }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading).padding(6)
        }
        .task(id: vault.open) { if vault.open { await load() } else { contexts = [] } }
    }

    // $HOME, not ~: zsh doesn't expand ~ after the colon in KUBECONFIG.
    private var exportLine: String {
        let p = kubeconfig.isEmpty ? "$HOME/.cv/kube/config" : kubeconfig.replacingOccurrences(of: NSHomeDirectory(), with: "$HOME")
        return "export KUBECONFIG=\"$HOME/.kube/config:\(p)\""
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
