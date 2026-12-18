import SwiftUI

// The plugins a vault can hold, in the order their tabs appear.
struct Plugin: Identifiable, Hashable {
    let id: String
    let name: String
    let symbol: String
    let blurb: String
}

let plugins: [Plugin] = [
    Plugin(id: "shell", name: "Shell", symbol: "terminal",
           blurb: "A bash shell inside the vault with ps, which, tar, less, vi and jq. Without it the vault has no shell."),
    Plugin(id: "azure-cli", name: "Azure CLI", symbol: "cloud",
           blurb: "Sign in to Azure inside the vault and run az; AKS clusters sign in through it."),
    Plugin(id: "kube-context", name: "Kubernetes", symbol: "square.stack.3d.up",
           blurb: "Use the vault's clusters from kubectl, k9s and Lens; credentials stay inside."),
    Plugin(id: "github-cli", name: "GitHub CLI", symbol: "chevron.left.forwardslash.chevron.right",
           blurb: "Sign in to GitHub inside the vault and run gh; the token never leaves it."),
    Plugin(id: "git", name: "Git", symbol: "key",
           blurb: "SSH keys made inside the vault, and/or git over HTTPS with a token only the vault holds."),
    Plugin(id: "digitalocean", name: "DigitalOcean", symbol: "drop",
           blurb: "Run doctl with an API token kept in the vault; DOKS clusters sign in through it."),
    Plugin(id: "linode", name: "Linode", symbol: "server.rack",
           blurb: "Run linode-cli with a personal access token kept in the vault; LKE clusters sign in through it."),
]

func pluginName(_ id: String) -> String { plugins.first { $0.id == id }?.name ?? id }

// The Vault tab: one sub-tab per installed plugin, then "+" for the catalog.
struct PluginTabs: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    @State private var selected = ""
    @State private var confirmRemove: Plugin?
    @State private var states: [String: PluginState] = [:]
    @State private var busy: String?

    private var installed: [Plugin] { plugins.filter { (vault.providers ?? []).contains($0.id) } }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Picker("", selection: $selected) {
                ForEach(installed) { p in Text(p.name).tag(p.id) }
                Image(systemName: "plus").accessibilityLabel("Add a plugin").tag("+")
            }
            .pickerStyle(.segmented).labelsHidden().fixedSize()
            if selected == "+" || installed.isEmpty {
                PluginCatalog(vault: vault) { added in selected = added; Task { await loadStates() } }
            } else if let p = installed.first(where: { $0.id == selected }) {
                if let st = states[p.id], st.reinstall == true {
                    reinstallBanner(p, st)
                } else {
                    if let st = states[p.id], st.update == true { updateBanner(p, st) }
                    panel(for: p.id)
                }
                HStack {
                    Spacer()
                    Button("Remove \(p.name)…", role: .destructive) { confirmRemove = p }
                }
            }
        }
        .onAppear { pickDefault() }
        .onChange(of: vault.providers ?? []) { _, _ in pickDefault() }
        .task(id: "\(vault.open)-\((vault.providers ?? []).joined(separator: ","))") {
            if vault.open { await loadStates() } else { states = [:] }
        }
        .confirmationDialog("Remove \(confirmRemove?.name ?? "") from \(vault.name)?",
                            isPresented: Binding(get: { confirmRemove != nil }, set: { if !$0 { confirmRemove = nil } })) {
            if let p = confirmRemove {
                if p.id == "kube-context" {
                    Button("Remove Kubernetes and delete its kubeconfig", role: .destructive) { Task { await remove(p, confirm: true) } }
                    Button("Remove Kubernetes, keep the kubeconfig") { Task { await remove(p, confirm: false) } }
                } else {
                    Button("Remove \(p.name)", role: .destructive) { Task { await remove(p, confirm: false) } }
                }
            }
        } message: {
            Text(removeMessage(confirmRemove))
        }
    }

    private func removeMessage(_ p: Plugin?) -> String {
        guard let p else { return "" }
        switch p.id {
        case "kube-context":
            return "kubectl is deleted from the vault and its network rules removed. Deleting the kubeconfig (~/.kube in the vault) also deletes every cluster's credentials and their approved addresses. This asks for Touch ID."
        case "git":
            return "Git's network rules and routing are removed. SSH keys stay in the vault. This asks for Touch ID."
        case "shell":
            return "bash and its tools are removed from the vault, with git in the Shell if you added it, and so are the runtimes no other plugin needs. Your files in the vault stay. This asks for Touch ID."
        default:
            return "Its tools and its sign-in inside the vault are deleted, and its network rules removed. You'd sign in again after adding it back. This asks for Touch ID."
        }
    }

    private func reinstallBanner(_ p: Plugin, _ st: PluginState) -> some View {
        GroupBox {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: "arrow.down.circle").font(.title2).foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 6) {
                    Text("Reinstall needed").font(.headline)
                    Text("\(p.name)'s tools aren't on this vault's disk: vaults no longer come with a system image, so each plugin brings what it needs. Your sign-in and files in the vault are kept. Reinstalling downloads \(p.name) \(st.pinned ?? "")\(runtimesNote(st.runtimes)) (\(megabytes(st.size))) on your Mac, checks it, and copies it into the vault.")
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    Button(busy == p.id ? "Installing…" : "Reinstall \(p.name)") { Task { await update(p) } }
                        .buttonStyle(.borderedProminent).disabled(busy != nil)
                }
                Spacer()
            }
            .padding(6)
        }
    }

    private func updateBanner(_ p: Plugin, _ st: PluginState) -> some View {
        HStack {
            Image(systemName: "arrow.up.circle").foregroundStyle(Color.accentColor)
            Text("\(p.name) \(st.installed ?? "") is installed; this app pins \(st.pinned ?? "").").font(.callout)
            Spacer()
            Button(busy == p.id ? "Updating…" : "Update") { Task { await update(p) } }.disabled(busy != nil)
        }
    }

    @ViewBuilder private func panel(for id: String) -> some View {
        switch id {
        case "shell": ShellPluginPanel(vault: vault, states: states, reload: { await loadStates() }).id(vault.name + "-shell")
        case "azure-cli": AzurePanel(vault: vault).id(vault.name + "-az")
        case "kube-context": KubePanel(vault: vault).id(vault.name + "-kube")
        case "github-cli": GitHubPanel(vault: vault).id(vault.name + "-gh")
        case "git": GitPanel(vault: vault).id(vault.name + "-git")
        case "digitalocean": DOPanel(vault: vault).id(vault.name + "-do")
        case "linode": LinodePanel(vault: vault).id(vault.name + "-linode")
        default: EmptyView()
        }
    }

    private func pickDefault() {
        if selected == "+" { return }
        if !installed.contains(where: { $0.id == selected }) { selected = installed.first?.id ?? "+" }
    }

    private func loadStates() async {
        guard vault.open else { return }
        if let r = await store.run(["op": "plugins", "vault": vault.name]) {
            states = Dictionary(uniqueKeysWithValues: (r.plugins ?? []).map { ($0.id, $0) })
        }
    }

    private func update(_ p: Plugin) async {
        busy = p.id
        defer { busy = nil }
        _ = await store.run(["op": "plugin-update", "vault": vault.name, "provider": p.id])
        await loadStates()
    }

    private func remove(_ p: Plugin, confirm: Bool) async {
        if await store.run(["op": "plugin-remove", "vault": vault.name, "provider": p.id, "confirm": confirm]) != nil {
            selected = installed.first { $0.id != p.id }?.id ?? "+"
        }
    }
}

// The "+" tab: every plugin, like adding a connector. Adding asks for Touch
// ID once: the engine downloads the plugin's pinned tools on the Mac, checks
// them, installs them in the vault, then turns on its network rules.
struct PluginCatalog: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    var onAdded: (String) -> Void
    @State private var info: [String: PluginInfo] = [:]
    @State private var adding: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if (vault.providers ?? []).isEmpty {
                Text("No plugins yet").font(.title3).bold()
                Text("A vault starts empty: no tools, and it can't reach anything. Add the tools you want to keep in it.")
                    .foregroundStyle(.secondary)
            } else {
                Text("Add a plugin").font(.title3).bold()
            }
            VStack(spacing: 0) {
                ForEach(plugins) { p in
                    row(p)
                    if p.id != plugins.last?.id { Divider() }
                }
            }
            .background(.background.secondary, in: RoundedRectangle(cornerRadius: 10))
            Text("Adding a plugin asks for Touch ID once. Your Mac downloads its tools and the runtimes they need, checks them against the versions pinned in this app, and copies them into the vault; the vault itself never downloads anything.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .task {
            if let r = await store.run(["op": "catalog"]) {
                info = Dictionary(uniqueKeysWithValues: (r.catalog ?? []).map { ($0.id, $0) })
            }
        }
    }

    private func row(_ p: Plugin) -> some View {
        let installed = (vault.providers ?? []).contains(p.id)
        let hasTools = info[p.id]?.version != nil
        return HStack(alignment: .top, spacing: 12) {
            Image(systemName: p.symbol).font(.title2).frame(width: 32)
                .foregroundStyle(Color.accentColor)
            VStack(alignment: .leading, spacing: 3) {
                Text(p.name).fontWeight(.semibold)
                Text(p.blurb).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if let i = info[p.id], let v = i.version {
                    let tools = (i.tools ?? []).isEmpty ? "" : (i.tools ?? []).joined(separator: ", ") + " "
                    Text("Installs: \(tools)\(v) (\(megabytes(i.size)) download)")
                        .font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                    if let r = i.runtimes, !r.isEmpty {
                        Text("Brings runtimes: \(r.joined(separator: ", ")) (shared; removed when no plugin needs them)")
                            .font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                    }
                }
                Text(hosts(p)).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            if installed {
                Label("Added", systemImage: "checkmark").foregroundStyle(.secondary)
            } else if hasTools && !vault.open {
                Text("Unlock to add").font(.caption).foregroundStyle(.secondary)
            } else {
                Button(adding == p.id ? "Installing…" : "Add") { Task { await add(p) } }
                    .disabled(adding != nil)
            }
        }
        .padding(12)
    }

    private func hosts(_ p: Plugin) -> String {
        if p.id == "kube-context" { return "Reaches: each cluster's address, once you allow it with Touch ID" }
        if p.id == "git" { return "Installs nothing in the vault. Reaches: nothing for SSH (signing happens through your Mac); each HTTPS git host you add" }
        guard let r = info[p.id]?.rules else { return "" }
        if r.isEmpty { return "Reaches: nothing" }
        return "Reaches: " + r.map(\.host).joined(separator: ", ")
    }

    private func add(_ p: Plugin) async {
        adding = p.id
        defer { adding = nil }
        if await store.run(["op": "plugin-add", "vault": vault.name, "provider": p.id]) != nil {
            onAdded(p.id)
        }
    }
}

// Shown in the Azure CLI, DigitalOcean and Linode tabs: their clusters go to Kubernetes.
struct AddClustersRow: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    let provider: String
    @State private var picking = false
    @State private var openAfterAdd = false

    var body: some View {
        if (vault.providers ?? []).contains("kube-context") {
            HStack {
                Button("Add clusters to Kubernetes…") { picking = true }.disabled(!vault.open)
                Spacer()
            }
            .task { if openAfterAdd { openAfterAdd = false; picking = true } }
            .sheet(isPresented: $picking) {
                ClusterPicker(vault: vault, provider: provider) {}.environmentObject(store)
            }
        } else {
            HStack {
                Image(systemName: "square.stack.3d.up").foregroundStyle(.secondary)
                Text("Add Kubernetes to use these clusters.")
                Spacer()
                Button("Add Kubernetes and pick clusters…") {
                    Task {
                        if await store.run(["op": "plugin-add", "vault": vault.name, "provider": "kube-context"]) != nil {
                            openAfterAdd = true
                            await store.refresh()
                        }
                    }
                }
            }
        }
    }
}

// Lists clusters from every signed-in cloud plugin in the vault (or one,
// with provider), and adds the picked ones with one Touch ID for their addresses.
struct ClusterPicker: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    let vault: VaultInfo
    var provider: String?
    var onDone: () -> Void
    @State private var sources: [ClusterSource] = []
    @State private var loading = true
    @State private var search = ""
    @State private var picked: Set<String> = []
    @State private var busy = false
    @State private var failed: [String] = []

    private var all: [ClusterInfo] {
        sources.flatMap { ($0.groups ?? []).flatMap { $0.clusters ?? [] } }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(provider.map { "Add \(pluginName($0)) clusters to Kubernetes" } ?? "Add clusters").font(.title2).bold()
            Text("Picked clusters are added to the vault's kubeconfig, inside the vault. Their addresses are then allowed with one Touch ID.")
                .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            TextField("Search clusters, subscriptions, regions", text: $search).textFieldStyle(.roundedBorder)
            if !loading && !shownAll.isEmpty {
                Toggle(isOn: allBinding(shownAll)) {
                    Text(search.isEmpty ? "Select all (\(shownAll.count))" : "Select all matching (\(shownAll.count))")
                }
                .toggleStyle(.checkbox)
            }
            Group {
                if loading {
                    HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Asking your cloud accounts in the vault…").foregroundStyle(.secondary) }
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if sources.isEmpty {
                    Text("No cloud plugin in this vault lists clusters. Add Azure CLI, DigitalOcean or Linode from the + tab.")
                        .foregroundStyle(.secondary).frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    List {
                        ForEach(sources, id: \.provider) { src in
                            Section(pluginName(src.provider)) { sourceRows(src) }
                        }
                    }
                    .listStyle(.inset)
                }
            }
            .frame(minHeight: 280)
            ForEach(failed, id: \.self) { f in Text(f).font(.caption).foregroundStyle(.orange) }
            if let m = store.message { Text(m).font(.caption).foregroundStyle(.orange) }
            HStack {
                Button("Refresh") { Task { await load() } }.disabled(loading || busy)
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button(busy ? "Adding…" : "Add \(picked.count) cluster\(picked.count == 1 ? "" : "s")") { Task { await add() } }
                    .buttonStyle(.borderedProminent).disabled(picked.isEmpty || busy)
            }
        }
        .padding(20).frame(width: 600, height: 560)
        .task { await load() }
    }

    @ViewBuilder private func sourceRows(_ src: ClusterSource) -> some View {
        if src.notSignedIn == true {
            Label("Not signed in. Sign in from the \(pluginName(src.provider)) tab first.", systemImage: "person.crop.circle.badge.questionmark")
                .foregroundStyle(.orange)
        } else if let e = src.error {
            Label(e, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
        } else if (src.groups ?? []).isEmpty {
            Text("No subscriptions.").foregroundStyle(.secondary)
        } else {
            ForEach(src.groups ?? [], id: \.self) { g in
                let shown = (g.clusters ?? []).filter(matches)
                if src.provider == "azure-cli" {
                    HStack {
                        Text(g.name).font(.subheadline).bold()
                        Spacer()
                        if !shown.isEmpty {
                            Toggle(isOn: allBinding(shown)) { Text("Select all (\(shown.count))").font(.caption) }
                                .toggleStyle(.checkbox)
                        }
                    }
                    .padding(.top, 4)
                }
                if let e = g.error {
                    Label("Couldn't list this subscription: \(e)", systemImage: "exclamationmark.triangle")
                        .font(.caption).foregroundStyle(.orange)
                } else if shown.isEmpty {
                    Text(search.isEmpty ? "No clusters." : "No match.").font(.caption).foregroundStyle(.secondary)
                }
                ForEach(shown, id: \.key) { c in
                    Toggle(isOn: Binding(get: { picked.contains(c.key) },
                                         set: { on in if on { picked.insert(c.key) } else { picked.remove(c.key) } })) {
                        HStack {
                            Text(c.name).font(.system(.body, design: .monospaced))
                            Spacer()
                            Text([c.resourceGroup, c.location, c.version.map { "v" + $0 }].compactMap { $0 }.joined(separator: " · "))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .toggleStyle(.checkbox)
                }
            }
        }
    }

    /// Every cluster the search currently shows, across all sources and subscriptions.
    private var shownAll: [ClusterInfo] {
        sources.filter { $0.notSignedIn != true && $0.error == nil }
            .flatMap { ($0.groups ?? []).filter { $0.error == nil }.flatMap { $0.clusters ?? [] } }
            .filter(matches)
    }

    /// A checkbox that is on when all of these clusters are picked; turning it on picks them all, off unpicks them.
    private func allBinding(_ cs: [ClusterInfo]) -> Binding<Bool> {
        Binding(get: { !cs.isEmpty && cs.allSatisfy { picked.contains($0.key) } },
                set: { on in for c in cs { if on { picked.insert(c.key) } else { picked.remove(c.key) } } })
    }

    private func matches(_ c: ClusterInfo) -> Bool {
        let q = search.trimmingCharacters(in: .whitespaces).lowercased()
        if q.isEmpty { return true }
        let groupName = sources.flatMap { $0.groups ?? [] }.first { ($0.clusters ?? []).contains(c) }?.name ?? ""
        return [c.name, c.resourceGroup ?? "", c.location ?? "", groupName, c.subscription ?? ""]
            .contains { $0.lowercased().contains(q) }
    }

    private func load() async {
        loading = true
        defer { loading = false }
        var req: [String: Any] = ["op": "cluster-sources", "vault": vault.name]
        if let provider { req["provider"] = provider }
        if let r = await store.run(req) { sources = r.sources ?? [] }
    }

    private func add() async {
        busy = true
        defer { busy = false }
        let picks = all.filter { picked.contains($0.key) }.map(\.asRequest)
        guard let r = await store.run(["op": "cluster-add", "vault": vault.name, "clusters": picks]) else { return }
        failed = r.failed ?? []
        let pending = r.pending ?? []
        if !pending.isEmpty {
            // One Touch ID for every new cluster address. If it's cancelled,
            // the Kubernetes tab still offers "Allow with Touch ID".
            if await store.run(["op": "approve-hosts", "vault": vault.name, "hosts": pending]) == nil { return }
        }
        onDone()
        if failed.isEmpty { dismiss() }
    }
}

func runtimesNote(_ r: [String]?) -> String {
    guard let r, !r.isEmpty else { return "" }
    return " with runtime\(r.count == 1 ? "" : "s") " + r.joined(separator: ", ")
}

// The Shell plugin's tab: what it holds, and optional extras.
struct ShellPluginPanel: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    let states: [String: PluginState]
    let reload: () async -> Void
    @State private var busy: String?
    @State private var runtimes: [RuntimeState] = []

    private struct Extra: Identifiable {
        let id: String
        let name: String
        let blurb: String
    }
    // git in the shell comes with the Git plugin; no extras to pick today.
    private let extras: [Extra] = []

    var body: some View {
        Group {
            VStack(alignment: .leading, spacing: 10) {
                Text("bash with coreutils, ps, which, tar, less, vi and jq, in the vault. Open it from the Shell tab above; each shell asks for Touch ID and every command is logged.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Text((vault.providers ?? []).contains("git") ? "git is in the shell: it comes with the Git plugin." : "Add the Git plugin to get git in the shell too.")
                    .font(.caption).foregroundStyle(.secondary)
                if !extras.isEmpty { Divider(); Text("Extras").font(.headline) }
                ForEach(extras) { x in
                    let added = (vault.providers ?? []).contains(x.id)
                    HStack(alignment: .top) {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(x.name).fontWeight(.semibold)
                            Text(x.blurb).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                            if added, let st = states[x.id], st.reinstall == true {
                                Text("Reinstall needed").font(.caption).foregroundStyle(.orange)
                            }
                        }
                        Spacer()
                        if !vault.open {
                            Text("Unlock to change").font(.caption).foregroundStyle(.secondary)
                        } else if added {
                            if states[x.id]?.reinstall == true {
                                Button(busy == x.id ? "Installing…" : "Reinstall") { Task { await run("plugin-update", x.id) } }.disabled(busy != nil)
                            }
                            Button(busy == x.id ? "Removing…" : "Remove", role: .destructive) { Task { await run("plugin-remove", x.id) } }.disabled(busy != nil)
                        } else {
                            Button(busy == x.id ? "Installing…" : "Install") { Task { await run("plugin-add", x.id) } }.disabled(busy != nil)
                        }
                    }
                }
                if !runtimes.isEmpty {
                    Divider()
                    Text("Runtimes in this vault").font(.headline)
                    ForEach(runtimes, id: \.self) { r in
                        HStack {
                            Text("\(r.name) \(r.installed)").font(.system(.callout, design: .monospaced))
                            Spacer()
                            Text("used by " + (r.usedBy ?? []).map { $0.replacingOccurrences(of: "plugin ", with: "").replacingOccurrences(of: "runtime ", with: "") }.joined(separator: ", "))
                                .font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Text("Shared by the plugins that need them, and removed with the last one.").font(.caption).foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading).padding(6)
        }
        .task(id: "\(vault.open)-\((vault.providers ?? []).joined(separator: ","))") { await loadRuntimes() }
    }

    private func loadRuntimes() async {
        guard vault.open, let r = await store.run(["op": "plugins", "vault": vault.name]) else { runtimes = []; return }
        runtimes = r.runtimes ?? []
    }

    private func run(_ op: String, _ id: String) async {
        busy = id
        defer { busy = nil }
        _ = await store.run(["op": op, "vault": vault.name, "provider": id])
        await reload()
        await loadRuntimes()
    }
}
