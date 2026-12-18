import SwiftUI

// The plugins a vault can hold, in the order their tabs appear.
struct Plugin: Identifiable, Hashable {
    let id: String
    let name: String
    let symbol: String
    let blurb: String
}

let plugins: [Plugin] = [
    Plugin(id: "azure-cli", name: "Azure CLI", symbol: "cloud",
           blurb: "Sign in to Azure inside the vault and run az; AKS clusters sign in through it."),
    Plugin(id: "kube-context", name: "Kubernetes", symbol: "square.stack.3d.up",
           blurb: "Use the vault's clusters from kubectl, k9s and Lens; credentials stay inside."),
    Plugin(id: "github-cli", name: "GitHub CLI", symbol: "chevron.left.forwardslash.chevron.right",
           blurb: "Sign in to GitHub inside the vault and run gh; the token never leaves it."),
    Plugin(id: "git", name: "Git", symbol: "key",
           blurb: "SSH keys made inside the vault; your Mac only asks it to sign."),
    Plugin(id: "digitalocean", name: "DigitalOcean", symbol: "drop",
           blurb: "Run doctl with an API token kept in the vault; DOKS clusters sign in through it."),
]

func pluginName(_ id: String) -> String { plugins.first { $0.id == id }?.name ?? id }

// The Vault tab: one sub-tab per installed plugin, then "+" for the catalog.
struct PluginTabs: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    @State private var selected = ""
    @State private var confirmRemove: Plugin?

    private var installed: [Plugin] { plugins.filter { (vault.providers ?? []).contains($0.id) } }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Picker("", selection: $selected) {
                ForEach(installed) { p in Text(p.name).tag(p.id) }
                Image(systemName: "plus").accessibilityLabel("Add a plugin").tag("+")
            }
            .pickerStyle(.segmented).labelsHidden().fixedSize()
            if selected == "+" || installed.isEmpty {
                PluginCatalog(vault: vault) { added in selected = added }
            } else if let p = installed.first(where: { $0.id == selected }) {
                panel(for: p.id)
                HStack {
                    Spacer()
                    Button("Remove \(p.name)…", role: .destructive) { confirmRemove = p }
                }
            }
        }
        .onAppear { pickDefault() }
        .onChange(of: vault.providers ?? []) { _, _ in pickDefault() }
        .confirmationDialog("Remove \(confirmRemove?.name ?? "") from \(vault.name)?",
                            isPresented: Binding(get: { confirmRemove != nil }, set: { if !$0 { confirmRemove = nil } })) {
            if let p = confirmRemove {
                Button("Remove \(p.name)", role: .destructive) { Task { await remove(p) } }
            }
        } message: {
            // TODO: real deletion of the plugin's tool state (its logins and files
            // inside the vault) comes with the install flow (lab e14). For now
            // Remove only takes the plugin and its network rules away.
            Text("Its logins in this vault will be deleted, and its network rules removed. This asks for Touch ID.")
        }
    }

    @ViewBuilder private func panel(for id: String) -> some View {
        switch id {
        case "azure-cli": AzurePanel(vault: vault).id(vault.name + "-az")
        case "kube-context": KubePanel(vault: vault).id(vault.name + "-kube")
        case "github-cli": GitHubPanel(vault: vault).id(vault.name + "-gh")
        case "git": GitPanel(vault: vault).id(vault.name + "-git")
        case "digitalocean": DOPanel(vault: vault).id(vault.name + "-do")
        default: EmptyView()
        }
    }

    private func pickDefault() {
        if selected == "+" { return }
        if !installed.contains(where: { $0.id == selected }) { selected = installed.first?.id ?? "+" }
    }

    private func remove(_ p: Plugin) async {
        let rest = (vault.providers ?? []).filter { $0 != p.id }
        if await store.run(["op": "set-providers", "vault": vault.name, "providers": rest]) != nil {
            selected = installed.first { $0.id != p.id }?.id ?? "+"
        }
    }
}

// The "+" tab: every plugin, like adding a connector. Adding asks for Touch ID.
struct PluginCatalog: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    var onAdded: (String) -> Void
    @State private var rules: [String: [NetRule]] = [:]
    @State private var adding: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if (vault.providers ?? []).isEmpty {
                Text("No plugins yet").font(.title3).bold()
                Text("A vault starts empty and can't reach anything. Add the tools you want to keep in it.")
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
            Text("Adding a plugin asks for Touch ID, since it changes what the vault can reach.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .task {
            if let r = await store.run(["op": "catalog"]) {
                rules = Dictionary(uniqueKeysWithValues: (r.catalog ?? []).map { ($0.id, $0.rules) })
            }
        }
    }

    private func row(_ p: Plugin) -> some View {
        let installed = (vault.providers ?? []).contains(p.id)
        return HStack(alignment: .top, spacing: 12) {
            Image(systemName: p.symbol).font(.title2).frame(width: 32)
                .foregroundStyle(Color.accentColor)
            VStack(alignment: .leading, spacing: 3) {
                Text(p.name).fontWeight(.semibold)
                Text(p.blurb).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Text(hosts(p)).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer()
            if installed {
                Label("Added", systemImage: "checkmark").foregroundStyle(.secondary)
            } else {
                Button(adding == p.id ? "Waiting for Touch ID…" : "Add") { Task { await add(p) } }
                    .disabled(adding != nil)
            }
        }
        .padding(12)
    }

    private func hosts(_ p: Plugin) -> String {
        if p.id == "kube-context" { return "Reaches: each cluster's address, once you allow it with Touch ID" }
        guard let r = rules[p.id] else { return "" }
        if r.isEmpty { return "Reaches: nothing (signing happens through your Mac)" }
        return "Reaches: " + r.map(\.host).joined(separator: ", ")
    }

    private func add(_ p: Plugin) async {
        adding = p.id
        defer { adding = nil }
        if await store.run(["op": "set-providers", "vault": vault.name, "providers": (vault.providers ?? []) + [p.id]]) != nil {
            onAdded(p.id)
        }
    }
}

// Shown in the Azure CLI and DigitalOcean tabs: their clusters go to Kubernetes.
struct AddClustersRow: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    let provider: String
    @State private var picking = false

    var body: some View {
        if (vault.providers ?? []).contains("kube-context") {
            HStack {
                Button("Add clusters to Kubernetes…") { picking = true }.disabled(!vault.open)
                Spacer()
            }
            .sheet(isPresented: $picking) {
                ClusterPicker(vault: vault, provider: provider) {}.environmentObject(store)
            }
        } else {
            HStack {
                Image(systemName: "square.stack.3d.up").foregroundStyle(.secondary)
                Text("Add Kubernetes to use these clusters.")
                Spacer()
                Button("Add Kubernetes") {
                    Task { await store.run(["op": "set-providers", "vault": vault.name, "providers": (vault.providers ?? []) + ["kube-context"]]) }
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
            Group {
                if loading {
                    HStack(spacing: 8) { ProgressView().controlSize(.small); Text("Asking your cloud accounts in the vault…").foregroundStyle(.secondary) }
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if sources.isEmpty {
                    Text("No cloud plugin in this vault lists clusters. Add Azure CLI or DigitalOcean from the + tab.")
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
                    Text(g.name).font(.subheadline).bold().padding(.top, 4)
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
