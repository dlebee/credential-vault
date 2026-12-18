import SwiftUI

// Settings → Paired apps: MCP clients (Claude Code, Claude Desktop) that may
// see the vaults and ask to unlock them. Pairing needs Touch ID; the engine
// writes the token to a file the client's launcher reads, so the token
// never goes through a model's transcript. See docs/mcp.md.
struct PairedAppsSection: View {
    @EnvironmentObject var store: Store
    @State private var pairs: [PairInfo] = []
    @State private var showPair = false
    @State private var revoking: PairInfo?

    var body: some View {
        Section {
            if pairs.isEmpty {
                Text("No paired apps. Pair one to let an AI app like Claude see your vaults and ask you to unlock them, always with Touch ID.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            ForEach(pairs) { p in
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(p.name).fontWeight(.semibold)
                        Text(lastUsed(p)).font(.caption).foregroundStyle(.secondary)
                        if let ci = p.lastClientInfo, !ci.isEmpty {
                            Text("Calls itself “\(ci)” · key \(p.fingerprint)").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    Button("Revoke", role: .destructive) { revoking = p }
                }
            }
            HStack {
                Spacer()
                Button("Pair an app…") { showPair = true }
            }
        } header: {
            Text("Paired apps")
        } footer: {
            Text("A paired app can list vaults and what they sign in as, and lock them. Unlocking always asks you with Touch ID, naming the app and its reason.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .task { await load() }
        .sheet(isPresented: $showPair, onDismiss: { Task { await load() } }) { PairSheet().environmentObject(store) }
        .confirmationDialog("Revoke \(revoking?.name ?? "")?", isPresented: Binding(get: { revoking != nil }, set: { if !$0 { revoking = nil } })) {
            Button("Revoke", role: .destructive) {
                if let p = revoking { Task { await store.run(["op": "mcp-revoke", "pair": p.id]); await load() } }
            }
        } message: { Text("It stops working at once, and its token file is deleted.") }
    }

    private func lastUsed(_ p: PairInfo) -> String {
        let f = RelativeDateTimeFormatter()
        let paired = "Paired " + f.localizedString(for: p.pairedAt, relativeTo: Date())
        guard let u = p.lastUsed, u > .distantPast else { return paired + " · never used" }
        return paired + " · last used " + f.localizedString(for: u, relativeTo: Date())
    }

    private func load() async {
        pairs = await store.run(["op": "mcp-pairs"])?.pairs ?? []
    }
}

struct PairSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    @State private var name = "Claude Code"
    @State private var busy = false
    @State private var result: PairingResult?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let r = result {
                Text("\(r.pair.name) is paired").font(.title2).bold()
                Text("The token is in \(r.tokenFile), readable only by you. Nothing below contains it.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                Text("Claude Code: run this in Terminal").font(.headline)
                CopyLine(text: r.command)
                Text("Claude Desktop: add this to claude_desktop_config.json (Settings → Developer → Edit Config), then restart Claude").font(.headline)
                    .fixedSize(horizontal: false, vertical: true)
                CopyLine(text: r.desktop)
                HStack { Spacer(); Button("Done") { dismiss() }.keyboardShortcut(.defaultAction) }
            } else {
                Text("Pair an app").font(.title2).bold()
                Text("The name you type is shown in every Touch ID prompt it causes: “… because \(name.isEmpty ? "Claude" : name) asked: …”.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                TextField("Name", text: $name).textFieldStyle(.roundedBorder)
                HStack(spacing: 8) {
                    ForEach(["Claude Code", "Claude"], id: \.self) { n in
                        Button(n) { name = n }.buttonStyle(.link)
                    }
                }
                if let m = store.message { Text(m).font(.caption).foregroundStyle(.orange) }
                HStack {
                    Spacer()
                    Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                    Button(busy ? "Waiting for Touch ID…" : "Pair with Touch ID") {
                        Task {
                            busy = true
                            result = await store.run(["op": "mcp-pair-begin", "client": name])?.pairing
                            busy = false
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(busy || name.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
        .padding(20)
        .frame(width: 560)
    }
}

/// Shown while a paired app's Touch ID prompt is up. macOS's own dialog has
/// to start with "credential-vault is trying to…"; this line, drawn by the
/// app, can say it the user's way.
struct AskingBanner: View {
    @EnvironmentObject var store: Store
    var body: some View {
        if let a = store.asking {
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: "touchid").foregroundStyle(.blue)
                VStack(alignment: .leading, spacing: 2) {
                    Text(a.line).fontWeight(.semibold)
                    if !a.reason.isEmpty { Text("“\(a.reason)”").font(.caption).foregroundStyle(.secondary) }
                    Text("Touch ID to allow it, or Cancel.").font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(.horizontal, 16).padding(.vertical, 8)
            .background(Color.blue.opacity(0.10))
        }
    }
}

/// The Vault tab's "Signs in as": the identity card, shown locked or open.
struct SignsInAs: View {
    let vault: VaultInfo
    var body: some View {
        if let facts = vault.identity, !facts.isEmpty {
            VStack(alignment: .leading, spacing: 6) {
                Text("Signs in as").font(.headline)
                ForEach(facts, id: \.self) { f in
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Text(pluginName(f.plugin)).foregroundStyle(.secondary).frame(width: 110, alignment: .leading)
                        Text(summary(f)).textSelection(.enabled).lineLimit(2)
                        Spacer()
                        Text(RelativeDateTimeFormatter().localizedString(for: f.lastSeen, relativeTo: Date()))
                            .font(.caption).foregroundStyle(.secondary)
                    }
                    .font(.callout)
                }
                Text("Names only, from the last sign-in check. Paired apps can read this to pick the right vault.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func summary(_ f: IdentityFact) -> String {
        ([f.account].compactMap { $0 } + (f.detail ?? [])).joined(separator: " · ")
    }
}
