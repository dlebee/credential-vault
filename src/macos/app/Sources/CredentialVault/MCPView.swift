import SwiftUI

// Settings → MCP: off until the user turns it on. While on, an AI app
// (Claude Code, Claude Desktop) added with the one line shown connects with
// no pairing step, named by what it calls itself, and is listed here with
// an on/off switch. It can list vaults and what they sign in as, and lock
// them; unlocking always asks for Touch ID, naming the app and its reason.
// See docs/mcp.md.
struct MCPSection: View {
    @EnvironmentObject var store: Store
    @State private var on = false
    @State private var loaded = false
    @State private var command = ""
    @State private var clients: [PairInfo] = []
    @State private var forgetting: PairInfo?

    var body: some View {
        Section {
            Toggle(isOn: Binding(get: { on }, set: { v in Task { await setOn(v) } })) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Let AI apps use credential-vault")
                    Text("They can see your vaults and what each signs in as, and ask you to unlock one. Every unlock asks for Touch ID, naming the app and its reason.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            .disabled(!loaded)
            if on {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Add it to Claude Code (run once in Terminal):").font(.callout)
                    CopyLine(text: command)
                }
                if clients.isEmpty {
                    Text("No app has connected yet.").font(.caption).foregroundStyle(.secondary)
                }
                ForEach(clients) { c in
                    HStack(alignment: .center) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(c.name).fontWeight(.semibold)
                            Text(lastUsed(c)).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Toggle("", isOn: Binding(get: { !(c.off ?? false) }, set: { v in Task { await setClient(c, v) } }))
                            .labelsHidden().toggleStyle(.switch).help((c.off ?? false) ? "Turned off: refused" : "Allowed")
                        Menu {
                            Button("Forget", role: .destructive) { forgetting = c }
                        } label: { Image(systemName: "ellipsis") }
                            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                    }
                }
            }
        } header: {
            Text("MCP")
        }
        .task { await load() }
        .confirmationDialog("Forget \(forgetting?.name ?? "")?", isPresented: Binding(get: { forgetting != nil }, set: { if !$0 { forgetting = nil } })) {
            Button("Forget", role: .destructive) {
                if let c = forgetting { Task { await store.run(["op": "mcp-revoke", "pair": c.id]); await load() } }
            }
        } message: { Text("Its connection closes now. If it connects again it shows up here again; turn it off instead to keep it out.") }
    }

    private func lastUsed(_ c: PairInfo) -> String {
        let f = RelativeDateTimeFormatter()
        let first = "First seen " + f.localizedString(for: c.pairedAt, relativeTo: Date())
        let off = (c.off ?? false) ? " · turned off" : ""
        guard let u = c.lastUsed, u > .distantPast else { return first + off }
        return first + " · last used " + f.localizedString(for: u, relativeTo: Date()) + off
    }

    private func load() async {
        guard let r = await store.run(["op": "mcp-pairs"]) else { return }
        on = r.mcpOn ?? false
        command = r.command ?? ""
        clients = r.pairs ?? []
        loaded = true
    }

    private func setOn(_ v: Bool) async {
        await store.run(["op": "mcp-enable", "on": v])
        await load()
    }

    private func setClient(_ c: PairInfo, _ v: Bool) async {
        await store.run(["op": "mcp-client", "pair": c.id, "on": v])
        await load()
    }
}

/// Cmd-, and the app menu's Settings…: the Settings row of the main window.
struct OpenSettingsButton: View {
    @EnvironmentObject var store: Store
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        Button("Settings…") {
            store.showSettings = true
            NSApp.activate(ignoringOtherApps: true)
            openWindow(id: "vaults")
        }
        .keyboardShortcut(",", modifiers: .command)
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
                Text("Names only, from the last sign-in check. AI apps (Settings → MCP) can read this to pick the right vault.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func summary(_ f: IdentityFact) -> String {
        ([f.account].compactMap { $0 } + (f.detail ?? [])).joined(separator: " · ")
    }
}
