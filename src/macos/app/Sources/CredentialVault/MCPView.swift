import SwiftUI

// Settings → MCP: off until the user turns it on. Each AI app gets its own
// pairing, by name: Add pairing makes a code and the command (code included)
// that sets the app up. The name is what every unlock prompt quotes; every
// unlock asks for Touch ID. See docs/mcp.md.
struct MCPSection: View {
    @EnvironmentObject var store: Store
    @State private var on = false
    @State private var loaded = false
    @State private var pairs: [PairInfo] = []
    @State private var adding = false
    @State private var unpairing: PairInfo?
    @State private var showing: PairingResult?

    var body: some View {
        Section {
            Toggle(isOn: Binding(get: { on }, set: { v in Task { await setOn(v) } })) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Let AI apps use credential-vault")
                    Text("A paired app can see your vaults and what each signs in as, and ask you to unlock one. Every unlock asks for Touch ID, naming the app and its reason.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }
            .disabled(!loaded)
            if on {
                if pairs.isEmpty {
                    Text("No pairings yet. Add one for each app, such as Claude Code.").font(.caption).foregroundStyle(.secondary)
                }
                ForEach(pairs) { p in
                    HStack(alignment: .center) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(p.name).fontWeight(.semibold)
                            Text(detail(p)).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Toggle("", isOn: Binding(get: { !(p.off ?? false) }, set: { v in Task { await setPair(p, v) } }))
                            .labelsHidden().toggleStyle(.switch).help((p.off ?? false) ? "Off: refused" : "On")
                        Button("Show code") { Task { showing = await store.run(["op": "mcp-pair-show", "pair": p.id])?.pairing } }
                        Menu {
                            Button("Unpair", role: .destructive) { unpairing = p }
                        } label: { Image(systemName: "ellipsis") }
                            .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                    }
                }
                HStack {
                    Spacer()
                    Button("Add pairing…") { adding = true }
                }
            }
        } header: {
            Text("MCP")
        }
        .task { await load() }
        .sheet(isPresented: $adding, onDismiss: { Task { await load() } }) { AddPairingSheet().environmentObject(store) }
        .sheet(item: $showing) { r in
            VStack(alignment: .leading, spacing: 14) {
                Text(r.pair.name).font(.title2).bold()
                PairingDetails(result: r)
                HStack { Spacer(); Button("Done") { showing = nil }.keyboardShortcut(.defaultAction) }
            }
            .padding(20).frame(width: 620)
        }
        .confirmationDialog("Unpair \(unpairing?.name ?? "")?", isPresented: Binding(get: { unpairing != nil }, set: { if !$0 { unpairing = nil } })) {
            Button("Unpair", role: .destructive) {
                if let p = unpairing { Task { await store.run(["op": "mcp-revoke", "pair": p.id]); await load() } }
            }
        } message: { Text("Its code stops working at once. To use it again, add a new pairing.") }
    }

    private func detail(_ p: PairInfo) -> String {
        let f = RelativeDateTimeFormatter()
        var parts = ["Paired " + f.localizedString(for: p.pairedAt, relativeTo: Date())]
        if let u = p.lastUsed, u > .distantPast { parts.append("last used " + f.localizedString(for: u, relativeTo: Date())) } else { parts.append("not used yet") }
        parts.append("code \(p.fingerprint)")
        if p.off ?? false { parts.append("off") }
        return parts.joined(separator: " · ")
    }

    private func load() async {
        guard let r = await store.run(["op": "mcp-pairs"]) else { return }
        on = r.mcpOn ?? false
        pairs = r.pairs ?? []
        loaded = true
    }

    private func setOn(_ v: Bool) async {
        await store.run(["op": "mcp-enable", "on": v])
        await load()
    }

    private func setPair(_ p: PairInfo, _ v: Bool) async {
        await store.run(["op": "mcp-client", "pair": p.id, "on": v])
        await load()
    }
}

/// Add pairing: a name, then the code and the command.
struct AddPairingSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    @State private var name = "Claude Code"
    @State private var busy = false
    @State private var result: PairingResult?

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            if let r = result {
                Text("\(r.pair.name) is paired").font(.title2).bold()
                PairingDetails(result: r)
                HStack { Spacer(); Button("Done") { dismiss() }.keyboardShortcut(.defaultAction) }
            } else {
                Text("Add pairing").font(.title2).bold()
                Text("Name the app. Its unlock prompts will read “… because \(name.isEmpty ? "Claude Code" : name) asked: …”.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                TextField("Name", text: $name).textFieldStyle(.roundedBorder)
                    .onSubmit { Task { await add() } }
                HStack(spacing: 8) {
                    ForEach(["Claude Code", "Claude", "Cursor"], id: \.self) { n in
                        Button(n) { name = n }.buttonStyle(.link)
                    }
                }
                if let m = store.message { Text(m).font(.caption).foregroundStyle(.orange) }
                HStack {
                    Spacer()
                    Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                    Button("Add") { Task { await add() } }
                        .buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                        .disabled(busy || name.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
        }
        .padding(20)
        .frame(width: 620)
    }

    private func add() async {
        busy = true
        result = await store.run(["op": "mcp-pair-begin", "client": name])?.pairing
        busy = false
    }
}

/// The code and the commands for one pairing. The code is hidden until
/// Reveal; Copy works either way.
struct PairingDetails: View {
    let result: PairingResult
    @State private var reveal = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Code").font(.headline)
                Spacer()
                Button(reveal ? "Hide" : "Reveal") { reveal.toggle() }
            }
            HStack {
                Text(reveal ? result.code : String(repeating: "•", count: 28))
                    .font(.system(.callout, design: .monospaced)).textSelection(.enabled).lineLimit(1).truncationMode(.middle)
                Spacer()
                copy(result.code)
            }
            Text("Claude Code: run once in Terminal").font(.headline)
            HStack(alignment: .top) {
                Text(reveal ? result.command : result.command.replacingOccurrences(of: result.code, with: "cvp_••••"))
                    .font(.system(.caption, design: .monospaced)).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                Spacer()
                copy(result.command)
            }
            DisclosureGroup("Claude Desktop") {
                HStack(alignment: .top) {
                    Text(reveal ? result.desktop : result.desktop.replacingOccurrences(of: result.code, with: "cvp_••••"))
                        .font(.system(.caption, design: .monospaced)).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    copy(result.desktop)
                }
                Text("Settings → Developer → Edit Config, merge it into claude_desktop_config.json, then restart Claude.")
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }

    private func copy(_ text: String) -> some View {
        Button("Copy") {
            NSPasteboard.general.clearContents()
            NSPasteboard.general.setString(text, forType: .string)
        }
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
