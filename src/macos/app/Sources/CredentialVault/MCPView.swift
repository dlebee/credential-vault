import SwiftUI

// Settings → MCP: off until the user turns it on. Each AI app gets its own
// pairing, by name: Add pairing makes a code, shown as the Claude Code
// command and as a URL plus an Authorization: Bearer header. The name is what every unlock prompt quotes; every
// unlock asks for Touch ID. See docs/mcp.md.
struct MCPSection: View {
    @EnvironmentObject var store: Store
    @State private var on = false
    @State private var loaded = false
    @State private var pairs: [PairInfo] = []
    @State private var adding = false
    @State private var unpairing: PairInfo?
    @State private var showing: PairingResult?
    @State private var desktop: DesktopExt?
    @State private var desktopNote: String?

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
                if let d = desktop, d.installed {
                    HStack(alignment: .firstTextBaseline) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Claude Desktop extension")
                            Text(desktopLine(d)).font(.caption).foregroundStyle(d.version == d.current ? Color.secondary : Color.orange)
                        }
                        Spacer()
                        if d.version != d.current, let id = d.pair ?? pairs.first?.id {
                            Button(isOlder(d.version ?? "", than: d.current) ? "Update" : "Downgrade") {
                                Task { desktopNote = await installInClaudeDesktop(store: store, pair: id) }
                            }
                        }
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
        desktop = r.desktop
        loaded = true
    }

    private func desktopLine(_ d: DesktopExt) -> String {
        let who = pairs.first(where: { $0.id == d.pair }).map { " · pairing \($0.name)" } ?? (d.pair == nil ? " · its pairing is gone: reinstall" : "")
        if let note = desktopNote { return note }
        if d.version == d.current { return "v\(d.current), up to date" + who }
        return "v\(d.version ?? "?") installed, the app is v\(d.current)" + who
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

/// One pairing's setup: the Claude Code command, or the URL and header for
/// any app that takes them. The code is hidden until Reveal; Copy works
/// either way.
struct PairingDetails: View {
    @EnvironmentObject var store: Store
    let result: PairingResult
    @State private var reveal = false
    @State private var desktopNote: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Claude Desktop").font(.headline)
                    Text(desktopNote ?? "Installs credential-vault as a Claude Desktop extension. Claude asks you to confirm.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Spacer()
                Button("Add to Claude Desktop") { Task { desktopNote = await installInClaudeDesktop(store: store, pair: result.pair.id) } }
                    .buttonStyle(.borderedProminent)
            }
            Divider()
            HStack {
                Text("Claude Code: run once in Terminal").font(.headline)
                Spacer()
                Button(reveal ? "Hide code" : "Reveal code") { reveal.toggle() }
            }
            row(result.command, mono: .caption)
            Text("Other apps").font(.headline)
            HStack(alignment: .firstTextBaseline) {
                Text("URL").foregroundStyle(.secondary).frame(width: 56, alignment: .leading)
                row(result.url, mono: .callout, hide: false)
            }
            HStack(alignment: .firstTextBaseline) {
                Text("Header").foregroundStyle(.secondary).frame(width: 56, alignment: .leading)
                row(result.header, mono: .callout)
            }
            Text("Works only on this Mac, while MCP is on. Every unlock still asks for Touch ID.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private func row(_ text: String, mono: Font.TextStyle, hide: Bool = true) -> some View {
        HStack(alignment: .top) {
            Text(hide && !reveal ? text.replacingOccurrences(of: result.code, with: "cvp_••••••••") : text)
                .font(.system(mono, design: .monospaced)).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            Spacer()
            Button("Copy") {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(text, forType: .string)
            }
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

/// Builds the pairing's Claude Desktop extension (stamped with the app's
/// version) and opens it in Claude, which asks to install or replace it.
/// Returns a line for the UI.
@MainActor
func installInClaudeDesktop(store: Store, pair: String) async -> String {
    guard let path = await store.run(["op": "mcp-desktop", "pair": pair])?.line else { return store.message ?? "Couldn't build the extension." }
    let file = URL(fileURLWithPath: path)
    let ws = NSWorkspace.shared
    guard let claude = ws.urlForApplication(withBundleIdentifier: "com.anthropic.claudefordesktop") else {
        ws.activateFileViewerSelecting([file])
        return "Claude Desktop isn't installed. The extension is at \(path)."
    }
    let cfg = NSWorkspace.OpenConfiguration()
    cfg.activates = true
    do {
        try await ws.open([file], withApplicationAt: claude, configuration: cfg)
        return "Opened in Claude: confirm the install there."
    } catch {
        return "Couldn't open it in Claude: \(error.localizedDescription)"
    }
}

/// Plain dotted-number comparison ("0.3.0" < "0.10.0").
func isOlder(_ a: String, than b: String) -> Bool {
    let x = a.split(separator: ".").map { Int($0) ?? 0 }, y = b.split(separator: ".").map { Int($0) ?? 0 }
    for i in 0..<max(x.count, y.count) {
        let p = i < x.count ? x[i] : 0, q = i < y.count ? y[i] : 0
        if p != q { return p < q }
    }
    return false
}
