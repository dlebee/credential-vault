import SwiftUI

struct MenuView: View {
    @EnvironmentObject var store: Store
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("credential-vault").font(.headline)
                Spacer()
                let open = store.vaults.filter { $0.open }.count
                Text("\(open) open · \(store.vaults.count - open) locked").font(.caption).foregroundStyle(.secondary)
            }
            .padding(.horizontal, 14).padding(.vertical, 10)
            Divider()
            AskingBanner()
            if !store.initialized {
                Button("Set up credential-vault…") { show("onboarding") }
                    .padding(14)
            } else if store.vaults.isEmpty {
                Text("No vaults yet.").foregroundStyle(.secondary).padding(14)
            } else {
                ForEach(store.vaults) { v in
                    VaultRow(vault: v).padding(.horizontal, 14).padding(.vertical, 8)
                }
            }
            if let m = store.message {
                Text(m).font(.caption).foregroundStyle(.orange).padding(.horizontal, 14).padding(.bottom, 8)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Divider()
            VStack(alignment: .leading, spacing: 6) {
                Button("Lock all vaults") {
                    Task { for v in store.vaults where v.open { await store.lock(v.name) } }
                }
                .disabled(!store.vaults.contains(where: { $0.open }))
                Button("Manage vaults…") { show("vaults") }
                Button("Settings…") { store.showSettings = true; show("vaults") }
                Divider()
                Button("Quit credential-vault") { NSApp.terminate(nil) }
            }
            .buttonStyle(.plain)
            .padding(14)
        }
        .frame(width: 340)
    }

    private func show(_ id: String) {
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: id)
    }
}

struct VaultRow: View {
    @EnvironmentObject var store: Store
    let vault: VaultInfo
    var body: some View {
        HStack(spacing: 10) {
            Circle().fill(vault.open ? Color.green : Color.secondary.opacity(0.5)).frame(width: 8, height: 8)
            VStack(alignment: .leading, spacing: 2) {
                Text(vault.name).fontWeight(.semibold)
                Text((vault.providers ?? []).isEmpty ? "No plugins" : (vault.providers ?? []).map(pluginName).joined(separator: " · ")).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            if let r = store.remaining(vault) {
                Text(r).monospacedDigit().foregroundStyle(.green)
                Button("Lock") { Task { await store.lock(vault.name) } }
            } else {
                Button("Unlock…") { Task { await store.unlock(vault.name) } }
                    .buttonStyle(.borderedProminent)
            }
        }
    }
}
