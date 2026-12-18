import SwiftUI

struct SettingsView: View {
    @EnvironmentObject var store: Store
    @Environment(\.openWindow) private var openWindow
    @State private var showRecover = false
    @State private var askReset = false
    @State private var showReset = false
    @State private var destroying: String?

    private let windows = [5, 10, 15, 30, 60]

    var body: some View {
        TabView {
            Form {
                if store.vaults.isEmpty { Text("No vaults yet.").foregroundStyle(.secondary) }
                ForEach(store.vaults) { v in
                    Section(v.name) {
                        Picker("Stays open for", selection: Binding(
                            get: { v.windowMinutes },
                            set: { m in Task { await store.run(["op": "set-window", "vault": v.name, "minutes": m]) } })) {
                            ForEach(windows.contains(v.windowMinutes) ? windows : (windows + [v.windowMinutes]).sorted(), id: \.self) { m in
                                Text("\(m) minutes").tag(m)
                            }
                        }
                        Picker("Memory", selection: Binding(
                            get: { v.memoryMB ?? 1024 },
                            set: { m in Task { await store.run(["op": "set-resources", "vault": v.name, "memoryMB": m, "cpus": v.cpus ?? 2]) } })) {
                            ForEach([512, 1024, 2048, 4096, 8192], id: \.self) { m in Text(m < 1024 ? "\(m) MB" : "\(m / 1024) GB").tag(m) }
                        }
                        Picker("CPUs", selection: Binding(
                            get: { v.cpus ?? 2 },
                            set: { c in Task { await store.run(["op": "set-resources", "vault": v.name, "memoryMB": v.memoryMB ?? 1024, "cpus": c]) } })) {
                            ForEach([1, 2, 4, 8], id: \.self) { c in Text("\(c)").tag(c) }
                        }
                        if v.open {
                            Text("Memory and CPU changes apply the next time the vault unlocks.").font(.caption).foregroundStyle(.secondary)
                        }
                        HStack {
                            Text("Destroy this vault").foregroundStyle(.secondary)
                            Spacer()
                            Button("Destroy…", role: .destructive) { destroying = v.name }
                        }
                    }
                }
                if let m = store.message { Text(m).foregroundStyle(.orange) }
                Text("Changing how long a vault stays open asks for Touch ID. Destroying needs none: the vault and everything in it are gone for good.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            .formStyle(.grouped)
            .tabItem { Label("Vaults", systemImage: "lock") }

            Form {
                Section("Recovery") {
                    HStack {
                        VStack(alignment: .leading) {
                            Text("Recover after a fingerprint change")
                            Text("Type your 12 words; every vault gets a new Touch ID key.").font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Recover…") { showRecover = true }
                    }
                }
                Section("Danger zone") {
                    HStack {
                        VStack(alignment: .leading) {
                            Text("Reset credential-vault")
                            Text("Erases every vault and your recovery phrase's key. The activity log is kept.").font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Reset…", role: .destructive) { askReset = true }
                    }
                }
            }
            .formStyle(.grouped)
            .tabItem { Label("Recovery", systemImage: "key") }
        }
        .frame(width: 560, height: 520)
        .confirmationDialog("Destroy vault \(destroying ?? "")?", isPresented: Binding(get: { destroying != nil }, set: { if !$0 { destroying = nil } })) {
            Button("Destroy \(destroying ?? "")", role: .destructive) {
                if let name = destroying { Task { await store.run(["op": "destroy", "vault": name]) } }
                destroying = nil
            }
        } message: { Text("Everything inside it is gone for good.") }
        .confirmationDialog("Erase everything?", isPresented: $askReset, titleVisibility: .visible) {
            Button("Continue to erase…", role: .destructive) { showReset = true }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Every vault, everything inside them, and your recovery phrase's key will be deleted from this Mac.")
        }
        .sheet(isPresented: $showRecover) { RecoverSheet().environmentObject(store) }
        .sheet(isPresented: $showReset) { ResetSheet { openWindow(id: "onboarding") }.environmentObject(store) }
    }
}
