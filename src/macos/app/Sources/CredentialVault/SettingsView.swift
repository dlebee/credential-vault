import SwiftUI

// App-wide settings, shown in the main window (the sidebar's Settings row,
// Cmd-, or the menu). Each vault's own settings live in its Settings tab.
struct SettingsView: View {
    @EnvironmentObject var store: Store
    @Environment(\.openWindow) private var openWindow
    @State private var showRecover = false
    @State private var askReset = false
    @State private var showReset = false

    var body: some View {
        Form {
            MCPSection()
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
            Text("Each vault's unlock time, size and Destroy are in its own Settings tab.")
                .font(.caption).foregroundStyle(.secondary)
        }
        .formStyle(.grouped)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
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
