import SwiftUI

@main
struct CredentialVaultApp: App {
    @StateObject private var store = Store()

    var body: some Scene {
        Window("Vaults", id: "vaults") {
            VaultsView().environmentObject(store)
        }
        .defaultSize(width: 860, height: 600)
        .windowResizability(.contentMinSize)

        MenuBarExtra {
            MenuView().environmentObject(store)
        } label: {
            HStack(spacing: 4) {
                Image(systemName: store.vaults.contains(where: { $0.open }) ? "lock.open.fill" : "lock.fill")
                if !store.menuTitle.isEmpty { Text(store.menuTitle).monospacedDigit() }
            }
        }
        .menuBarExtraStyle(.window)

        WindowGroup("Vault shell", id: "shell", for: String.self) { $name in
            if let name { ShellView(vault: name) }
        }
        .defaultSize(width: 820, height: 520)

        Settings {
            SettingsView().environmentObject(store)
        }

        Window("Welcome to credential-vault", id: "onboarding") {
            OnboardingView().environmentObject(store)
        }
        .windowResizability(.contentSize)

    }
}

