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
        .commands {
            CommandGroup(replacing: .appSettings) {
                OpenSettingsButton().environmentObject(store)
            }
        }

        MenuBarExtra {
            MenuView().environmentObject(store)
        } label: {
            HStack(spacing: 4) {
                Image(systemName: store.vaults.contains(where: { $0.open }) ? "lock.open.fill" : "lock.fill")
                if !store.menuTitle.isEmpty { Text(store.menuTitle).monospacedDigit() }
            }
        }
        .menuBarExtraStyle(.window)

        Window("Welcome to credential-vault", id: "onboarding") {
            OnboardingView().environmentObject(store)
        }
        .windowResizability(.contentSize)

    }
}

