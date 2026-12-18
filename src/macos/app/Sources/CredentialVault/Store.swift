import Foundation
import SwiftUI

@MainActor
final class Store: ObservableObject {
    @Published var initialized = true
    @Published var vaults: [VaultInfo] = []
    @Published var now = Date()
    @Published var message: String?
    /// While a paired app's unlock prompt is up: "Claude is trying to unlock
    /// vault “dev”…" and the app's reason, as the engine sent them.
    @Published var asking: (line: String, reason: String)?
    /// Set to show the app's Settings in the main window (Cmd-, or the menu).
    @Published var showSettings = false
    let engine: Engine?
    private var timer: Timer?

    init() {
        engine = try? Engine()
        engine?.onEvent = { [weak self] r in
            Task { @MainActor in
                guard let self else { return }
                switch r.event {
                case "mcp-asking": self.asking = (r.line ?? "", r.output?.first ?? "")
                case "mcp-done": self.asking = nil
                default: await self.refresh()
                }
            }
        }
        timer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
            Task { @MainActor in
                guard let self else { return }
                self.now = Date()
                if self.vaults.contains(where: { $0.open && ($0.openUntil ?? .distantPast) <= self.now }) {
                    await self.refresh()
                }
            }
        }
        Task { await refresh() }
    }

    func refresh() async {
        guard let engine else { message = "The vault engine is missing from the app."; return }
        if let r = try? await engine.send(["op": "status"]) {
            initialized = r.initialized ?? false
            vaults = r.vaults ?? []
        }
    }

    func remaining(_ v: VaultInfo) -> String? {
        guard v.open, let until = v.openUntil else { return nil }
        let s = max(0, Int(until.timeIntervalSince(now)))
        return String(format: "%02d:%02d", s / 60, s % 60)
    }

    var menuTitle: String {
        let open = vaults.filter { $0.open }
        guard let soonest = open.compactMap({ $0.openUntil }).min() else { return "" }
        let s = max(0, Int(soonest.timeIntervalSince(now)))
        return String(format: "%02d:%02d", s / 60, s % 60)
    }

    @discardableResult
    func run(_ fields: [String: Any], onLine: ((String) -> Void)? = nil) async -> EngineResponse? {
        guard let engine else { return nil }
        do {
            let r = try await engine.send(fields, onLine: onLine)
            message = nil
            await refresh()
            return r
        } catch let e as EngineError {
            switch e.kind {
            case "denied": message = "Touch ID wasn't approved. The vault stays locked."
            case "invalidated": message = "Your fingerprints changed, so this vault's key no longer works. Use Recover with your 12 words."
            case "wrong-phrase": message = "Those are valid words, but not this Mac's recovery phrase."
            case "locked": message = "Unlock the vault first."
            case "refused": message = "Refused: that command would print a credential."
            default: message = e.message
            }
            await refresh()
            return nil
        } catch {
            message = error.localizedDescription
            return nil
        }
    }

    func unlock(_ name: String) async { await run(["op": "unlock", "vault": name]) }
    func lock(_ name: String) async { await run(["op": "lock", "vault": name]) }
    func extend(_ name: String) async { await run(["op": "extend", "vault": name]) }

    /// Seconds left in an open vault's window, nil when locked.
    func secondsLeft(_ v: VaultInfo) -> Int? {
        guard v.open, let until = v.openUntil else { return nil }
        return max(0, Int(until.timeIntervalSince(now)))
    }

    /// Open vaults close to locking (UnlockWindow.bannerLead), soonest first.
    var expiringSoon: [VaultInfo] {
        vaults.filter { v in secondsLeft(v).map { UnlockWindow.showsBanner(secondsLeft: $0, windowMinutes: v.windowMinutes) } ?? false }
              .sorted { (secondsLeft($0) ?? 0) < (secondsLeft($1) ?? 0) }
    }
}
