import Foundation

// Talks to the bundled `cv engine` process: one JSON object per line.
// All vault logic and crypto live in the engine (Go); this is only UI.

struct VaultInfo: Codable, Identifiable, Equatable {
    var id: String { name }
    let name: String
    let providers: [String]?
    let open: Bool
    let openUntil: Date?
    let windowMinutes: Int
    let running: Bool?
    let rules: [NetRule]?
    let memoryMB: Int?
    let cpus: Int?
    let identity: [IdentityFact]?
}

// One line of a vault's identity card: what it was last seen signed in as.
// Names only, never access.
struct IdentityFact: Codable, Equatable, Hashable {
    let plugin: String
    let account: String?
    let detail: [String]?
    let lastSeen: Date
}

// A paired MCP client (Settings → Paired apps).
struct PairInfo: Codable, Identifiable, Hashable {
    let id: String
    let name: String
    let unlock: Bool
    let lock: Bool
    let pairedAt: Date
    let lastUsed: Date?
    let lastClientInfo: String?
    let fingerprint: String
    let tokenFile: String
    let off: Bool?
}

// Shown once after pairing: where the token went and what to paste.
struct PairingResult: Codable, Identifiable {
    var id: String { pair.id }
    let pair: PairInfo
    let helper: String
    let tokenFile: String
    let code: String
    let url: String
    let header: String
    let command: String
}

struct NetRule: Codable, Equatable, Hashable, Identifiable {
    var id: String { host + "|" + from }
    let host: String
    let reason: String
    let from: String
}

// A cluster a cloud plugin in the vault can see; also one pick for cluster-add.
struct ClusterInfo: Codable, Hashable {
    let provider: String
    let name: String
    let id: String?
    let subscription: String?
    let resourceGroup: String?
    let location: String?
    let version: String?
    var key: String { [provider, subscription ?? "", resourceGroup ?? "", name, id ?? ""].joined(separator: "|") }
    var asRequest: [String: Any] {
        var d: [String: Any] = ["provider": provider, "name": name]
        if let id { d["id"] = id }
        if let subscription { d["subscription"] = subscription }
        if let resourceGroup { d["resourceGroup"] = resourceGroup }
        return d
    }
}

// An Azure subscription, or the DigitalOcean account.
struct ClusterGroup: Codable, Hashable {
    let name: String
    let id: String?
    let error: String?
    let clusters: [ClusterInfo]?
}

// One cloud plugin's answer to cluster-sources.
struct ClusterSource: Codable, Hashable {
    let provider: String
    let signedIn: Bool
    let notSignedIn: Bool?
    let error: String?
    let groups: [ClusterGroup]?
}

struct PluginInfo: Codable, Hashable {
    let id: String
    let rules: [NetRule]
    let version: String?   // pinned tools it installs
    let size: Int?         // their download size, in bytes
    let tools: [String]?
    let runtimes: [String]? // shared runtimes it brings (glibc, Python, bash, CA roots…)
}

// One installed plugin's tools, as the vault's disk has them.
struct PluginState: Codable, Hashable {
    let id: String
    let installed: String?
    let pinned: String?
    let reinstall: Bool?
    let update: Bool?
    let size: Int?
    let runtimes: [String]?
    let parent: String?     // an extra shown in its parent's tab (Shell's git)
}

struct RuntimeState: Codable, Hashable {
    let name: String
    let installed: String
    let pinned: String?
    let usedBy: [String]?
}

struct GitHostInfo: Codable, Hashable {
    var host: String
    var push: Bool
    var token: String      // "gh" or "vault"
    var preset: String?    // github, gitlab, bitbucket, azure-devops, custom
    var patterns: [String]?
    var orgs: [String]?
    var asRequest: [String: Any] {
        var d: [String: Any] = ["host": host, "push": push, "token": token]
        if let preset { d["preset"] = preset }
        if let orgs, !orgs.isEmpty { d["orgs"] = orgs }
        return d
    }
}

// The Git plugin's setup and the include lines to show.
struct GitState: Codable {
    var ssh: Bool
    var https: Bool
    var hosts: [GitHostInfo]?
    var global: Bool?
    var folders: [String]?
    let port: Int?
    let include: [String: String]?
    let alias: String?
    let active: Bool?
    let entries: [GitEntry]?
    let presets: [GitPreset]?
}

struct GitAlias: Codable, Hashable {
    let alias: String
    let path: String
}

// One git host entry, as the Git tab shows it.
struct GitEntry: Codable, Hashable {
    let host: String
    let preset: String?
    let patterns: [String]?
    let push: Bool
    let token: String
    let name: String
    let aliases: [GitAlias]?
    let tokenFile: String?
    let tokenCommand: String?
    let wildcard: Bool?
}

struct GitPreset: Codable, Hashable, Identifiable {
    let id: String
    let name: String
    let host: String
    let patterns: [String]
    let tokens: [String]
    let note: String?
}

func megabytes(_ bytes: Int?) -> String {
    guard let b = bytes else { return "" }
    return b < 1_048_576 ? "\(b / 1024) KB" : "\((b + 524_288) / 1_048_576) MB"
}

struct AuditEntry: Codable, Identifiable {
    var id: Int { seq }
    let seq: Int
    let time: Date
    let actor: String
    let event: String
    let vault: String?
    let result: String
    let detail: [String: String]?
}

/// One line of a plugin's setup check, with whether Fix can repair it.
struct CheckItem: Codable, Hashable {
    let name: String
    let ok: Bool
    let detail: String?
    let fix: Bool?
}

struct EngineResponse: Codable {
    let id: Int
    let ok: Bool
    let error: String?
    let kind: String?
    let initialized: Bool?
    let vaults: [VaultInfo]?
    let words: [String]?
    let check: [Int]?
    let until: Date?
    let recovered: [String]?
    let audit: [AuditEntry]?
    let event: String?
    let line: String?
    let exit: Int?
    let output: [String]?
    let contexts: [String]?
    let kubeconfig: String?
    let pending: [String]?
    let agent: String?
    let sources: [ClusterSource]?
    let failed: [String]?
    let catalog: [PluginInfo]?
    let plugins: [PluginState]?
    let runtimes: [RuntimeState]?
    let git: GitState?
    let checks: [CheckItem]?
    let cliOn: Bool?
    let vault: String?
    let pairs: [PairInfo]?
    let pairing: PairingResult?
    let mcpOn: Bool?
    let desktop: DesktopExt?
}

/// What Claude Desktop has installed of our extension (Settings → MCP).
struct DesktopExt: Codable, Equatable {
    let installed: Bool
    let version: String?
    let current: String
    let pair: String?
}

struct EngineError: LocalizedError {
    let message: String
    let kind: String
    var errorDescription: String? { message }
}

final class Engine {
    private let process = Process()
    private let input = Pipe()
    private let output = Pipe()
    private var buffer = Data()
    private var nextID = 0
    private var waiting: [Int: CheckedContinuation<EngineResponse, Error>] = [:]
    private var lineHandlers: [Int: (String) -> Void] = [:]
    private let lock = NSLock()
    /// Called on the main queue for messages the engine sends on its own
    /// (id 0): an MCP client asking to unlock, or "changed".
    var onEvent: ((EngineResponse) -> Void)?
    private let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.dateDecodingStrategy = .custom { dec in
            let s = try dec.singleValueContainer().decode(String.self)
            let f = ISO8601DateFormatter()
            f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let date = f.date(from: s) { return date }
            f.formatOptions = [.withInternetDateTime]
            if let date = f.date(from: s) { return date }
            return Date.distantPast
        }
        return d
    }()

    init() throws {
        let exe = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/credential-vault.app/Contents/MacOS/credential-vault")
        process.executableURL = exe
        process.arguments = ["engine"]
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.standardError
        output.fileHandleForReading.readabilityHandler = { [weak self] h in
            self?.consume(h.availableData)
        }
        try process.run()
    }

    private func consume(_ data: Data) {
        lock.lock()
        buffer.append(data)
        var lines: [Data] = []
        while let nl = buffer.firstIndex(of: 0x0A) {
            lines.append(buffer.subdata(in: buffer.startIndex..<nl))
            buffer.removeSubrange(buffer.startIndex...nl)
        }
        lock.unlock()
        for line in lines {
            guard let res = try? decoder.decode(EngineResponse.self, from: line) else { continue }
            if res.id == 0, res.event != nil {
                DispatchQueue.main.async { [weak self] in self?.onEvent?(res) }
                continue
            }
            if res.event == "line" {
                let h = lock.withLock { lineHandlers[res.id] }
                if let h, let l = res.line { DispatchQueue.main.async { h(l) } }
                continue
            }
            let c = lock.withLock { () -> CheckedContinuation<EngineResponse, Error>? in
                lineHandlers.removeValue(forKey: res.id)
                return waiting.removeValue(forKey: res.id)
            }
            c?.resume(returning: res)
        }
    }

    func send(_ fields: [String: Any], onLine: ((String) -> Void)? = nil) async throws -> EngineResponse {
        let id = lock.withLock { () -> Int in nextID += 1; return nextID }
        if let onLine { lock.withLock { lineHandlers[id] = onLine } }
        var req = fields
        req["id"] = id
        let data = try JSONSerialization.data(withJSONObject: req) + Data([0x0A])
        let res: EngineResponse = try await withCheckedThrowingContinuation { c in
            lock.withLock { waiting[id] = c }
            input.fileHandleForWriting.write(data)
        }
        if !res.ok {
            throw EngineError(message: res.error ?? "Something went wrong", kind: res.kind ?? "error")
        }
        return res
    }
}
