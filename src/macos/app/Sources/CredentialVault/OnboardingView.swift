import SwiftUI

struct OnboardingView: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismissWindow) private var dismissWindow
    @Environment(\.openWindow) private var openWindow

    @State private var step = 0
    @State private var words: [String] = []
    @State private var check: [Int] = []
    @State private var revealed = false
    @State private var saved = false
    @State private var answers = ["", ""]
    @State private var error: String?
    @State private var busy = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 6) {
                ForEach(0..<4) { i in
                    Capsule().fill(i < step ? Color.green : (i == step ? Color.primary : Color.secondary.opacity(0.3)))
                        .frame(height: 4)
                }
            }
            .padding(.horizontal, 32).padding(.top, 20)

            Group {
                switch step {
                case 0: welcome
                case 1: showWords
                case 2: confirmWords
                default: done
                }
            }
            .padding(32)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)

            if let error {
                Text(error).foregroundStyle(.red).padding(.horizontal, 32).padding(.bottom, 8)
            }
            Divider()
            HStack {
                if step == 0 { Text("Takes about two minutes").font(.caption).foregroundStyle(.secondary) }
                Spacer()
                Button(nextLabel) { Task { await next() } }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canContinue || busy)
            }
            .padding(.horizontal, 32).padding(.vertical, 14)
        }
        .frame(width: 640, height: 520)
    }

    private var welcome: some View {
        VStack(alignment: .leading, spacing: 14) {
            Image(systemName: "lock.shield.fill").font(.system(size: 44)).foregroundStyle(.green)
            Text("Keep your CLI logins sealed").font(.title).bold()
            Text("A vault is a small encrypted space on this Mac for tools like the Azure CLI and kubectl. Their logins live inside it, and nothing can use them until you touch the sensor.")
                .foregroundStyle(.secondary)
            Label("Each unlock lasts a few minutes, then the vault locks again.", systemImage: "timer")
            Label("Everything that happens is written to an audit log.", systemImage: "list.bullet.rectangle")
            Label("Losing a vault never loses anything you can't get back: you'd sign in again.", systemImage: "arrow.counterclockwise")
        }
    }

    private var showWords: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Write down your recovery words").font(.title2).bold()
            Text("If your fingerprints change, these 12 words bring back every vault on this Mac. They open vaults **without Touch ID**, so keep them off this Mac: on paper, or in a password manager on your phone. They're shown once and never stored.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            ZStack {
                LazyVGrid(columns: Array(repeating: GridItem(.flexible()), count: 3), spacing: 8) {
                    ForEach(Array(words.enumerated()), id: \.offset) { i, w in
                        HStack(spacing: 6) {
                            Text("\(i + 1)").font(.caption).foregroundStyle(.secondary).frame(width: 18, alignment: .trailing)
                            Text(w).font(.system(.body, design: .monospaced))
                            Spacer()
                        }
                        .padding(8).background(.quaternary, in: RoundedRectangle(cornerRadius: 7))
                    }
                }
                .blur(radius: revealed ? 0 : 8)
                if !revealed {
                    Button("Show words (make sure no one is watching)") { revealed = true }
                        .buttonStyle(.borderedProminent)
                }
            }
            Toggle("I've written them down somewhere that isn't this Mac", isOn: $saved).disabled(!revealed)
        }
    }

    private var confirmWords: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Check your backup").font(.title2).bold()
            Text("Type two of the words from your copy, not from memory.").foregroundStyle(.secondary)
            HStack(spacing: 16) {
                ForEach(0..<2, id: \.self) { i in
                    VStack(alignment: .leading) {
                        Text("Word #\(check.count > i ? check[i] : 0)").font(.caption).bold()
                        SecureField("", text: $answers[i]).textFieldStyle(.roundedBorder).font(.system(.body, design: .monospaced))
                    }
                }
            }
            .frame(maxWidth: 420)
            Text("A wrong word means starting over with a new phrase, so nothing half-saved is left behind.")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    private var done: some View {
        VStack(alignment: .leading, spacing: 14) {
            Image(systemName: "checkmark.seal.fill").font(.system(size: 44)).foregroundStyle(.green)
            Text("You're set up").font(.title).bold()
            Text("Your recovery words are saved on paper, and only their public key is on this Mac. Create vaults whenever you need them from the Vaults window, and unlock them from the lock icon in the menu bar.")
                .foregroundStyle(.secondary)
        }
    }

    private var nextLabel: String {
        ["Get started", "Check my backup", "Confirm", "Open Vaults"][min(step, 3)]
    }

    private var canContinue: Bool {
        switch step {
        case 1: return revealed && saved
        case 2: return answers.allSatisfy { !$0.trimmingCharacters(in: .whitespaces).isEmpty }
        default: return true
        }
    }

    private func begin() async {
        guard let r = await store.run(["op": "init-begin"]) else { error = store.message; return }
        words = r.words ?? []
        check = r.check ?? []
        revealed = false; saved = false; answers = ["", ""]
        step = 1
    }

    private func next() async {
        error = nil
        busy = true
        defer { busy = false }
        switch step {
        case 0:
            await begin()
        case 1 where words.isEmpty:
            await begin()
        case -1:
            break
        case 1:
            step = 2
        case 2:
            if await store.run(["op": "init-confirm", "answers": answers]) == nil {
                error = store.message
                words = []; check = []; answers = ["", ""]; revealed = false; saved = false
                step = 0
                return
            }
            words = []
            step = 3
        default:
            dismissWindow(id: "onboarding")
            openWindow(id: "vaults")
        }
    }
}
