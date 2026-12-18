import AppKit
import SwiftTerm
import SwiftUI

// The vault shell inside the app: a terminal view running the app's own
// engine client (cv shell <vault>), which asks for a fresh Touch ID and
// connects to the vault. Every command is logged by the engine.
struct ShellSession: View {
    let vault: String
    @State private var ended = false

    var body: some View {
        VStack(spacing: 0) {
            TerminalHost(vault: vault, ended: $ended)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            if ended {
                Divider()
                Text("Session ended. Close this tab, or open a new shell with +.")
                    .font(.caption).foregroundStyle(.secondary).padding(8)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
    }
}

struct TerminalHost: NSViewRepresentable {
    let vault: String
    @Binding var ended: Bool

    func makeCoordinator() -> Coordinator { Coordinator(ended: $ended) }

    func makeNSView(context: Context) -> LocalProcessTerminalView {
        let tv = LocalProcessTerminalView(frame: NSRect(x: 0, y: 0, width: 800, height: 480))
        tv.processDelegate = context.coordinator
        tv.font = NSFont.monospacedSystemFont(ofSize: 13, weight: .regular)
        let cv = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/credential-vault.app/Contents/MacOS/credential-vault").path
        var env = ["TERM=xterm-256color", "LANG=en_US.UTF-8", "HOME=\(NSHomeDirectory())"]
        if let h = ProcessInfo.processInfo.environment["CV_HOME"] { env.append("CV_HOME=\(h)") }
        tv.startProcess(executable: cv, args: ["shell", vault], environment: env, execName: "credential-vault")
        DispatchQueue.main.async { tv.window?.makeFirstResponder(tv) }
        return tv
    }

    func updateNSView(_ nsView: LocalProcessTerminalView, context: Context) {}

    final class Coordinator: NSObject, LocalProcessTerminalViewDelegate {
        var ended: Binding<Bool>
        init(ended: Binding<Bool>) { self.ended = ended }
        func sizeChanged(source: LocalProcessTerminalView, newCols: Int, newRows: Int) {}
        func setTerminalTitle(source: LocalProcessTerminalView, title: String) {}
        func hostCurrentDirectoryUpdate(source: TerminalView, directory: String?) {}
        func processTerminated(source: TerminalView, exitCode: Int32?) {
            DispatchQueue.main.async { self.ended.wrappedValue = true }
        }
    }
}
