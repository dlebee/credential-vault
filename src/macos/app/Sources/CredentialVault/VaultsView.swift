import SwiftUI

struct VaultsView: View {
    @EnvironmentObject var store: Store
    @Environment(\.openWindow) private var openWindow
    @State private var selection: String?
    @State private var tab = 0
    @State private var showNew = false
    @State private var showRecover = false
    @State private var confirmDestroy = false
    @State private var audit: [AuditEntry] = []

    var body: some View {
        NavigationSplitView {
            List(selection: $selection) {
                Section("Vaults") {
                    ForEach(store.vaults) { v in
                        HStack {
                            Text(v.name)
                            Spacer()
                            Text(store.remaining(v) ?? "locked").font(.caption).monospacedDigit()
                                .foregroundStyle(v.open ? .green : .secondary)
                        }
                        .tag(v.name)
                    }
                }
            }
            .safeAreaInset(edge: .bottom) {
                VStack(alignment: .leading, spacing: 6) {
                    Button { showNew = true } label: { Label("New vault", systemImage: "plus") }
                    Button { showRecover = true } label: { Label("Recover after a fingerprint change", systemImage: "key") }
                }
                .buttonStyle(.plain).padding(12)
            }
            .navigationSplitViewColumnWidth(min: 200, ideal: 220)
        } detail: {
            VStack(alignment: .leading, spacing: 0) {
                Picker("", selection: $tab) {
                    Text("Vault").tag(0)
                    Text("Activity").tag(1)
                }
                .pickerStyle(.segmented).frame(width: 220).padding()
                if tab == 0 { detail } else { activity }
            }
        }
        .task {
            await store.refresh()
            if !store.initialized { openWindow(id: "onboarding") }
            if selection == nil { selection = store.vaults.first?.name }
        }
        .onChange(of: store.vaults) { _, vs in if selection == nil { selection = vs.first?.name } }
        .onChange(of: tab) { _, t in if t == 1 { Task { await loadAudit() } } }
        .sheet(isPresented: $showNew) { NewVaultSheet().environmentObject(store) }
        .sheet(isPresented: $showRecover) { RecoverSheet().environmentObject(store) }
    }

    @ViewBuilder private var detail: some View {
        if let v = store.vaults.first(where: { $0.name == selection }) {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(v.name).font(.largeTitle).bold()
                        Text(v.open ? "Open, \(store.remaining(v) ?? "") left" : "Locked · disk key sealed to the Secure Enclave")
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if v.open {
                        Button("Lock now") { Task { await store.lock(v.name) } }
                    } else {
                        Button("Unlock with Touch ID") { Task { await store.unlock(v.name) } }
                            .buttonStyle(.borderedProminent)
                    }
                }
                GroupBox("Inside this vault") {
                    VStack(alignment: .leading, spacing: 8) {
                        ForEach(v.providers ?? [], id: \.self) { p in
                            Label(p == "azure-cli" ? "Azure CLI" : "Kubernetes contexts",
                                  systemImage: p == "azure-cli" ? "cloud" : "square.stack.3d.up")
                        }
                        Text("Signing in inside the vault arrives with the vault VM, next.").font(.caption).foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading).padding(6)
                }
                GroupBox("Unlock rules") {
                    Text("One touch opens it for \(v.windowMinutes) minutes, then it locks again.")
                        .frame(maxWidth: .infinity, alignment: .leading).padding(6)
                }
                if let m = store.message { Text(m).foregroundStyle(.orange) }
                Spacer()
                HStack {
                    Text("Destroying needs no Touch ID. The vault's contents can't be recovered.").font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button("Destroy vault", role: .destructive) { confirmDestroy = true }
                }
            }
            .padding(24)
            .confirmationDialog("Destroy vault \(v.name)?", isPresented: $confirmDestroy) {
                Button("Destroy \(v.name)", role: .destructive) { Task { await store.run(["op": "destroy", "vault": v.name]); selection = nil } }
            } message: { Text("Everything inside it is gone for good. You'd sign in to those tools again in a new vault.") }
        } else {
            ContentUnavailableView("No vault selected", systemImage: "lock", description: Text("Create one with New vault."))
        }
    }

    private var activity: some View {
        Table(audit.reversed()) {
            TableColumn("Time") { e in Text(e.time, format: .dateTime.month().day().hour().minute().second()) }.width(140)
            TableColumn("Event") { e in Text(e.event) }.width(110)
            TableColumn("Vault") { e in Text(e.vault ?? "") }.width(80)
            TableColumn("Result") { e in Text(e.result).foregroundStyle(e.result == "ok" ? Color.primary : Color.orange) }.width(80)
            TableColumn("Detail") { e in Text(e.detail?["error"] ?? e.detail?["until"] ?? "").foregroundStyle(.secondary) }
        }
        .padding([.horizontal, .bottom])
    }

    private func loadAudit() async {
        if let r = await store.run(["op": "audit"]) { audit = r.audit ?? [] }
    }
}

struct NewVaultSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var azure = true
    @State private var kube = true
    var body: some View {
        Form {
            TextField("Name", text: $name)
            Toggle("Azure CLI", isOn: $azure)
            Toggle("Kubernetes contexts", isOn: $kube)
            if let m = store.message { Text(m).foregroundStyle(.orange) }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                Button("Create") {
                    Task {
                        var p: [String] = []
                        if azure { p.append("azure-cli") }
                        if kube { p.append("kube-context") }
                        if await store.run(["op": "create", "vault": name.lowercased(), "providers": p]) != nil { dismiss() }
                    }
                }
                .buttonStyle(.borderedProminent).disabled(name.isEmpty)
            }
        }
        .padding(20).frame(width: 380)
    }
}

struct RecoverSheet: View {
    @EnvironmentObject var store: Store
    @Environment(\.dismiss) private var dismiss
    @State private var phrase = ""
    @State private var result: String?
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Recover your vaults").font(.title2).bold()
            Text("After a fingerprint change, type your 12 recovery words. Every vault gets a new Touch ID key. Your words stay the same.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            SecureField("12 words, separated by spaces", text: $phrase).textFieldStyle(.roundedBorder)
            if let result { Text(result).foregroundStyle(.green) }
            if let m = store.message { Text(m).foregroundStyle(.orange) }
            HStack {
                Spacer()
                Button("Close") { dismiss() }
                Button("Recover") {
                    Task {
                        if let r = await store.run(["op": "recover", "phrase": phrase]) {
                            result = "Recovered: \((r.recovered ?? []).joined(separator: ", "))"
                            phrase = ""
                        }
                    }
                }
                .buttonStyle(.borderedProminent).disabled(phrase.split(separator: " ").count != 12)
            }
        }
        .padding(20).frame(width: 460)
    }
}
