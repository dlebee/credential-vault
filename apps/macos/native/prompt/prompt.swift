// Native prompts for credential-vault. AppKit panels, no SwiftUI.
// askSecret uses NSSecureTextField. Secure Keyboard Entry is on while
// the secret field has focus. Values are copied out as bytes; the field
// is cleared afterwards. Nothing is logged.

import AppKit
import Carbon
import Foundation

private func cstr(_ s: String) -> UnsafeMutablePointer<CChar> { strdup(s) }

private func copyOut(_ d: Data, _ out: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>, _ len: UnsafeMutablePointer<Int>) {
    let n = d.count
    let p = malloc(max(n, 1))!.assumingMemoryBound(to: UInt8.self)
    if n > 0 { d.copyBytes(to: p, count: n) }
    out.pointee = p
    len.pointee = n
}

private let pendingLock = NSLock()
private var pending: [Int64: NSWindow] = [:]
private var withdrawn: Set<Int64> = []

private func register(_ token: Int64, _ window: NSWindow) -> Bool {
    pendingLock.lock(); defer { pendingLock.unlock() }
    if withdrawn.contains(token) { return false }
    if token != 0 { pending[token] = window }
    return true
}

private func finish(_ token: Int64) -> Bool {
    pendingLock.lock(); defer { pendingLock.unlock() }
    pending.removeValue(forKey: token)
    return withdrawn.remove(token) != nil
}

@_cdecl("cv_prompt_cancel")
public func cv_prompt_cancel(_ token: Int64) {
    pendingLock.lock()
    let window = pending[token]
    if token != 0 { withdrawn.insert(token) }
    pendingLock.unlock()
    DispatchQueue.main.async {
        if let window = window {
            NSApp.stopModal(withCode: .abort)
            window.close()
        }
    }
}

private func onMain(_ body: @escaping () -> Void) {
    if Thread.isMainThread {
        body()
    } else {
        DispatchQueue.main.sync(execute: body)
    }
}

private func ensureApp() {
    let app = NSApplication.shared
    if app.activationPolicy() == .prohibited {
        app.setActivationPolicy(.accessory)
    }
}

private let bg = NSColor(calibratedRed: 0x1e/255.0, green: 0x23/255.0, blue: 0x29/255.0, alpha: 1)
private let ink = NSColor(calibratedRed: 0xee/255.0, green: 0xf2/255.0, blue: 0xf0/255.0, alpha: 1)
private let muted = NSColor(calibratedRed: 0x9a/255.0, green: 0xa5/255.0, blue: 0xae/255.0, alpha: 1)
private let fieldBg = NSColor(calibratedRed: 0x0e/255.0, green: 0x11/255.0, blue: 0x14/255.0, alpha: 1)
private let accent = NSColor(calibratedRed: 0x5c/255.0, green: 0xd6/255.0, blue: 0x99/255.0, alpha: 1)
private let line = NSColor(calibratedRed: 0x3a/255.0, green: 0x43/255.0, blue: 0x4e/255.0, alpha: 1)

private func labelView(_ text: String, size: CGFloat, weight: NSFont.Weight, color: NSColor) -> NSTextField {
    let v = NSTextField(labelWithString: text)
    v.font = NSFont.systemFont(ofSize: size, weight: weight)
    v.textColor = color
    v.backgroundColor = .clear
    v.isBezeled = false
    v.isEditable = false
    v.drawsBackground = false
    v.lineBreakMode = .byWordWrapping
    v.maximumNumberOfLines = 0
    return v
}

private final class SecretPanel: NSPanel, NSWindowDelegate {
    let field = NSSecureTextField(frame: .zero)
    var accepted = false
    private var secureOn = false

    init(vault: String, plugin: String, reason: String, fieldLabel: String) {
        super.init(
            contentRect: NSRect(x: 0, y: 0, width: 460, height: 280),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        title = "\(plugin) wants a \(fieldLabel)"
        isFloatingPanel = true
        isReleasedWhenClosed = false
        backgroundColor = bg
        appearance = NSAppearance(named: .darkAqua)
        delegate = self
        center()

        let root = NSView(frame: contentView!.bounds)
        root.wantsLayer = true
        root.layer?.backgroundColor = bg.cgColor
        contentView = root

        let heading = labelView("\(plugin) wants a \(fieldLabel)", size: 15, weight: .semibold, color: ink)
        heading.frame = NSRect(x: 22, y: 230, width: 416, height: 22)
        root.addSubview(heading)

        let vaultLine = labelView("For vault \(vault)", size: 12.5, weight: .regular, color: muted)
        vaultLine.frame = NSRect(x: 22, y: 210, width: 416, height: 18)
        root.addSubview(vaultLine)

        let reasonView = labelView(reason, size: 13, weight: .regular, color: NSColor(calibratedWhite: 0.79, alpha: 1))
        reasonView.frame = NSRect(x: 22, y: 150, width: 416, height: 54)
        root.addSubview(reasonView)

        let lbl = labelView(fieldLabel, size: 12, weight: .medium, color: muted)
        lbl.frame = NSRect(x: 22, y: 128, width: 416, height: 16)
        root.addSubview(lbl)

        field.frame = NSRect(x: 22, y: 88, width: 416, height: 34)
        field.font = NSFont.systemFont(ofSize: 15)
        field.textColor = ink
        field.backgroundColor = fieldBg
        field.isBezeled = true
        field.focusRingType = .exterior
        field.placeholderString = ""
        root.addSubview(field)

        let note = labelView("Drawn by Credential Vault, not by the plugin", size: 11.5, weight: .regular, color: muted)
        note.frame = NSRect(x: 22, y: 28, width: 240, height: 16)
        root.addSubview(note)

        let cancel = NSButton(title: "Cancel", target: self, action: #selector(onCancel))
        cancel.bezelStyle = .rounded
        cancel.frame = NSRect(x: 250, y: 22, width: 80, height: 28)
        root.addSubview(cancel)

        let save = NSButton(title: "Save to \(vault)", target: self, action: #selector(onSave))
        save.bezelStyle = .rounded
        save.keyEquivalent = "\r"
        save.frame = NSRect(x: 336, y: 22, width: 102, height: 28)
        root.addSubview(save)

        initialFirstResponder = field
    }

    func windowDidBecomeKey(_ notification: Notification) {
        enableSecure()
        makeFirstResponder(field)
    }

    func windowDidResignKey(_ notification: Notification) {
        disableSecure()
    }

    func windowWillClose(_ notification: Notification) {
        disableSecure()
    }

    private func enableSecure() {
        if !secureOn {
            EnableSecureEventInput()
            secureOn = true
        }
    }

    private func disableSecure() {
        if secureOn {
            DisableSecureEventInput()
            secureOn = false
        }
    }

    @objc func onCancel() {
        accepted = false
        NSApp.stopModal(withCode: .cancel)
        close()
    }

    @objc func onSave() {
        accepted = true
        NSApp.stopModal(withCode: .OK)
        close()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        accepted = false
        NSApp.stopModal(withCode: .cancel)
        return true
    }
}

// PinPanel asks for a security key's PIN. Like SecretPanel it uses an
// NSSecureTextField and turns Secure Keyboard Entry on while it is key.
private final class PinPanel: NSPanel, NSWindowDelegate {
    let field = NSSecureTextField(frame: .zero)
    var accepted = false
    private var secureOn = false

    init(reason: String, retries: Int32) {
        super.init(
            contentRect: NSRect(x: 0, y: 0, width: 460, height: 250),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        title = "Security key PIN"
        isFloatingPanel = true
        isReleasedWhenClosed = false
        backgroundColor = bg
        appearance = NSAppearance(named: .darkAqua)
        delegate = self
        center()

        let root = NSView(frame: contentView!.bounds)
        root.wantsLayer = true
        root.layer?.backgroundColor = bg.cgColor
        contentView = root

        let heading = labelView("Enter your security key's PIN", size: 15, weight: .semibold, color: ink)
        heading.frame = NSRect(x: 22, y: 200, width: 416, height: 22)
        root.addSubview(heading)

        let reasonView = labelView(reason, size: 13, weight: .regular, color: NSColor(calibratedWhite: 0.79, alpha: 1))
        reasonView.frame = NSRect(x: 22, y: 160, width: 416, height: 36)
        root.addSubview(reasonView)

        var left = "The key checks the PIN; Credential Vault does not keep it."
        if retries > 0 {
            left = retries == 1
                ? "1 try left before the key locks its PIN."
                : "\(retries) tries left before the key locks its PIN."
        }
        let retriesView = labelView(left, size: 12, weight: retries > 0 && retries <= 3 ? .semibold : .regular, color: muted)
        retriesView.frame = NSRect(x: 22, y: 136, width: 416, height: 18)
        root.addSubview(retriesView)

        field.frame = NSRect(x: 22, y: 88, width: 416, height: 34)
        field.font = NSFont.systemFont(ofSize: 15)
        field.textColor = ink
        field.backgroundColor = fieldBg
        field.isBezeled = true
        field.focusRingType = .exterior
        field.placeholderString = ""
        root.addSubview(field)

        let note = labelView("Drawn by Credential Vault", size: 11.5, weight: .regular, color: muted)
        note.frame = NSRect(x: 22, y: 28, width: 220, height: 16)
        root.addSubview(note)

        let cancel = NSButton(title: "Cancel", target: self, action: #selector(onCancel))
        cancel.bezelStyle = .rounded
        cancel.frame = NSRect(x: 250, y: 22, width: 80, height: 28)
        root.addSubview(cancel)

        let ok = NSButton(title: "Continue", target: self, action: #selector(onContinue))
        ok.bezelStyle = .rounded
        ok.keyEquivalent = "\r"
        ok.frame = NSRect(x: 336, y: 22, width: 102, height: 28)
        root.addSubview(ok)

        initialFirstResponder = field
    }

    func windowDidBecomeKey(_ notification: Notification) {
        enableSecure()
        makeFirstResponder(field)
    }

    func windowDidResignKey(_ notification: Notification) {
        disableSecure()
    }

    func windowWillClose(_ notification: Notification) {
        disableSecure()
    }

    private func enableSecure() {
        if !secureOn {
            EnableSecureEventInput()
            secureOn = true
        }
    }

    private func disableSecure() {
        if secureOn {
            DisableSecureEventInput()
            secureOn = false
        }
    }

    @objc func onCancel() {
        accepted = false
        NSApp.stopModal(withCode: .cancel)
        close()
    }

    @objc func onContinue() {
        accepted = true
        NSApp.stopModal(withCode: .OK)
        close()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        accepted = false
        NSApp.stopModal(withCode: .cancel)
        return true
    }
}

// confirmLayout is the confirmation window's layout for a reason: the
// reason's box is as tall as the wrapped text (never less than before),
// and the window grows by the same amount, so a reason up to the 300
// character limit is shown whole, word for word.
private let confirmReasonFont = NSFont.systemFont(ofSize: 13, weight: .regular)
private let confirmReasonWidth: CGFloat = 416

private func confirmLayout(_ reason: String) -> (reasonHeight: CGFloat, panelHeight: CGFloat) {
    let measured = (reason as NSString).boundingRect(
        with: NSSize(width: confirmReasonWidth - 6, height: .greatestFiniteMagnitude),
        options: [.usesLineFragmentOrigin, .usesFontLeading],
        attributes: [.font: confirmReasonFont]
    )
    let rh = max(58, ceil(measured.height) + 8)
    return (rh, 172 + rh)
}

// cv_prompt_confirm_layout reports confirmLayout and the reason's own
// measured height, for headless tests; it draws nothing.
@_cdecl("cv_prompt_confirm_layout")
public func cv_prompt_confirm_layout(
    _ reason: UnsafePointer<CChar>,
    _ textHeight: UnsafeMutablePointer<Double>,
    _ reasonHeight: UnsafeMutablePointer<Double>,
    _ panelHeight: UnsafeMutablePointer<Double>
) {
    let r = String(cString: reason)
    let measured = (r as NSString).boundingRect(
        with: NSSize(width: confirmReasonWidth, height: .greatestFiniteMagnitude),
        options: [.usesLineFragmentOrigin, .usesFontLeading],
        attributes: [.font: confirmReasonFont]
    )
    let l = confirmLayout(r)
    textHeight.pointee = Double(ceil(measured.height))
    reasonHeight.pointee = Double(l.reasonHeight)
    panelHeight.pointee = Double(l.panelHeight)
}

// ConfirmPanel shows what an approval is for before a method that cannot
// show it (a security key, a passkey) is asked. Continue approves nothing:
// the method is asked next.
private final class ConfirmPanel: NSPanel, NSWindowDelegate {
    var accepted = false

    init(vault: String, reason: String, method: String) {
        let layout = confirmLayout(reason)
        let h = layout.panelHeight
        super.init(
            contentRect: NSRect(x: 0, y: 0, width: 460, height: h),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        title = "Approve with your \(method)"
        isFloatingPanel = true
        isReleasedWhenClosed = false
        backgroundColor = bg
        appearance = NSAppearance(named: .darkAqua)
        delegate = self
        center()

        let root = NSView(frame: contentView!.bounds)
        root.wantsLayer = true
        root.layer?.backgroundColor = bg.cgColor
        contentView = root

        let heading = labelView("Approve with your \(method)", size: 15, weight: .semibold, color: ink)
        heading.frame = NSRect(x: 22, y: h - 50, width: 416, height: 22)
        root.addSubview(heading)

        if !vault.isEmpty {
            let vaultLine = labelView("For vault \(vault)", size: 12.5, weight: .regular, color: muted)
            vaultLine.frame = NSRect(x: 22, y: h - 70, width: 416, height: 18)
            root.addSubview(vaultLine)
        }

        let reasonView = labelView(reason, size: 13, weight: .regular, color: NSColor(calibratedWhite: 0.79, alpha: 1))
        reasonView.font = confirmReasonFont
        reasonView.preferredMaxLayoutWidth = confirmReasonWidth
        reasonView.frame = NSRect(x: 22, y: 96, width: confirmReasonWidth, height: layout.reasonHeight)
        root.addSubview(reasonView)

        let next = labelView("After Continue, Credential Vault asks your \(method).", size: 12, weight: .regular, color: muted)
        next.frame = NSRect(x: 22, y: 70, width: 416, height: 18)
        root.addSubview(next)

        let note = labelView("Drawn by Credential Vault", size: 11.5, weight: .regular, color: muted)
        note.frame = NSRect(x: 22, y: 28, width: 220, height: 16)
        root.addSubview(note)

        let cancel = NSButton(title: "Cancel", target: self, action: #selector(onCancel))
        cancel.bezelStyle = .rounded
        cancel.keyEquivalent = "\u{1b}"
        cancel.frame = NSRect(x: 250, y: 22, width: 80, height: 28)
        root.addSubview(cancel)

        let ok = NSButton(title: "Continue", target: self, action: #selector(onContinue))
        ok.bezelStyle = .rounded
        ok.frame = NSRect(x: 336, y: 22, width: 102, height: 28)
        root.addSubview(ok)
    }

    @objc func onCancel() {
        accepted = false
        NSApp.stopModal(withCode: .cancel)
        close()
    }

    @objc func onContinue() {
        accepted = true
        NSApp.stopModal(withCode: .OK)
        close()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        accepted = false
        NSApp.stopModal(withCode: .cancel)
        return true
    }
}

private final class RecoveryShowPanel: NSPanel, NSWindowDelegate {
    var confirmed = false
    private let code: String
    private let words: [String]
    private var cells: [NSTextField] = []
    private let showBtn = NSButton(title: "Show (make sure no one is watching)", target: nil, action: nil)
    private let saved = NSButton(checkboxWithTitle: "I've written it down somewhere that isn't this Mac", target: nil, action: nil)
    private let copy = NSButton(title: "Copy", target: nil, action: nil)
    private let done = NSButton(title: "Continue", target: nil, action: nil)
    private var revealed = false

    init(code: String) {
        self.code = code
        self.words = code.split(whereSeparator: { $0 == " " }).map(String.init)
        super.init(
            contentRect: NSRect(x: 0, y: 0, width: 560, height: 420),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        title = "Recovery words"
        isFloatingPanel = true
        isReleasedWhenClosed = false
        backgroundColor = bg
        appearance = NSAppearance(named: .darkAqua)
        delegate = self
        center()

        let root = NSView(frame: contentView!.bounds)
        root.wantsLayer = true
        root.layer?.backgroundColor = bg.cgColor
        contentView = root

        let heading = labelView("Write down your 12 recovery words", size: 16, weight: .semibold, color: ink)
        heading.frame = NSRect(x: 22, y: 372, width: 516, height: 24)
        root.addSubview(heading)

        let body = labelView("If your unlock methods no longer open your vaults, these words bring them back. They open vaults without any of them, so keep them off this Mac: on paper, or in a password manager on your phone. Write them in order. They are shown once and are not stored.", size: 13, weight: .regular, color: muted)
        body.frame = NSRect(x: 22, y: 296, width: 516, height: 70)
        root.addSubview(body)

        let grid = NSView(frame: NSRect(x: 22, y: 178, width: 516, height: 108))
        grid.wantsLayer = true
        grid.layer?.backgroundColor = fieldBg.cgColor
        grid.layer?.cornerRadius = 8
        root.addSubview(grid)
        let cols = 3
        let rows = 4
        let cellW = CGFloat(516 - 24) / CGFloat(cols)
        for i in 0..<12 {
            let col = i / rows
            let row = i % rows
            let y = CGFloat(108 - 10) - CGFloat(row + 1) * 22
            let num = labelView("\(i + 1).", size: 12, weight: .regular, color: muted)
            num.alignment = .right
            num.frame = NSRect(x: 12 + CGFloat(col) * cellW, y: y, width: 26, height: 20)
            grid.addSubview(num)
            let cell = NSTextField(labelWithString: "•••••")
            cell.font = NSFont.monospacedSystemFont(ofSize: 15, weight: .medium)
            cell.textColor = ink
            cell.frame = NSRect(x: 12 + CGFloat(col) * cellW + 32, y: y, width: cellW - 36, height: 20)
            grid.addSubview(cell)
            cells.append(cell)
        }

        showBtn.target = self
        showBtn.action = #selector(onShow)
        showBtn.bezelStyle = .rounded
        showBtn.frame = NSRect(x: 22, y: 138, width: 320, height: 28)
        root.addSubview(showBtn)

        saved.target = self
        saved.action = #selector(onSaved)
        saved.frame = NSRect(x: 22, y: 100, width: 516, height: 24)
        saved.isEnabled = false
        root.addSubview(saved)

        copy.target = self
        copy.action = #selector(onCopy)
        copy.bezelStyle = .rounded
        copy.frame = NSRect(x: 22, y: 28, width: 80, height: 28)
        copy.isEnabled = false
        root.addSubview(copy)

        done.target = self
        done.action = #selector(onDone)
        done.bezelStyle = .rounded
        done.keyEquivalent = "\r"
        done.frame = NSRect(x: 400, y: 28, width: 138, height: 28)
        done.isEnabled = false
        root.addSubview(done)
    }

    @objc func onShow() {
        revealed = true
        for (i, cell) in cells.enumerated() {
            cell.stringValue = i < words.count ? words[i] : ""
        }
        showBtn.isHidden = true
        saved.isEnabled = true
        copy.isEnabled = true
        refreshContinue()
    }

    @objc func onSaved() {
        refreshContinue()
    }

    private func refreshContinue() {
        done.isEnabled = revealed && saved.state == .on
    }

    @objc func onCopy() {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(code, forType: .string)
    }

    @objc func onDone() {
        if !(revealed && saved.state == .on) { return }
        confirmed = true
        clearCells()
        NSApp.stopModal(withCode: .OK)
        close()
    }

    private func clearCells() {
        for cell in cells {
            cell.stringValue = ""
        }
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        confirmed = false
        clearCells()
        NSApp.stopModal(withCode: .cancel)
        return true
    }
}

private final class RecoveryCheckPanel: NSPanel, NSWindowDelegate {
    let fieldA = NSTextField(frame: .zero)
    let fieldB = NSTextField(frame: .zero)
    var accepted = false
    private var secureOn = false

    init(groupA: Int, groupB: Int) {
        super.init(
            contentRect: NSRect(x: 0, y: 0, width: 520, height: 280),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        title = "Check your backup"
        isFloatingPanel = true
        isReleasedWhenClosed = false
        backgroundColor = bg
        appearance = NSAppearance(named: .darkAqua)
        delegate = self
        center()

        let root = NSView(frame: contentView!.bounds)
        root.wantsLayer = true
        root.layer?.backgroundColor = bg.cgColor
        contentView = root

        let heading = labelView("Check your backup", size: 16, weight: .semibold, color: ink)
        heading.frame = NSRect(x: 22, y: 232, width: 476, height: 24)
        root.addSubview(heading)

        let body = labelView("Type two of the words from your copy, not from memory. A wrong answer means starting over with new words, so nothing half-saved is left.", size: 13, weight: .regular, color: muted)
        body.frame = NSRect(x: 22, y: 176, width: 476, height: 50)
        root.addSubview(body)

        let lblA = labelView("Word \(groupA)", size: 12, weight: .medium, color: muted)
        lblA.frame = NSRect(x: 22, y: 148, width: 220, height: 16)
        root.addSubview(lblA)
        fieldA.frame = NSRect(x: 22, y: 112, width: 220, height: 30)
        fieldA.font = NSFont.monospacedSystemFont(ofSize: 15, weight: .regular)
        fieldA.textColor = ink
        fieldA.backgroundColor = fieldBg
        fieldA.isBezeled = true
        root.addSubview(fieldA)

        let lblB = labelView("Word \(groupB)", size: 12, weight: .medium, color: muted)
        lblB.frame = NSRect(x: 278, y: 148, width: 220, height: 16)
        root.addSubview(lblB)
        fieldB.frame = NSRect(x: 278, y: 112, width: 220, height: 30)
        fieldB.font = NSFont.monospacedSystemFont(ofSize: 15, weight: .regular)
        fieldB.textColor = ink
        fieldB.backgroundColor = fieldBg
        fieldB.isBezeled = true
        root.addSubview(fieldB)

        let cancel = NSButton(title: "Cancel", target: self, action: #selector(onCancel))
        cancel.bezelStyle = .rounded
        cancel.frame = NSRect(x: 300, y: 28, width: 80, height: 28)
        root.addSubview(cancel)

        let ok = NSButton(title: "Confirm", target: self, action: #selector(onOK))
        ok.bezelStyle = .rounded
        ok.keyEquivalent = "\r"
        ok.frame = NSRect(x: 388, y: 28, width: 110, height: 28)
        root.addSubview(ok)

        initialFirstResponder = fieldA
    }

    func windowDidBecomeKey(_ notification: Notification) {
        if !secureOn {
            EnableSecureEventInput()
            secureOn = true
        }
        makeFirstResponder(fieldA)
    }

    func windowDidResignKey(_ notification: Notification) {
        if secureOn {
            DisableSecureEventInput()
            secureOn = false
        }
    }

    func windowWillClose(_ notification: Notification) {
        if secureOn {
            DisableSecureEventInput()
            secureOn = false
        }
    }

    @objc func onCancel() {
        accepted = false
        NSApp.stopModal(withCode: .cancel)
        close()
    }

    @objc func onOK() {
        accepted = true
        NSApp.stopModal(withCode: .OK)
        close()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        accepted = false
        NSApp.stopModal(withCode: .cancel)
        return true
    }
}

private final class RecoveryAskPanel: NSPanel, NSWindowDelegate {
    let field = NSTextField(frame: .zero)
    var accepted = false
    private var secureOn = false

    convenience init() {
        self.init(
            contentRect: NSRect(x: 0, y: 0, width: 520, height: 220),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        title = "Recover vaults"
        isFloatingPanel = true
        isReleasedWhenClosed = false
        backgroundColor = bg
        appearance = NSAppearance(named: .darkAqua)
        delegate = self
        center()

        let root = NSView(frame: contentView!.bounds)
        root.wantsLayer = true
        root.layer?.backgroundColor = bg.cgColor
        contentView = root

        let heading = labelView("Enter your 12 recovery words", size: 16, weight: .semibold, color: ink)
        heading.frame = NSRect(x: 22, y: 170, width: 476, height: 24)
        root.addSubview(heading)

        let body = labelView("In order, separated by spaces. The first four letters of each word are enough.", size: 13, weight: .regular, color: muted)
        body.frame = NSRect(x: 22, y: 142, width: 476, height: 20)
        root.addSubview(body)

        field.frame = NSRect(x: 22, y: 96, width: 476, height: 34)
        field.font = NSFont.systemFont(ofSize: 14, weight: .regular)
        field.textColor = ink
        field.backgroundColor = fieldBg
        field.placeholderString = "word1 word2 word3 … word12"
        field.isBezeled = true
        root.addSubview(field)

        let cancel = NSButton(title: "Cancel", target: self, action: #selector(onCancel))
        cancel.bezelStyle = .rounded
        cancel.frame = NSRect(x: 300, y: 28, width: 80, height: 28)
        root.addSubview(cancel)

        let ok = NSButton(title: "Recover", target: self, action: #selector(onOK))
        ok.bezelStyle = .rounded
        ok.keyEquivalent = "\r"
        ok.frame = NSRect(x: 388, y: 28, width: 110, height: 28)
        root.addSubview(ok)

        initialFirstResponder = field
    }

    func windowDidBecomeKey(_ notification: Notification) {
        if !secureOn {
            EnableSecureEventInput()
            secureOn = true
        }
        makeFirstResponder(field)
    }

    func windowDidResignKey(_ notification: Notification) {
        if secureOn {
            DisableSecureEventInput()
            secureOn = false
        }
    }

    func windowWillClose(_ notification: Notification) {
        if secureOn {
            DisableSecureEventInput()
            secureOn = false
        }
    }

    @objc func onCancel() {
        accepted = false
        NSApp.stopModal(withCode: .cancel)
        close()
    }

    @objc func onOK() {
        accepted = true
        NSApp.stopModal(withCode: .OK)
        close()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        accepted = false
        NSApp.stopModal(withCode: .cancel)
        return true
    }
}

private final class PairingShowPanel: NSPanel, NSWindowDelegate {
    var confirmed = false
    private let code: String
    private let codeView = NSTextField(labelWithString: "")

    init(name: String, code: String) {
        self.code = code
        super.init(
            contentRect: NSRect(x: 0, y: 0, width: 560, height: 280),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        title = "Pairing code"
        isFloatingPanel = true
        isReleasedWhenClosed = false
        backgroundColor = bg
        appearance = NSAppearance(named: .darkAqua)
        delegate = self
        center()

        let root = NSView(frame: contentView!.bounds)
        root.wantsLayer = true
        root.layer?.backgroundColor = bg.cgColor
        contentView = root

        let heading = labelView("Pairing code for \(name)", size: 16, weight: .semibold, color: ink)
        heading.frame = NSRect(x: 22, y: 232, width: 516, height: 24)
        root.addSubview(heading)

        let body = labelView("Copy this code into the app you are pairing. For Claude Code, use Add to Claude Code instead: the code then never leaves this Mac's pairing file. Reveal code in Settings → MCP shows it again after your approval.", size: 13, weight: .regular, color: muted)
        body.frame = NSRect(x: 22, y: 176, width: 516, height: 50)
        root.addSubview(body)

        codeView.font = NSFont.monospacedSystemFont(ofSize: 13, weight: .medium)
        codeView.textColor = ink
        codeView.alignment = .center
        codeView.frame = NSRect(x: 22, y: 128, width: 516, height: 36)
        codeView.backgroundColor = fieldBg
        codeView.drawsBackground = true
        codeView.isBezeled = true
        codeView.stringValue = code
        root.addSubview(codeView)

        let copy = NSButton(title: "Copy", target: self, action: #selector(onCopy))
        copy.bezelStyle = .rounded
        copy.frame = NSRect(x: 22, y: 28, width: 80, height: 28)
        root.addSubview(copy)

        let done = NSButton(title: "Continue", target: self, action: #selector(onDone))
        done.bezelStyle = .rounded
        done.keyEquivalent = "\r"
        done.frame = NSRect(x: 400, y: 28, width: 138, height: 28)
        root.addSubview(done)
    }

    @objc func onCopy() {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(code, forType: .string)
    }

    @objc func onDone() {
        confirmed = true
        codeView.stringValue = ""
        NSApp.stopModal(withCode: .OK)
        close()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        confirmed = false
        codeView.stringValue = ""
        NSApp.stopModal(withCode: .cancel)
        return true
    }
}

// HostReviewPanel lists every address a plugin asks for, one per line
// in a scrolling read-only view, with the plugin's reason labeled as its
// words and the list's fingerprint. The app draws it; the plugin cannot.
// Continue or Cancel. Closing the window is Cancel.
private final class HostReviewPanel: NSPanel, NSWindowDelegate {
    var confirmed = false

    init(vault: String, plugin: String, hosts: [String], reason: String, fingerprint: String) {
        super.init(
            contentRect: NSRect(x: 0, y: 0, width: 560, height: 470),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        title = "Review addresses"
        isFloatingPanel = true
        isReleasedWhenClosed = false
        backgroundColor = bg
        appearance = NSAppearance(named: .darkAqua)
        delegate = self
        center()

        let root = NSView(frame: contentView!.bounds)
        root.wantsLayer = true
        root.layer?.backgroundColor = bg.cgColor
        contentView = root

        let heading = labelView("\(plugin) in \(vault) asks to reach \(hosts.count) addresses", size: 16, weight: .semibold, color: ink)
        heading.frame = NSRect(x: 22, y: 418, width: 516, height: 40)
        root.addSubview(heading)

        let fp = labelView("List \(fingerprint). The approval prompt will name this list next.", size: 12, weight: .medium, color: accent)
        fp.frame = NSRect(x: 22, y: 396, width: 516, height: 18)
        root.addSubview(fp)

        let list = scrollingText(hosts.joined(separator: "\n"), mono: true)
        list.frame = NSRect(x: 22, y: 172, width: 516, height: 216)
        root.addSubview(list)

        let says = labelView("\(plugin)'s own words (not checked by Credential Vault):", size: 12, weight: .medium, color: muted)
        says.frame = NSRect(x: 22, y: 144, width: 516, height: 18)
        root.addSubview(says)

        let words = scrollingText(reason.isEmpty ? "(none)" : reason, mono: false)
        words.frame = NSRect(x: 22, y: 72, width: 516, height: 66)
        root.addSubview(words)

        let cancel = NSButton(title: "Cancel", target: self, action: #selector(onCancel))
        cancel.bezelStyle = .rounded
        cancel.keyEquivalent = "\u{1b}"
        cancel.frame = NSRect(x: 282, y: 24, width: 110, height: 28)
        root.addSubview(cancel)

        let next = NSButton(title: "Continue", target: self, action: #selector(onContinue))
        next.bezelStyle = .rounded
        next.frame = NSRect(x: 400, y: 24, width: 138, height: 28)
        root.addSubview(next)
    }

    private func scrollingText(_ text: String, mono: Bool) -> NSScrollView {
        let scroll = NSScrollView(frame: NSRect(x: 0, y: 0, width: 516, height: 100))
        scroll.hasVerticalScroller = true
        scroll.borderType = .bezelBorder
        scroll.drawsBackground = true
        scroll.backgroundColor = fieldBg
        let view = NSTextView(frame: scroll.contentView.bounds)
        view.isEditable = false
        view.isSelectable = true
        view.isRichText = false
        view.drawsBackground = true
        view.backgroundColor = fieldBg
        view.textColor = ink
        view.font = mono ? NSFont.monospacedSystemFont(ofSize: 12, weight: .regular) : NSFont.systemFont(ofSize: 12)
        view.autoresizingMask = [.width]
        view.isVerticallyResizable = true
        view.textContainer?.widthTracksTextView = true
        view.string = text
        scroll.documentView = view
        return scroll
    }

    @objc func onContinue() {
        confirmed = true
        NSApp.stopModal(withCode: .OK)
        close()
    }

    @objc func onCancel() {
        confirmed = false
        NSApp.stopModal(withCode: .cancel)
        close()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        confirmed = false
        NSApp.stopModal(withCode: .cancel)
        return true
    }
}

private func runModal(_ window: NSWindow) {
    ensureApp()
    NSApp.activate(ignoringOtherApps: true)
    window.makeKeyAndOrderFront(nil)
    NSApp.runModal(for: window)
}

@_cdecl("cv_prompt_ask_secret")
public func cv_prompt_ask_secret(
    _ vault: UnsafePointer<CChar>,
    _ plugin: UnsafePointer<CChar>,
    _ reason: UnsafePointer<CChar>,
    _ label: UnsafePointer<CChar>,
    _ token: Int64,
    _ out: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>,
    _ outLen: UnsafeMutablePointer<Int>,
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    let vaultS = String(cString: vault)
    let pluginS = String(cString: plugin)
    let reasonS = String(cString: reason)
    let labelS = String(cString: label)
    var rc: Int32 = 1
    onMain {
        let panel = SecretPanel(vault: vaultS, plugin: pluginS, reason: reasonS, fieldLabel: labelS)
        guard register(token, panel) else {
            rc = 3
            err.pointee = cstr("withdrawn")
            return
        }
        runModal(panel)
        let withdrawnNow = finish(token)
        if withdrawnNow {
            panel.field.stringValue = ""
            rc = 3
            err.pointee = cstr("withdrawn")
            return
        }
        if !panel.accepted {
            panel.field.stringValue = ""
            rc = 2
            err.pointee = cstr("cancelled")
            return
        }
        var data = Data(panel.field.stringValue.utf8)
        panel.field.stringValue = ""
        copyOut(data, out, outLen)
        data.resetBytes(in: 0..<data.count)
        rc = 0
    }
    return rc
}

@_cdecl("cv_prompt_ask_pin")
public func cv_prompt_ask_pin(
    _ reason: UnsafePointer<CChar>,
    _ retries: Int32,
    _ token: Int64,
    _ out: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>,
    _ outLen: UnsafeMutablePointer<Int>,
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    let reasonS = String(cString: reason)
    var rc: Int32 = 1
    onMain {
        let panel = PinPanel(reason: reasonS, retries: retries)
        guard register(token, panel) else {
            rc = 3
            err.pointee = cstr("withdrawn")
            return
        }
        runModal(panel)
        let withdrawnNow = finish(token)
        if withdrawnNow {
            panel.field.stringValue = ""
            rc = 3
            err.pointee = cstr("withdrawn")
            return
        }
        if !panel.accepted {
            panel.field.stringValue = ""
            rc = 2
            err.pointee = cstr("cancelled")
            return
        }
        var data = Data(panel.field.stringValue.utf8)
        panel.field.stringValue = ""
        copyOut(data, out, outLen)
        data.resetBytes(in: 0..<data.count)
        rc = 0
    }
    return rc
}

@_cdecl("cv_prompt_confirm_approval")
public func cv_prompt_confirm_approval(
    _ vault: UnsafePointer<CChar>,
    _ reason: UnsafePointer<CChar>,
    _ method: UnsafePointer<CChar>,
    _ token: Int64,
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    let vaultS = String(cString: vault)
    let reasonS = String(cString: reason)
    let methodS = String(cString: method)
    var rc: Int32 = 1
    onMain {
        let panel = ConfirmPanel(vault: vaultS, reason: reasonS, method: methodS)
        guard register(token, panel) else {
            rc = 3
            err.pointee = cstr("withdrawn")
            return
        }
        runModal(panel)
        if finish(token) {
            rc = 3
            err.pointee = cstr("withdrawn")
            return
        }
        if !panel.accepted {
            rc = 2
            err.pointee = cstr("cancelled")
            return
        }
        rc = 0
    }
    return rc
}

@_cdecl("cv_prompt_show_recovery")
public func cv_prompt_show_recovery(
    _ code: UnsafePointer<CChar>,
    _ token: Int64,
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    let codeS = String(cString: code)
    var rc: Int32 = 1
    onMain {
        let panel = RecoveryShowPanel(code: codeS)
        guard register(token, panel) else {
            rc = 3
            err.pointee = cstr("withdrawn")
            return
        }
        runModal(panel)
        if finish(token) {
            rc = 3
            err.pointee = cstr("withdrawn")
            return
        }
        if panel.confirmed {
            rc = 0
        } else {
            rc = 2
            err.pointee = cstr("cancelled")
        }
    }
    return rc
}

@_cdecl("cv_prompt_check_recovery")
public func cv_prompt_check_recovery(
    _ groupA: Int32,
    _ groupB: Int32,
    _ token: Int64,
    _ outA: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>,
    _ outALen: UnsafeMutablePointer<Int>,
    _ outB: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>,
    _ outBLen: UnsafeMutablePointer<Int>,
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    var rc: Int32 = 1
    onMain {
        let panel = RecoveryCheckPanel(groupA: Int(groupA), groupB: Int(groupB))
        guard register(token, panel) else {
            rc = 3
            err.pointee = cstr("withdrawn")
            return
        }
        runModal(panel)
        if finish(token) {
            panel.fieldA.stringValue = ""
            panel.fieldB.stringValue = ""
            rc = 3
            err.pointee = cstr("withdrawn")
            return
        }
        if !panel.accepted {
            panel.fieldA.stringValue = ""
            panel.fieldB.stringValue = ""
            rc = 2
            err.pointee = cstr("cancelled")
            return
        }
        var dataA = Data(panel.fieldA.stringValue.utf8)
        var dataB = Data(panel.fieldB.stringValue.utf8)
        panel.fieldA.stringValue = ""
        panel.fieldB.stringValue = ""
        copyOut(dataA, outA, outALen)
        copyOut(dataB, outB, outBLen)
        dataA.resetBytes(in: 0..<dataA.count)
        dataB.resetBytes(in: 0..<dataB.count)
        rc = 0
    }
    return rc
}

@_cdecl("cv_prompt_ask_recovery")
public func cv_prompt_ask_recovery(
    _ token: Int64,
    _ out: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>,
    _ outLen: UnsafeMutablePointer<Int>,
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    var rc: Int32 = 1
    onMain {
        let panel = RecoveryAskPanel()
        guard register(token, panel) else {
            rc = 3
            err.pointee = cstr("withdrawn")
            return
        }
        runModal(panel)
        if finish(token) {
            panel.field.stringValue = ""
            rc = 3
            err.pointee = cstr("withdrawn")
            return
        }
        if !panel.accepted {
            panel.field.stringValue = ""
            rc = 2
            err.pointee = cstr("cancelled")
            return
        }
        var data = Data(panel.field.stringValue.utf8)
        panel.field.stringValue = ""
        copyOut(data, out, outLen)
        data.resetBytes(in: 0..<data.count)
        rc = 0
    }
    return rc
}

@_cdecl("cv_prompt_show_pairing")
public func cv_prompt_show_pairing(
    _ name: UnsafePointer<CChar>,
    _ code: UnsafePointer<CChar>,
    _ token: Int64,
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    let nameS = String(cString: name)
    let codeS = String(cString: code)
    var rc: Int32 = 1
    onMain {
        let panel = PairingShowPanel(name: nameS, code: codeS)
        guard register(token, panel) else {
            rc = 3
            err.pointee = cstr("withdrawn")
            return
        }
        runModal(panel)
        if finish(token) {
            rc = 3
            err.pointee = cstr("withdrawn")
            return
        }
        if panel.confirmed {
            rc = 0
        } else {
            rc = 2
            err.pointee = cstr("cancelled")
        }
    }
    return rc
}

@_cdecl("cv_prompt_review_hosts")
public func cv_prompt_review_hosts(
    _ vault: UnsafePointer<CChar>,
    _ plugin: UnsafePointer<CChar>,
    _ hosts: UnsafePointer<CChar>,
    _ reason: UnsafePointer<CChar>,
    _ fingerprint: UnsafePointer<CChar>,
    _ token: Int64,
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    let vaultS = String(cString: vault)
    let pluginS = String(cString: plugin)
    let hostsL = String(cString: hosts).components(separatedBy: "\n")
    let reasonS = String(cString: reason)
    let fpS = String(cString: fingerprint)
    var rc: Int32 = 1
    onMain {
        let panel = HostReviewPanel(vault: vaultS, plugin: pluginS, hosts: hostsL, reason: reasonS, fingerprint: fpS)
        guard register(token, panel) else {
            rc = 3
            err.pointee = cstr("withdrawn")
            return
        }
        runModal(panel)
        if finish(token) {
            rc = 3
            err.pointee = cstr("withdrawn")
            return
        }
        if panel.confirmed {
            rc = 0
        } else {
            rc = 2
            err.pointee = cstr("cancelled")
        }
    }
    return rc
}

@_cdecl("cv_prompt_main_init")
public func cv_prompt_main_init() {
    ensureApp()
    NSApp.setActivationPolicy(.accessory)
}

@_cdecl("cv_prompt_main_run")
public func cv_prompt_main_run() {
    NSApp.run()
}

@_cdecl("cv_prompt_main_stop")
public func cv_prompt_main_stop() {
    NSApp.stop(nil)
    if let event = NSEvent.otherEvent(
        with: .applicationDefined,
        location: .zero,
        modifierFlags: [],
        timestamp: 0,
        windowNumber: 0,
        context: nil,
        subtype: 0,
        data1: 0,
        data2: 0
    ) {
        NSApp.postEvent(event, atStart: true)
    }
}
