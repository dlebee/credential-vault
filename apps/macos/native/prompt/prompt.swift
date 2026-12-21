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

// ---- The app's theme, natively ----------------------------------------
// The PIN window is drawn in Credential Vault's own look: the colour
// tokens of ui/src/tokens.css (dark and light), the fonts of the type
// scale, the app icon, and the step view's buttons. Every colour is
// dynamic, so it resolves against the window's appearance when drawn.

private func hex(_ v: UInt32) -> NSColor {
    NSColor(
        srgbRed: CGFloat((v >> 16) & 0xff) / 255.0,
        green: CGFloat((v >> 8) & 0xff) / 255.0,
        blue: CGFloat(v & 0xff) / 255.0,
        alpha: 1
    )
}

// token is one colour token: its value in the dark theme and in the light.
private func token(_ dark: UInt32, _ light: UInt32) -> NSColor {
    let d = hex(dark), l = hex(light)
    return NSColor(name: nil) { appearance in
        appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? d : l
    }
}

private enum Theme {
    static let surface = token(0x171a1f, 0xffffff)
    static let surfaceRaised = token(0x21262e, 0xeef2f0)
    static let inputBg = token(0x12151a, 0xffffff)
    static let line = token(0x2c333c, 0xd9dfdc)
    static let lineStrong = token(0x4a5462, 0x8f9a95)
    static let ink = token(0xeef2f0, 0x111418)
    static let inkMuted = token(0x9aa5ae, 0x4f5a63)
    static let accent = token(0x5cd699, 0x1f7a52)
    static let onAccent = token(0x0b1f15, 0xffffff)
    static let focus = token(0x6be6a8, 0x1f7a52)
    static let warning = token(0xf2b84b, 0x8a5a00)
    static let warningSoft = token(0x2a2112, 0xfbf0d9)
    static let warningLine = token(0x6b5124, 0xe6c98f)

    // The type scale's families: --font-display ("Space Grotesk", "Inter",
    // system-ui) and --font-sans ("Inter", system-ui), the first installed.
    static func display(_ size: CGFloat, _ weight: NSFont.Weight) -> NSFont {
        family(["Space Grotesk", "Inter"], size, weight)
    }

    static func sans(_ size: CGFloat, _ weight: NSFont.Weight) -> NSFont {
        family(["Inter"], size, weight)
    }

    private static func family(_ names: [String], _ size: CGFloat, _ weight: NSFont.Weight) -> NSFont {
        let system = NSFont.systemFont(ofSize: size, weight: weight)
        for name in names {
            let d = NSFontDescriptor(fontAttributes: [
                .family: name,
                .traits: [NSFontDescriptor.TraitKey.weight: weight],
            ])
            if let f = NSFont(descriptor: d, size: size), f.familyName == name {
                return f
            }
        }
        return system
    }
}

// appAppearance is the theme the user picked in Credential Vault, as the
// main window carries it (webview_darwin.m applyWindowTheme): Aqua for
// light, DarkAqua for dark, nil for "Match the Mac" (follow the system).
// The main window is the one with the "cv.main" toolbar.
private func appAppearance() -> NSAppearance? {
    for w in NSApp.windows where w.toolbar?.identifier == "cv.main" {
        return w.appearance
    }
    return nil
}

private final class FlippedView: NSView {
    override var isFlipped: Bool { true }
}

// ThemeRoot fills the window with the theme's surface, behind the
// transparent title bar too.
private final class ThemeRoot: NSView {
    override var isFlipped: Bool { true }
    override func draw(_ dirtyRect: NSRect) {
        Theme.surface.setFill()
        bounds.fill()
    }
}

// ThemeBox is a rounded box: the field's frame, the tries notice and the
// footer's rule.
private final class ThemeBox: NSView {
    var fill: NSColor?
    var stroke: NSColor?
    var strokeWidth: CGFloat = 1
    var radius: CGFloat = 6
    override var isFlipped: Bool { true }

    override func draw(_ dirtyRect: NSRect) {
        let inset = stroke == nil ? 0 : strokeWidth / 2
        let path = NSBezierPath(roundedRect: bounds.insetBy(dx: inset, dy: inset), xRadius: radius, yRadius: radius)
        if let fill { fill.setFill(); path.fill() }
        if let stroke { stroke.setStroke(); path.lineWidth = strokeWidth; path.stroke() }
    }
}

// ThemeButton is the step view's button: .btn.p (primary: accent fill,
// on-accent text) or .btn.q (quiet: no fill, muted text), 28 pt tall,
// 6 pt corners, 13 pt medium text.
private final class ThemeButton: NSButton {
    enum Kind { case primary, quiet }
    let kind: Kind
    static let height: CGFloat = 28
    static let textFont = Theme.sans(13, .medium)

    init(title: String, kind: Kind, target: AnyObject, action: Selector) {
        self.kind = kind
        super.init(frame: .zero)
        self.title = title
        self.target = target
        self.action = action
        isBordered = false
        setButtonType(.momentaryPushIn)
        font = ThemeButton.textFont
        let w = (title as NSString).size(withAttributes: [.font: ThemeButton.textFont]).width
        setFrameSize(NSSize(width: max(72, ceil(w) + 24), height: ThemeButton.height))
    }

    required init?(coder: NSCoder) { fatalError("not used") }

    override func draw(_ dirtyRect: NSRect) {
        let path = NSBezierPath(roundedRect: bounds, xRadius: 6, yRadius: 6)
        let down = isHighlighted
        let textColor: NSColor
        switch kind {
        case .primary:
            (down ? Theme.accent.blended(withFraction: 0.18, of: .black) ?? Theme.accent : Theme.accent).setFill()
            path.fill()
            textColor = Theme.onAccent
        case .quiet:
            if down {
                Theme.surfaceRaised.setFill()
                path.fill()
            }
            textColor = down ? Theme.ink : Theme.inkMuted
        }
        let attrs: [NSAttributedString.Key: Any] = [.font: ThemeButton.textFont, .foregroundColor: textColor]
        let s = (title as NSString).size(withAttributes: attrs)
        (title as NSString).draw(
            at: NSPoint(x: (bounds.width - s.width) / 2, y: (bounds.height - s.height) / 2),
            withAttributes: attrs
        )
    }
}

private func themedLabel(_ text: String, font: NSFont, color: NSColor, width: CGFloat) -> NSTextField {
    let v = NSTextField(wrappingLabelWithString: text)
    v.font = font
    v.textColor = color
    v.drawsBackground = false
    v.isBezeled = false
    v.isBordered = false
    v.isEditable = false
    v.isSelectable = false
    v.preferredMaxLayoutWidth = width
    let h = v.cell?.cellSize(forBounds: NSRect(x: 0, y: 0, width: width, height: .greatestFiniteMagnitude)).height ?? 18
    v.frame = NSRect(x: 0, y: 0, width: width, height: ceil(h))
    return v
}

// pinTriesLine is what the PIN window says about the key's tries. Each
// wrong PIN costs one; the key says how many are left.
private func pinTriesLine(_ retries: Int32) -> String {
    if retries <= 0 { return "The key checks the PIN; Credential Vault does not keep it." }
    return retries == 1
        ? "1 try left before the key locks its PIN."
        : "\(retries) tries left before the key locks its PIN."
}

// PinPanel asks for a security key's PIN. Like SecretPanel it uses an
// NSSecureTextField and turns Secure Keyboard Entry on while it is key.
// The PIN stays in this native window: it never reaches the web view.
private final class PinPanel: NSPanel, NSWindowDelegate {
    let field = NSSecureTextField(frame: .zero)
    var accepted = false
    private var secureOn = false
    private let fieldBox = ThemeBox()

    static let width: CGFloat = 440
    private static let pad: CGFloat = 24

    init(reason: String, retries: Int32, icon: NSImage? = nil) {
        super.init(
            contentRect: NSRect(x: 0, y: 0, width: PinPanel.width, height: 300),
            styleMask: [.titled, .closable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        title = "Security key PIN"
        titleVisibility = .hidden
        titlebarAppearsTransparent = true
        isMovableByWindowBackground = true
        isFloatingPanel = true
        isReleasedWhenClosed = false
        backgroundColor = Theme.surface
        appearance = appAppearance()
        delegate = self

        let pad = PinPanel.pad
        let inner = PinPanel.width - pad * 2
        let root = ThemeRoot(frame: NSRect(x: 0, y: 0, width: PinPanel.width, height: 300))
        var y: CGFloat = 40 // below the window buttons

        // Header: the app icon, the app's name, the heading.
        let iconView = NSImageView(frame: NSRect(x: pad, y: y, width: 44, height: 44))
        iconView.image = icon ?? NSApp.applicationIconImage
        iconView.imageScaling = .scaleProportionallyUpOrDown
        root.addSubview(iconView)

        let textX = pad + 44 + 14
        let textW = PinPanel.width - textX - pad
        let app = themedLabel("Credential Vault", font: Theme.sans(12, .medium), color: Theme.inkMuted, width: textW)
        app.setFrameOrigin(NSPoint(x: textX, y: y + 2))
        root.addSubview(app)

        let heading = themedLabel("Enter your security key's PIN", font: Theme.display(18, .medium), color: Theme.ink, width: textW)
        heading.setFrameOrigin(NSPoint(x: textX, y: app.frame.maxY + 2))
        root.addSubview(heading)
        y = max(iconView.frame.maxY, heading.frame.maxY) + 16

        let reasonView = themedLabel(reason, font: Theme.sans(13.5, .regular), color: Theme.ink, width: inner)
        reasonView.setFrameOrigin(NSPoint(x: pad, y: y))
        root.addSubview(reasonView)
        y = reasonView.frame.maxY + 16

        // The PIN field, in the UI's .inp box.
        let lbl = themedLabel("PIN", font: Theme.sans(11.5, .medium), color: Theme.inkMuted, width: inner)
        lbl.setFrameOrigin(NSPoint(x: pad, y: y))
        root.addSubview(lbl)
        y = lbl.frame.maxY + 6

        fieldBox.frame = NSRect(x: pad, y: y, width: inner, height: 36)
        fieldBox.fill = Theme.inputBg
        fieldBox.stroke = Theme.lineStrong
        root.addSubview(fieldBox)

        field.font = Theme.sans(15, .regular)
        field.textColor = Theme.ink
        field.isBezeled = false
        field.isBordered = false
        field.drawsBackground = false
        field.focusRingType = .none
        field.placeholderString = ""
        field.setAccessibilityLabel("Security key PIN")
        let fh = ceil(field.cell?.cellSize.height ?? 20)
        field.frame = NSRect(x: 12, y: (36 - fh) / 2, width: inner - 24, height: fh)
        fieldBox.addSubview(field)
        y = fieldBox.frame.maxY + 12

        // How many tries the key has left: a warning notice when few are.
        let triesText = pinTriesLine(retries)
        if retries > 0 && retries <= 3 {
            let tries = themedLabel(triesText, font: Theme.sans(12.5, .medium), color: Theme.warning, width: inner - 24)
            let notice = ThemeBox(frame: NSRect(x: pad, y: y, width: inner, height: tries.frame.height + 14))
            notice.fill = Theme.warningSoft
            notice.stroke = Theme.warningLine
            notice.radius = 8
            tries.setFrameOrigin(NSPoint(x: 12, y: 7))
            notice.addSubview(tries)
            root.addSubview(notice)
            y = notice.frame.maxY
        } else {
            let tries = themedLabel(triesText, font: Theme.sans(12.5, .regular), color: Theme.inkMuted, width: inner)
            tries.setFrameOrigin(NSPoint(x: pad, y: y))
            root.addSubview(tries)
            y = tries.frame.maxY
        }
        y += 20

        // Footer: a rule, who drew the window, and the step view's buttons.
        let rule = ThemeBox(frame: NSRect(x: 0, y: y, width: PinPanel.width, height: 1))
        rule.fill = Theme.line
        rule.radius = 0
        root.addSubview(rule)
        y += 1 + 14

        let ok = ThemeButton(title: "Continue", kind: .primary, target: self, action: #selector(onContinue))
        ok.keyEquivalent = "\r"
        ok.setFrameOrigin(NSPoint(x: PinPanel.width - pad - ok.frame.width, y: y))
        root.addSubview(ok)

        let cancel = ThemeButton(title: "Cancel", kind: .quiet, target: self, action: #selector(onCancel))
        cancel.keyEquivalent = "\u{1b}"
        cancel.setFrameOrigin(NSPoint(x: ok.frame.minX - 8 - cancel.frame.width, y: y))
        root.addSubview(cancel)

        let lock = NSImageView(frame: NSRect(x: pad, y: y + 7, width: 13, height: 14))
        if let img = NSImage(systemSymbolName: "lock.fill", accessibilityDescription: nil) {
            lock.image = img.withSymbolConfiguration(.init(pointSize: 11, weight: .medium))
            lock.contentTintColor = Theme.accent
        }
        root.addSubview(lock)
        let noteW = cancel.frame.minX - pad - 19 - 8
        let note = themedLabel("Drawn by Credential Vault", font: Theme.sans(11.5, .regular), color: Theme.inkMuted, width: noteW)
        note.setFrameOrigin(NSPoint(x: pad + 19, y: y + (ThemeButton.height - note.frame.height) / 2))
        root.addSubview(note)
        y += ThemeButton.height + 16

        root.setFrameSize(NSSize(width: PinPanel.width, height: y))
        setContentSize(root.frame.size)
        contentView = root
        center()
        initialFirstResponder = field
    }

    private func setFocused(_ on: Bool) {
        fieldBox.stroke = on ? Theme.focus : Theme.lineStrong
        fieldBox.strokeWidth = on ? 2 : 1
        fieldBox.needsDisplay = true
    }

    func windowDidBecomeKey(_ notification: Notification) {
        enableSecure()
        makeFirstResponder(field)
        setFocused(true)
    }

    func windowDidResignKey(_ notification: Notification) {
        disableSecure()
        setFocused(false)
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

// cv_prompt_pin_snapshot draws the PIN window to a PNG without showing it:
// the window is built but never ordered on screen. theme is 1 for light,
// 2 for dark, otherwise the app's. The field holds a stand-in so its dots
// show; nothing typed is involved. For the layout test (go test -tags
// render). Returns 0, or 1 when the image cannot be made or written.
@_cdecl("cv_prompt_pin_snapshot")
public func cv_prompt_pin_snapshot(
    _ reason: UnsafePointer<CChar>,
    _ retries: Int32,
    _ theme: Int32,
    _ iconPath: UnsafePointer<CChar>,
    _ outPath: UnsafePointer<CChar>,
    _ width: UnsafeMutablePointer<Double>,
    _ height: UnsafeMutablePointer<Double>
) -> Int32 {
    let reasonS = String(cString: reason)
    let iconS = String(cString: iconPath)
    let outS = String(cString: outPath)
    var rc: Int32 = 1
    onMain {
        ensureApp()
        let icon = iconS.isEmpty ? nil : NSImage(contentsOfFile: iconS)
        let panel = PinPanel(reason: reasonS, retries: retries, icon: icon)
        if theme == 1 { panel.appearance = NSAppearance(named: .aqua) }
        if theme == 2 { panel.appearance = NSAppearance(named: .darkAqua) }
        panel.field.stringValue = "000000"
        guard let view = panel.contentView else { return }
        width.pointee = Double(view.bounds.width)
        height.pointee = Double(view.bounds.height)
        guard let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
        let appearance = panel.appearance ?? NSApp.effectiveAppearance
        appearance.performAsCurrentDrawingAppearance {
            view.cacheDisplay(in: view.bounds, to: rep)
        }
        panel.field.stringValue = ""
        panel.close()
        guard let png = rep.representation(using: .png, properties: [:]) else { return }
        do {
            try png.write(to: URL(fileURLWithPath: outS))
            rc = 0
        } catch {
            rc = 1
        }
    }
    return rc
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
