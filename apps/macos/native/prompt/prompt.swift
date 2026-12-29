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

// ---- The app's theme, natively ----------------------------------------
// Every window in this file is drawn in Credential Vault's own look, from
// this one place: the colour tokens of ui/src/tokens.css (dark and light),
// the fonts of the type scale, the app icon in a header, the step view's
// buttons, and the "Drawn by Credential Vault" line. A window builds its
// content with ThemeSheet and gets all of it. Every colour is dynamic, so
// it resolves against the window's appearance when drawn.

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

// The logo (src/macos/app/icon/logo.svg), tinted where it is shown.
private let logoSVG = """
<svg xmlns="http://www.w3.org/2000/svg" width="64" height="64" viewBox="0 0 64 64" fill="#000"><path d="M19 21.92V16a13 13 0 0 1 26 0V21.92A23.5 23.5 0 0 0 39 19.07V16a7 7 0 0 0 -14 0V19.07A23.5 23.5 0 0 0 19 21.92Z"/><path d="M52.12 35.5H43.96A3.5 3.5 0 0 0 37.455 33.27L32 42.9L26.545 33.27A3.5 3.5 0 0 0 20.455 36.73L28.955 51.73A3.5 3.5 0 0 0 35.045 51.73L38.29 46H52.51A21 21 0 1 1 52.12 35.5Z"/></svg>
"""

private enum Theme {
    static let surface = token(0x171a1f, 0xffffff)
    static let surfaceRaised = token(0x21262e, 0xeef2f0)
    static let inputBg = token(0x12151a, 0xffffff)
    static let codeBg = token(0x0e1114, 0xeef2f0)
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
    // --font-mono is the system's monospaced font.
    static func display(_ size: CGFloat, _ weight: NSFont.Weight) -> NSFont {
        family(["Space Grotesk", "Inter"], size, weight)
    }

    static func sans(_ size: CGFloat, _ weight: NSFont.Weight) -> NSFont {
        family(["Inter"], size, weight)
    }

    static func mono(_ size: CGFloat, _ weight: NSFont.Weight) -> NSFont {
        NSFont.monospacedSystemFont(ofSize: size, weight: weight)
    }

    private static func family(_ names: [String], _ size: CGFloat, _ weight: NSFont.Weight) -> NSFont {
        for name in names {
            let d = NSFontDescriptor(fontAttributes: [
                .family: name,
                .traits: [NSFontDescriptor.TraitKey.weight: weight],
            ])
            if let f = NSFont(descriptor: d, size: size), f.familyName == name {
                return f
            }
        }
        return NSFont.systemFont(ofSize: size, weight: weight)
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

// snapshotIcon stands in for the app icon when a window is drawn to an
// image by a test binary, which has no icon of its own.
private var snapshotIcon: NSImage?

// themeStyle is every themed window's style: a title bar (for the close
// button) that the theme's surface shows through.
private let themeStyle: NSWindow.StyleMask = [.titled, .closable, .fullSizeContentView]

// themePanel sets up a window built with themeStyle: floating, its title
// kept for accessibility but not drawn, in the app's theme.
/// centerOverMain puts a secure window in the middle of the app's main window
/// (on the same screen), after its size is known. NSWindow.center() would put
/// it in the upper third of whichever screen it picks. With no visible main
/// window it falls back to the middle of the main screen.
func centerOverMain(_ panel: NSWindow) {
    let main = NSApp.windows.first { $0 !== panel && !($0 is NSPanel) && $0.isVisible && !$0.isMiniaturized }
    let size = panel.frame.size
    var frame: NSRect
    var visible: NSRect
    if let m = main {
        frame = m.frame
        visible = (m.screen ?? NSScreen.main)?.visibleFrame ?? frame
    } else {
        let screen = NSScreen.main ?? NSScreen.screens.first
        visible = screen?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        frame = visible
    }
    var origin = NSPoint(x: frame.midX - size.width / 2, y: frame.midY - size.height / 2)
    // Keep it fully on that screen.
    origin.x = min(max(origin.x, visible.minX), visible.maxX - size.width)
    origin.y = min(max(origin.y, visible.minY), visible.maxY - size.height)
    panel.setFrameOrigin(origin)
}

private func themePanel(_ p: NSPanel, title: String) {
    p.title = title
    p.titleVisibility = .hidden
    p.titlebarAppearsTransparent = true
    p.isMovableByWindowBackground = true
    p.isFloatingPanel = true
    p.isReleasedWhenClosed = false
    p.backgroundColor = Theme.surface
    p.appearance = appAppearance()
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

// ThemeBox is a rounded box: a field's frame, a notice, a code block, the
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

// ThemeButton is the step view's button, 28 pt tall with 6 pt corners and
// 13 pt medium text: .btn.p (primary: accent fill, on-accent text), .btn
// (secondary: raised fill, strong line) or .btn.q (quiet: muted text).
// Disabled, it is drawn at 45%.
private final class ThemeButton: NSButton {
    enum Kind { case primary, secondary, quiet }
    let kind: Kind
    static let height: CGFloat = 28
    static let textFont = Theme.sans(13, .medium)

    init(_ title: String, _ kind: Kind, target: AnyObject? = nil, action: Selector? = nil) {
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

    override var isEnabled: Bool {
        didSet { needsDisplay = true }
    }

    override func draw(_ dirtyRect: NSRect) {
        let down = isHighlighted && isEnabled
        let path = NSBezierPath(roundedRect: bounds.insetBy(dx: 0.5, dy: 0.5), xRadius: 6, yRadius: 6)
        var textColor: NSColor
        switch kind {
        case .primary:
            (down ? Theme.accent.blended(withFraction: 0.18, of: .black) ?? Theme.accent : Theme.accent).setFill()
            path.fill()
            textColor = Theme.onAccent
        case .secondary:
            (down ? Theme.line : Theme.surfaceRaised).setFill()
            path.fill()
            Theme.lineStrong.setStroke()
            path.lineWidth = 1
            path.stroke()
            textColor = Theme.ink
        case .quiet:
            if down {
                Theme.surfaceRaised.setFill()
                path.fill()
            }
            textColor = down ? Theme.ink : Theme.inkMuted
        }
        if !isEnabled {
            textColor = textColor.withAlphaComponent(0.45)
        }
        let attrs: [NSAttributedString.Key: Any] = [.font: ThemeButton.textFont, .foregroundColor: textColor]
        let s = (title as NSString).size(withAttributes: attrs)
        (title as NSString).draw(
            at: NSPoint(x: (bounds.width - s.width) / 2, y: (bounds.height - s.height) / 2),
            withAttributes: attrs
        )
        if !isEnabled, kind != .quiet {
            Theme.surface.withAlphaComponent(0.55).setFill()
            path.fill()
        }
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

// ThemeSheet lays out a themed window from the top down: the header with
// the app icon, text, fields in the UI's .inp box, notices, any other
// view, and the footer with the provenance line and the buttons. install
// sizes the window to its content. Fields' boxes take the focus colour
// while their field is being typed in.
private final class ThemeSheet {
    static let pad: CGFloat = 24
    static let fieldHeight: CGFloat = 36
    let width: CGFloat
    let root: ThemeRoot
    private(set) var y: CGFloat = 40 // below the window buttons
    private var fields: [(NSTextField, ThemeBox)] = []
    private var observer: NSObjectProtocol?

    var inner: CGFloat { width - 2 * ThemeSheet.pad }

    init(width: CGFloat) {
        self.width = width
        root = ThemeRoot(frame: NSRect(x: 0, y: 0, width: width, height: 100))
    }

    deinit {
        if let observer { NotificationCenter.default.removeObserver(observer) }
    }

    func gap(_ g: CGFloat) { y += g }

    // header is the app icon, "Credential Vault", the heading and an
    // optional line under it (such as the vault).
    func header(_ heading: String, sub: String? = nil) {
        let pad = ThemeSheet.pad
        let icon = NSImageView(frame: NSRect(x: pad, y: y, width: 44, height: 44))
        icon.image = snapshotIcon ?? NSApp.applicationIconImage
        icon.imageScaling = .scaleProportionallyUpOrDown
        root.addSubview(icon)

        let x = pad + 44 + 14
        let w = width - x - pad
        let app = themedLabel("Credential Vault", font: Theme.sans(12, .medium), color: Theme.inkMuted, width: w)
        app.setFrameOrigin(NSPoint(x: x, y: y + 2))
        root.addSubview(app)
        let head = themedLabel(heading, font: Theme.display(18, .medium), color: Theme.ink, width: w)
        head.setFrameOrigin(NSPoint(x: x, y: app.frame.maxY + 2))
        root.addSubview(head)
        var bottom = head.frame.maxY
        if let sub, !sub.isEmpty {
            let s = themedLabel(sub, font: Theme.sans(12.5, .regular), color: Theme.inkMuted, width: w)
            s.setFrameOrigin(NSPoint(x: x, y: bottom + 2))
            root.addSubview(s)
            bottom = s.frame.maxY
        }
        y = max(icon.frame.maxY, bottom) + 16
    }

    // text is a wrapping paragraph across the window. minHeight keeps room
    // for it (the confirmation's reason box).
    @discardableResult
    func text(_ s: String, font: NSFont = Theme.sans(13.5, .regular), color: NSColor = Theme.ink, minHeight: CGFloat = 0, after: CGFloat = 12) -> NSTextField {
        let v = themedLabel(s, font: font, color: color, width: inner)
        v.frame = NSRect(x: ThemeSheet.pad, y: y, width: inner, height: max(v.frame.height, minHeight))
        root.addSubview(v)
        y = v.frame.maxY + after
        return v
    }

    func label(_ s: String) {
        text(s, font: Theme.sans(11.5, .medium), color: Theme.inkMuted, after: 6)
    }

    // fieldBox puts f in the UI's .inp box at x on the current line.
    @discardableResult
    func fieldBox(_ f: NSTextField, x: CGFloat, width w: CGFloat, mono: Bool = false, placeholder: String = "") -> ThemeBox {
        let box = ThemeBox(frame: NSRect(x: x, y: y, width: w, height: ThemeSheet.fieldHeight))
        box.fill = Theme.inputBg
        box.stroke = Theme.lineStrong
        f.font = mono ? Theme.mono(15, .regular) : Theme.sans(15, .regular)
        f.textColor = Theme.ink
        f.isBezeled = false
        f.isBordered = false
        f.drawsBackground = false
        f.focusRingType = .none
        f.isEditable = true
        f.isSelectable = true
        f.placeholderAttributedString = NSAttributedString(string: placeholder, attributes: [
            .font: Theme.sans(14, .regular), .foregroundColor: Theme.inkMuted,
        ])
        let fh = ceil(f.cell?.cellSize.height ?? 20)
        f.frame = NSRect(x: 12, y: (ThemeSheet.fieldHeight - fh) / 2, width: w - 24, height: fh)
        box.addSubview(f)
        root.addSubview(box)
        fields.append((f, box))
        return box
    }

    func field(_ f: NSTextField, mono: Bool = false, placeholder: String = "") {
        fieldBox(f, x: ThemeSheet.pad, width: inner, mono: mono, placeholder: placeholder)
        y += ThemeSheet.fieldHeight + 12
    }

    // fieldRow is labelled fields side by side.
    func fieldRow(_ items: [(String, NSTextField)], mono: Bool = false) {
        let n = CGFloat(items.count)
        let gapX: CGFloat = 16
        let w = (inner - gapX * (n - 1)) / n
        let top = y
        for (i, item) in items.enumerated() {
            let x = ThemeSheet.pad + CGFloat(i) * (w + gapX)
            let l = themedLabel(item.0, font: Theme.sans(11.5, .medium), color: Theme.inkMuted, width: w)
            l.setFrameOrigin(NSPoint(x: x, y: top))
            root.addSubview(l)
            y = l.frame.maxY + 6
            fieldBox(item.1, x: x, width: w, mono: mono)
            y = top
        }
        y = top + 15 + 6 + ThemeSheet.fieldHeight + 12
    }

    // notice is the UI's warning status box.
    func notice(_ s: String) {
        let t = themedLabel(s, font: Theme.sans(12.5, .medium), color: Theme.warning, width: inner - 24)
        let box = ThemeBox(frame: NSRect(x: ThemeSheet.pad, y: y, width: inner, height: t.frame.height + 14))
        box.fill = Theme.warningSoft
        box.stroke = Theme.warningLine
        box.radius = 8
        t.setFrameOrigin(NSPoint(x: 12, y: 7))
        box.addSubview(t)
        root.addSubview(box)
        y = box.frame.maxY + 12
    }

    // place adds any view across the window at the current line.
    func place(_ v: NSView, height: CGFloat, after: CGFloat = 12) {
        v.frame = NSRect(x: ThemeSheet.pad, y: y, width: v is ThemeButton ? v.frame.width : inner, height: height)
        root.addSubview(v)
        y += height + after
    }

    // codeBox is the UI's code block: a rounded --code-bg box.
    func codeBox(height: CGFloat) -> ThemeBox {
        let box = ThemeBox()
        box.fill = Theme.codeBg
        box.stroke = Theme.line
        box.radius = 8
        place(box, height: height)
        return box
    }

    // scrollingText is read-only, selectable text in a field box that
    // scrolls: a plugin's addresses or words.
    func scrollingText(_ s: String, mono: Bool, height: CGFloat, after: CGFloat = 12) {
        let box = ThemeBox()
        box.fill = Theme.inputBg
        box.stroke = Theme.line
        place(box, height: height, after: after)
        let scroll = NSScrollView(frame: box.bounds.insetBy(dx: 1, dy: 4))
        scroll.hasVerticalScroller = true
        scroll.borderType = .noBorder
        scroll.drawsBackground = false
        let view = NSTextView(frame: scroll.contentView.bounds)
        view.isEditable = false
        view.isSelectable = true
        view.isRichText = false
        view.drawsBackground = false
        view.textColor = Theme.ink
        view.font = mono ? Theme.mono(12, .regular) : Theme.sans(12.5, .regular)
        view.textContainerInset = NSSize(width: 8, height: 2)
        view.autoresizingMask = [.width]
        view.isVerticallyResizable = true
        view.textContainer?.widthTracksTextView = true
        view.string = s
        scroll.documentView = view
        box.addSubview(scroll)
    }

    // footer is a rule, the lock and provenance line, and the buttons,
    // right-aligned in the order given.
    func footer(_ buttons: [ThemeButton], provenance: String = "Drawn by Credential Vault", leading: ThemeButton? = nil) {
        let pad = ThemeSheet.pad
        y += 8
        let rule = ThemeBox(frame: NSRect(x: 0, y: y, width: width, height: 1))
        rule.fill = Theme.line
        rule.radius = 0
        root.addSubview(rule)
        y += 1 + 14

        var x = width - pad
        for b in buttons.reversed() {
            x -= b.frame.width
            b.setFrameOrigin(NSPoint(x: x, y: y))
            root.addSubview(b)
            x -= 8
        }
        if let lead = leading {
            // An extra button at the left of the same row; the provenance
            // line then sits on its own row below.
            lead.setFrameOrigin(NSPoint(x: pad, y: y))
            root.addSubview(lead)
            y += ThemeButton.height + 12
            x = width - pad
        }
        let noteX = pad + 19
        let note = themedLabel(provenance, font: Theme.sans(11.5, .regular), color: Theme.inkMuted, width: max(120, x - noteX))
        let rowH = max(ThemeButton.height, note.frame.height)
        note.setFrameOrigin(NSPoint(x: noteX, y: y + (rowH - note.frame.height) / 2))
        root.addSubview(note)
        let lock = NSImageView(frame: NSRect(x: pad - 1, y: y + (rowH - 16) / 2, width: 16, height: 16))
        if let img = NSImage(data: Data(logoSVG.utf8)) {
            img.isTemplate = true
            lock.image = img
            lock.contentTintColor = Theme.accent
        }
        root.addSubview(lock)
        y += rowH + 16
    }

    // install makes this the window's content, sized to it, and keeps the
    // fields' boxes in step with which field is being typed in.
    func install(in panel: NSPanel) {
        root.setFrameSize(NSSize(width: width, height: y))
        panel.setContentSize(root.frame.size)
        panel.contentView = root
        centerOverMain(panel)
        observer = NotificationCenter.default.addObserver(
            forName: NSWindow.didUpdateNotification, object: panel, queue: nil
        ) { [weak self, weak panel] _ in
            guard let self, let panel else { return }
            self.refreshFocus(panel)
        }
    }

    func refreshFocus(_ panel: NSWindow) {
        let responder = panel.firstResponder
        for (f, box) in fields {
            let typing = panel.isKeyWindow && (responder === f || ((responder as? NSText)?.delegate as AnyObject?) === f)
            let stroke = typing ? Theme.focus : Theme.lineStrong
            let width: CGFloat = typing ? 2 : 1
            if box.stroke !== stroke || box.strokeWidth != width {
                box.stroke = stroke
                box.strokeWidth = width
                box.needsDisplay = true
            }
        }
    }
}

// SecureInput turns Secure Keyboard Entry on while a window is key, for
// the windows where something secret is typed.
private struct SecureInput {
    private var on = false

    mutating func enable() {
        if !on {
            EnableSecureEventInput()
            on = true
        }
    }

    mutating func disable() {
        if on {
            DisableSecureEventInput()
            on = false
        }
    }
}

// ---- The windows --------------------------------------------------------

// SecretPanel asks for a plugin's secret (a token, a password). The value
// is typed in an NSSecureTextField with Secure Keyboard Entry on while
// the window is key.
private final class SecretPanel: NSPanel, NSWindowDelegate {
    let field = NSSecureTextField(frame: .zero)
    var accepted = false
    private var secure = SecureInput()
    private var themeSheet: ThemeSheet?

    init(vault: String, plugin: String, reason: String, fieldLabel: String, hint: String = "") {
        super.init(contentRect: NSRect(x: 0, y: 0, width: 480, height: 300), styleMask: themeStyle, backing: .buffered, defer: false)
        themePanel(self, title: "\(plugin) wants a \(fieldLabel)")
        delegate = self

        let s = ThemeSheet(width: 480)
        s.header("\(plugin) wants a \(fieldLabel)", sub: "For vault \(vault)")
        s.text(reason, after: 16)
        s.label(fieldLabel)
        field.setAccessibilityLabel(fieldLabel)
        s.field(field, placeholder: hint)
        s.footer([
            ThemeButton("Cancel", .quiet, target: self, action: #selector(onCancel)),
            ThemeButton("Save to \(vault)", .primary, target: self, action: #selector(onSave)),
        ], provenance: "Drawn by Credential Vault, not by the plugin")
        s.root.subviews.compactMap { $0 as? ThemeButton }.forEach {
            $0.keyEquivalent = $0.kind == .primary ? "\r" : "\u{1b}"
        }
        s.install(in: self)
        themeSheet = s
        initialFirstResponder = field
    }

    func windowDidBecomeKey(_ notification: Notification) {
        secure.enable()
        makeFirstResponder(field)
    }

    func windowDidResignKey(_ notification: Notification) { secure.disable() }
    func windowWillClose(_ notification: Notification) { secure.disable() }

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
// Three or fewer tries left show as a warning.
private final class PinPanel: NSPanel, NSWindowDelegate {
    let field = NSSecureTextField(frame: .zero)
    var accepted = false
    private var secure = SecureInput()
    private var themeSheet: ThemeSheet?

    init(reason: String, retries: Int32) {
        super.init(contentRect: NSRect(x: 0, y: 0, width: 440, height: 300), styleMask: themeStyle, backing: .buffered, defer: false)
        themePanel(self, title: "Security key PIN")
        delegate = self

        let s = ThemeSheet(width: 440)
        s.header("Enter your security key's PIN")
        s.text(reason, after: 16)
        s.label("PIN")
        field.setAccessibilityLabel("Security key PIN")
        s.field(field)
        if retries > 0 && retries <= 3 {
            s.notice(pinTriesLine(retries))
        } else {
            s.text(pinTriesLine(retries), font: Theme.sans(12.5, .regular), color: Theme.inkMuted)
        }
        let cancel = ThemeButton("Cancel", .quiet, target: self, action: #selector(onCancel))
        cancel.keyEquivalent = "\u{1b}"
        let ok = ThemeButton("Continue", .primary, target: self, action: #selector(onContinue))
        ok.keyEquivalent = "\r"
        s.footer([cancel, ok])
        s.install(in: self)
        themeSheet = s
        initialFirstResponder = field
    }

    func windowDidBecomeKey(_ notification: Notification) {
        secure.enable()
        makeFirstResponder(field)
    }

    func windowDidResignKey(_ notification: Notification) { secure.disable() }
    func windowWillClose(_ notification: Notification) { secure.disable() }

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
// character limit is shown whole, word for word. panelHeight is for a
// window with a vault line; the render test checks it against the window.
private let confirmWidth: CGFloat = 460
private let confirmReasonFont = Theme.sans(13.5, .regular)
private let confirmReasonWidth: CGFloat = confirmWidth - 2 * ThemeSheet.pad
private let confirmFixedHeight: CGFloat = 215 // header, follow-up line and footer

private func confirmLayout(_ reason: String) -> (reasonHeight: CGFloat, panelHeight: CGFloat) {
    let measured = (reason as NSString).boundingRect(
        with: NSSize(width: confirmReasonWidth - 6, height: .greatestFiniteMagnitude),
        options: [.usesLineFragmentOrigin, .usesFontLeading],
        attributes: [.font: confirmReasonFont]
    )
    let rh = max(58, ceil(measured.height) + 8)
    return (rh, confirmFixedHeight + rh)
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
    private var themeSheet: ThemeSheet?

    init(vault: String, reason: String, method: String) {
        super.init(contentRect: NSRect(x: 0, y: 0, width: confirmWidth, height: 300), styleMask: themeStyle, backing: .buffered, defer: false)
        themePanel(self, title: "Approve with your \(method)")
        delegate = self

        let s = ThemeSheet(width: confirmWidth)
        s.header("Approve with your \(method)", sub: vault.isEmpty ? nil : "For vault \(vault)")
        let r = s.text(reason, font: confirmReasonFont, minHeight: confirmLayout(reason).reasonHeight, after: 8)
        r.preferredMaxLayoutWidth = confirmReasonWidth
        s.text("After Continue, Credential Vault asks your \(method).", font: Theme.sans(12.5, .regular), color: Theme.inkMuted)
        let cancel = ThemeButton("Cancel", .quiet, target: self, action: #selector(onCancel))
        cancel.keyEquivalent = "\u{1b}"
        s.footer([cancel, ThemeButton("Continue", .primary, target: self, action: #selector(onContinue))])
        s.install(in: self)
        themeSheet = s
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

// RecoveryShowPanel shows the 12 recovery words once, hidden until Show,
// with Copy and Continue after the person says they wrote them down.
private final class RecoveryShowPanel: NSPanel, NSWindowDelegate {
    var confirmed = false
    private let code: String
    private let words: [String]
    private var cells: [NSTextField] = []
    private let showBtn = ThemeButton("Show (make sure no one is watching)", .secondary)
    private let saved = NSButton(checkboxWithTitle: "I've written it down somewhere that isn't this Mac", target: nil, action: nil)
    private let copy = ThemeButton("Copy", .quiet)
    private let done = ThemeButton("Continue", .primary)
    private var revealed = false
    private var themeSheet: ThemeSheet?

    init(code: String) {
        self.code = code
        self.words = code.split(whereSeparator: { $0 == " " }).map(String.init)
        super.init(contentRect: NSRect(x: 0, y: 0, width: 560, height: 420), styleMask: themeStyle, backing: .buffered, defer: false)
        themePanel(self, title: "Recovery words")
        delegate = self

        let s = ThemeSheet(width: 560)
        s.header("Write down your 12 recovery words")
        s.text("If your unlock methods no longer open your vaults, these words bring them back. They open vaults without any of them, so keep them off this Mac: on paper, or in a password manager on your phone. Write them in order. They are shown once and are not stored.", color: Theme.inkMuted, after: 14)

        let grid = s.codeBox(height: 112)
        let cols = 3
        let rows = 4
        let cellW = (s.inner - 24) / CGFloat(cols)
        for i in 0..<12 {
            let col = i / rows
            let row = i % rows
            let y = 12 + CGFloat(row) * 22
            let num = NSTextField(labelWithString: "\(i + 1).")
            num.font = Theme.sans(12, .regular)
            num.textColor = Theme.inkMuted
            num.alignment = .right
            num.frame = NSRect(x: 12 + CGFloat(col) * cellW, y: y + 1, width: 26, height: 18)
            grid.addSubview(num)
            let cell = NSTextField(labelWithString: "•••••")
            cell.font = Theme.mono(15, .medium)
            cell.textColor = Theme.ink
            cell.frame = NSRect(x: 12 + CGFloat(col) * cellW + 32, y: y, width: cellW - 36, height: 20)
            grid.addSubview(cell)
            cells.append(cell)
        }

        showBtn.target = self
        showBtn.action = #selector(onShow)
        s.place(showBtn, height: ThemeButton.height, after: 10)

        saved.target = self
        saved.action = #selector(onSaved)
        saved.attributedTitle = NSAttributedString(string: saved.title, attributes: [
            .font: Theme.sans(13, .regular), .foregroundColor: Theme.ink,
        ])
        saved.isEnabled = false
        s.place(saved, height: 22, after: 4)

        copy.target = self
        copy.action = #selector(onCopy)
        copy.isEnabled = false
        done.target = self
        done.action = #selector(onDone)
        done.keyEquivalent = "\r"
        done.isEnabled = false
        s.footer([copy, done])
        s.install(in: self)
        themeSheet = s
    }

    @objc func onShow() {
        revealed = true
        for (i, cell) in cells.enumerated() {
            cell.stringValue = i < words.count ? words[i] : ""
        }
        showBtn.isEnabled = false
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

// RecoveryCheckPanel asks for two of the recovery words, from the
// person's copy, with Secure Keyboard Entry on while it is key.
private final class RecoveryCheckPanel: NSPanel, NSWindowDelegate {
    let fieldA = NSTextField(frame: .zero)
    let fieldB = NSTextField(frame: .zero)
    var accepted = false
    var skipped = false
    private var secure = SecureInput()
    private var themeSheet: ThemeSheet?

    // skipLabel, when not empty, adds a quiet button at the left of the
    // button row that skips the check (the caller decides what that means:
    // only test builds pass a label).
    init(groupA: Int, groupB: Int, skipLabel: String = "") {
        super.init(contentRect: NSRect(x: 0, y: 0, width: 520, height: 300), styleMask: themeStyle, backing: .buffered, defer: false)
        themePanel(self, title: "Check your backup")
        delegate = self

        let s = ThemeSheet(width: 520)
        s.header("Check your backup")
        s.text("Type two of the words from your copy, not from memory. A wrong answer means starting over with new words, so nothing half-saved is left.", color: Theme.inkMuted, after: 16)
        s.fieldRow([("Word \(groupA)", fieldA), ("Word \(groupB)", fieldB)], mono: true)
        let cancel = ThemeButton("Cancel", .quiet, target: self, action: #selector(onCancel))
        cancel.keyEquivalent = "\u{1b}"
        let ok = ThemeButton("Confirm", .primary, target: self, action: #selector(onOK))
        ok.keyEquivalent = "\r"
        var lead: ThemeButton? = nil
        if !skipLabel.isEmpty {
            lead = ThemeButton(skipLabel, .quiet, target: self, action: #selector(onSkip))
        }
        s.footer([cancel, ok], leading: lead)
        s.install(in: self)
        themeSheet = s
        initialFirstResponder = fieldA
    }

    func windowDidBecomeKey(_ notification: Notification) {
        secure.enable()
        makeFirstResponder(fieldA)
    }

    func windowDidResignKey(_ notification: Notification) { secure.disable() }
    func windowWillClose(_ notification: Notification) { secure.disable() }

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

    @objc func onSkip() {
        accepted = false
        skipped = true
        NSApp.stopModal(withCode: .OK)
        close()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        accepted = false
        NSApp.stopModal(withCode: .cancel)
        return true
    }
}

// RecoveryAskPanel asks for all 12 recovery words to recover the vaults,
// with Secure Keyboard Entry on while it is key.
private final class RecoveryAskPanel: NSPanel, NSWindowDelegate {
    let field = NSTextField(frame: .zero)
    var accepted = false
    private var secure = SecureInput()
    private var themeSheet: ThemeSheet?

    init() {
        super.init(contentRect: NSRect(x: 0, y: 0, width: 520, height: 240), styleMask: themeStyle, backing: .buffered, defer: false)
        themePanel(self, title: "Recover vaults")
        delegate = self

        let s = ThemeSheet(width: 520)
        s.header("Enter your 12 recovery words")
        s.text("In order, separated by spaces. The first four letters of each word are enough.", color: Theme.inkMuted, after: 14)
        field.setAccessibilityLabel("Recovery words")
        s.field(field, placeholder: "word1 word2 word3 … word12")
        let cancel = ThemeButton("Cancel", .quiet, target: self, action: #selector(onCancel))
        cancel.keyEquivalent = "\u{1b}"
        let ok = ThemeButton("Recover", .primary, target: self, action: #selector(onOK))
        ok.keyEquivalent = "\r"
        s.footer([cancel, ok])
        s.install(in: self)
        themeSheet = s
        initialFirstResponder = field
    }

    func windowDidBecomeKey(_ notification: Notification) {
        secure.enable()
        makeFirstResponder(field)
    }

    func windowDidResignKey(_ notification: Notification) { secure.disable() }
    func windowWillClose(_ notification: Notification) { secure.disable() }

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

// PairingShowPanel shows an MCP pairing code once, with Copy and Continue.
private final class PairingShowPanel: NSPanel, NSWindowDelegate {
    var confirmed = false
    private let code: String
    private let codeView = NSTextField(labelWithString: "")
    private var themeSheet: ThemeSheet?

    init(name: String, code: String) {
        self.code = code
        super.init(contentRect: NSRect(x: 0, y: 0, width: 560, height: 300), styleMask: themeStyle, backing: .buffered, defer: false)
        themePanel(self, title: "Pairing code")
        delegate = self

        let s = ThemeSheet(width: 560)
        s.header("Pairing code for \(name)")
        s.text("Copy this code into the app you are pairing. For Claude Code, use Add to Claude Code instead: the code then never leaves this Mac's pairing file. Reveal code in Settings → MCP shows it again after your approval.", color: Theme.inkMuted, after: 14)

        let box = s.codeBox(height: 44)
        codeView.font = Theme.mono(13, .medium)
        codeView.textColor = Theme.ink
        codeView.alignment = .center
        codeView.drawsBackground = false
        codeView.isBezeled = false
        codeView.lineBreakMode = .byTruncatingMiddle
        codeView.stringValue = code
        let ch = ceil(codeView.cell?.cellSize.height ?? 18)
        codeView.frame = NSRect(x: 12, y: (44 - ch) / 2, width: s.inner - 24, height: ch)
        box.addSubview(codeView)

        let done = ThemeButton("Continue", .primary, target: self, action: #selector(onDone))
        done.keyEquivalent = "\r"
        s.footer([ThemeButton("Copy", .quiet, target: self, action: #selector(onCopy)), done])
        s.install(in: self)
        themeSheet = s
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
    private var themeSheet: ThemeSheet?

    init(vault: String, plugin: String, hosts: [String], reason: String, fingerprint: String) {
        super.init(contentRect: NSRect(x: 0, y: 0, width: 560, height: 480), styleMask: themeStyle, backing: .buffered, defer: false)
        themePanel(self, title: "Review addresses")
        delegate = self

        let s = ThemeSheet(width: 560)
        s.header("\(plugin) asks to let vault \(vault) reach \(hosts.count) addresses")
        s.text("List \(fingerprint). The approval prompt will name this list next.", font: Theme.sans(12.5, .medium), color: Theme.accent, after: 8)
        s.scrollingText(hosts.joined(separator: "\n"), mono: true, height: 200, after: 14)
        s.label("\(plugin)'s own words (not checked by Credential Vault):")
        s.scrollingText(reason.isEmpty ? "(none)" : reason, mono: false, height: 66)
        let cancel = ThemeButton("Cancel", .quiet, target: self, action: #selector(onCancel))
        cancel.keyEquivalent = "\u{1b}"
        s.footer([cancel, ThemeButton("Continue", .primary, target: self, action: #selector(onContinue))])
        s.install(in: self)
        themeSheet = s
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

// cv_prompt_snapshot draws one of the windows, with stand-in content, to
// a PNG without showing it: the window is built but never put on screen.
// kind names the window; theme is 1 for light, 2 for dark, otherwise the
// app's; iconPath is a PNG for the app icon ("" for the running app's).
// Secret fields hold a stand-in so their dots show; nothing typed is
// involved. For the render test (go test -tags render). Returns 0, 1 when
// the image cannot be made or written, 2 for an unknown kind.
@_cdecl("cv_prompt_snapshot")
public func cv_prompt_snapshot(
    _ kind: UnsafePointer<CChar>,
    _ theme: Int32,
    _ iconPath: UnsafePointer<CChar>,
    _ outPath: UnsafePointer<CChar>,
    _ width: UnsafeMutablePointer<Double>,
    _ height: UnsafeMutablePointer<Double>
) -> Int32 {
    let kindS = String(cString: kind)
    let iconS = String(cString: iconPath)
    let outS = String(cString: outPath)
    var rc: Int32 = 1
    onMain {
        ensureApp()
        snapshotIcon = iconS.isEmpty ? nil : NSImage(contentsOfFile: iconS)
        defer { snapshotIcon = nil }
        let panel: NSPanel
        var clear: () -> Void = {}
        switch kindS {
        case "secret":
            let p = SecretPanel(vault: "prod", plugin: "Kubernetes", reason: "The cluster's API token, to reach the cluster from this vault.", fieldLabel: "API token")
            p.field.stringValue = "0000000000000000"
            clear = { p.field.stringValue = "" }
            panel = p
        case "secret-hint":
            panel = SecretPanel(vault: "prod", plugin: "Linode", reason: "Linode needs an API token.", fieldLabel: "API token", hint: "Paste it, or a 1Password secret reference")
        case "pin-8", "pin-2", "pin-0":
            let retries: Int32 = kindS == "pin-8" ? 8 : kindS == "pin-2" ? 2 : 0
            let p = PinPanel(reason: "Credential Vault needs it to use your security key.", retries: retries)
            p.field.stringValue = "000000"
            clear = { p.field.stringValue = "" }
            panel = p
        case "confirm":
            panel = ConfirmPanel(vault: "prod", reason: "Unlock prod for Claude Code: run kubectl get pods in the payments namespace.", method: "security key")
        case "recovery-show":
            panel = RecoveryShowPanel(code: "legal winner thank year wave sausage worth useful legal winner thank yellow")
        case "recovery-check":
            panel = RecoveryCheckPanel(groupA: 3, groupB: 9)
        case "recovery-check-skip":
            panel = RecoveryCheckPanel(groupA: 3, groupB: 9, skipLabel: "Skip")
        case "recovery-ask":
            panel = RecoveryAskPanel()
        case "pairing":
            panel = PairingShowPanel(name: "Claude Desktop", code: "cvp_0000000000000000000000000000000000000000")
        case "hosts":
            panel = HostReviewPanel(vault: "prod", plugin: "Kubernetes", hosts: ["api.example.com", "uploads.example.com", "registry.example.com"], reason: "To call the cluster API and pull images.", fingerprint: "a1b2-c3d4")
        default:
            rc = 2
            return
        }
        if theme == 1 { panel.appearance = NSAppearance(named: .aqua) }
        if theme == 2 { panel.appearance = NSAppearance(named: .darkAqua) }
        defer {
            clear()
            panel.close()
        }
        guard let view = panel.contentView else { return }
        width.pointee = Double(view.bounds.width)
        height.pointee = Double(view.bounds.height)
        guard let rep = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
        (panel.appearance ?? NSApp.effectiveAppearance).performAsCurrentDrawingAppearance {
            view.cacheDisplay(in: view.bounds, to: rep)
        }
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
    _ hint: UnsafePointer<CChar>,
    _ token: Int64,
    _ out: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>,
    _ outLen: UnsafeMutablePointer<Int>,
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    let vaultS = String(cString: vault)
    let pluginS = String(cString: plugin)
    let reasonS = String(cString: reason)
    let labelS = String(cString: label)
    let hintS = String(cString: hint)
    var rc: Int32 = 1
    onMain {
        let panel = SecretPanel(vault: vaultS, plugin: pluginS, reason: reasonS, fieldLabel: labelS, hint: hintS)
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
    _ skipLabel: UnsafePointer<CChar>?,
    _ token: Int64,
    _ outA: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>,
    _ outALen: UnsafeMutablePointer<Int>,
    _ outB: UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>,
    _ outBLen: UnsafeMutablePointer<Int>,
    _ err: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>
) -> Int32 {
    var rc: Int32 = 1
    onMain {
        let panel = RecoveryCheckPanel(groupA: Int(groupA), groupB: Int(groupB), skipLabel: skipLabel.map { String(cString: $0) } ?? "")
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
        if panel.skipped {
            panel.fieldA.stringValue = ""
            panel.fieldB.stringValue = ""
            rc = 4
            err.pointee = cstr("skipped")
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
