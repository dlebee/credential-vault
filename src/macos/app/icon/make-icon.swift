// Draws the credential-vault app icon (1024x1024 PNG) with Core Graphics.
// Our own artwork: a graphite rounded square with a green padlock.
import AppKit

let size: CGFloat = 1024
let img = NSImage(size: NSSize(width: size, height: size))
img.lockFocus()
let ctx = NSGraphicsContext.current!.cgContext

// Background: macOS-style rounded square with a soft vertical gradient.
let inset: CGFloat = 100
let rect = CGRect(x: inset, y: inset, width: size - 2 * inset, height: size - 2 * inset)
let bg = NSBezierPath(roundedRect: rect, xRadius: 185, yRadius: 185)
ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -12), blur: 28, color: NSColor.black.withAlphaComponent(0.35).cgColor)
NSColor(calibratedRed: 0.13, green: 0.15, blue: 0.18, alpha: 1).setFill()
bg.fill()
ctx.restoreGState()
bg.addClip()
NSGradient(starting: NSColor(calibratedRed: 0.22, green: 0.25, blue: 0.30, alpha: 1),
           ending: NSColor(calibratedRed: 0.09, green: 0.10, blue: 0.12, alpha: 1))!.draw(in: rect, angle: -90)

// Shackle.
let green = NSColor(calibratedRed: 0.36, green: 0.84, blue: 0.60, alpha: 1)
let shackle = NSBezierPath()
let cx = size / 2
shackle.move(to: NSPoint(x: cx - 150, y: 470))
shackle.line(to: NSPoint(x: cx - 150, y: 600))
shackle.appendArc(withCenter: NSPoint(x: cx, y: 600), radius: 150, startAngle: 180, endAngle: 0, clockwise: true)
shackle.line(to: NSPoint(x: cx + 150, y: 470))
shackle.lineWidth = 62
shackle.lineCapStyle = .round
green.setStroke()
shackle.stroke()

// Body.
let body = NSBezierPath(roundedRect: CGRect(x: cx - 230, y: 240, width: 460, height: 330), xRadius: 64, yRadius: 64)
NSGradient(starting: NSColor(calibratedRed: 0.42, green: 0.90, blue: 0.66, alpha: 1),
           ending: NSColor(calibratedRed: 0.18, green: 0.62, blue: 0.42, alpha: 1))!.draw(in: body, angle: -90)

// Keyhole.
let dark = NSColor(calibratedRed: 0.10, green: 0.12, blue: 0.14, alpha: 1)
dark.setFill()
NSBezierPath(ovalIn: CGRect(x: cx - 46, y: 405, width: 92, height: 92)).fill()
let slot = NSBezierPath()
slot.move(to: NSPoint(x: cx - 30, y: 420))
slot.line(to: NSPoint(x: cx - 44, y: 300))
slot.line(to: NSPoint(x: cx + 44, y: 300))
slot.line(to: NSPoint(x: cx + 30, y: 420))
slot.close()
slot.fill()

img.unlockFocus()
let rep = NSBitmapImageRep(data: img.tiffRepresentation!)!
try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
