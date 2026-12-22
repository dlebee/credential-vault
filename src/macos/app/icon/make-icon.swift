// Draws the credential-vault app icon: the logo (logo.svg) in green on a
// graphite rounded square.
//   swift make-icon.swift <size in pixels> <out.png>
import AppKit

let args = CommandLine.arguments
let px = Int(args[1])!
let here = URL(fileURLWithPath: args[0]).deletingLastPathComponent()
let logo = NSImage(contentsOf: here.appendingPathComponent("logo.svg"))!

let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: px, pixelsHigh: px, bitsPerSample: 8, samplesPerPixel: 4,
                           hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
let ctx = NSGraphicsContext.current!.cgContext
ctx.scaleBy(x: CGFloat(px) / 1024, y: CGFloat(px) / 1024)

// Background: the macOS icon grid's rounded square, with a soft shadow.
let rect = CGRect(x: 100, y: 100, width: 824, height: 824)
let bg = NSBezierPath(roundedRect: rect, xRadius: 185, yRadius: 185)
ctx.saveGState()
ctx.setShadow(offset: CGSize(width: 0, height: -12 * CGFloat(px) / 1024), blur: 28 * CGFloat(px) / 1024, color: NSColor.black.withAlphaComponent(0.35).cgColor)
NSColor(srgbRed: 0.09, green: 0.10, blue: 0.12, alpha: 1).setFill()
bg.fill()
ctx.restoreGState()
bg.addClip()
NSGradient(starting: NSColor(srgbRed: 0.17, green: 0.20, blue: 0.24, alpha: 1),
           ending: NSColor(srgbRed: 0.09, green: 0.10, blue: 0.12, alpha: 1))!.draw(in: rect, angle: -90)

// The logo's shape is 59.5 units high, starting 3 from the top of its 64.
let side: CGFloat = 640
logo.draw(in: CGRect(x: 512 - side / 2, y: 512 - side / 2 + side * 0.012, width: side, height: side))

try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: args[2]))
