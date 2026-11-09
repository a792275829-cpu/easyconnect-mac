import AppKit
let path = CommandLine.arguments[1]
let image = NSImage(size: NSSize(width: 1024, height: 1024))
image.lockFocus()
let rect = NSRect(x: 40, y: 40, width: 944, height: 944)
let box = NSBezierPath(roundedRect: rect, xRadius: 218, yRadius: 218)
NSGradient(starting: NSColor(red: 0.05, green: 0.19, blue: 0.64, alpha: 1), ending: NSColor(red: 0.08, green: 0.43, blue: 0.97, alpha: 1))!.draw(in: box, angle: 45)
NSColor.white.withAlphaComponent(0.12).setStroke()
for ratio in [0.28, 0.52, 0.76, 1.0] {
    let vertical = NSBezierPath(ovalIn: NSRect(x: 512 - 340 * ratio, y: 172, width: 680 * ratio, height: 680)); vertical.lineWidth = 3; vertical.stroke()
    let horizontal = NSBezierPath(ovalIn: NSRect(x: 172, y: 512 - 340 * ratio, width: 680, height: 680 * ratio)); horizontal.lineWidth = 3; horizontal.stroke()
}
let shield = NSBezierPath()
shield.move(to: NSPoint(x: 512, y: 790)); shield.line(to: NSPoint(x: 724, y: 700)); shield.line(to: NSPoint(x: 702, y: 459))
shield.curve(to: NSPoint(x: 512, y: 250), controlPoint1: NSPoint(x: 693, y: 363), controlPoint2: NSPoint(x: 605, y: 285))
shield.curve(to: NSPoint(x: 322, y: 459), controlPoint1: NSPoint(x: 419, y: 285), controlPoint2: NSPoint(x: 331, y: 363))
shield.line(to: NSPoint(x: 300, y: 700)); shield.close()
NSColor.white.setFill(); shield.fill()
let font = NSFont.systemFont(ofSize: 174, weight: .semibold)
let text = NSAttributedString(string: "ec", attributes: [.font: font, .foregroundColor: NSColor(red: 0.07, green: 0.30, blue: 0.83, alpha: 1)])
let size = text.size(); text.draw(at: NSPoint(x: 512 - size.width / 2, y: 440))
image.unlockFocus()
let bitmap = NSBitmapImageRep(data: image.tiffRepresentation!)!
try bitmap.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: path))
