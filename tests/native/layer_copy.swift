import QuartzCore

// A Swift override must remain callable by native QuartzCore when it creates
// the presentation layer for an implicit animation.
@objc(LayerCopyProbe)
final class LayerCopyProbe: CALayer, @unchecked Sendable {
    private static var copies: Int32 = 0
    private let overlayMask = CALayer()

    override init() {
        super.init()
        mask = overlayMask
    }

    override init(layer: Any) {
        super.init(layer: layer)
        Self.copies += 1
        mask = overlayMask
    }

    required init?(coder: NSCoder) { return nil }

    static func count() -> Int32 { copies }
}

@_cdecl("makeModel")
public func makeModel() -> UnsafeMutableRawPointer {
    return Unmanaged.passRetained(LayerCopyProbe()).toOpaque()
}

@_cdecl("copyCount")
public func copyCount() -> Int32 { LayerCopyProbe.count() }
