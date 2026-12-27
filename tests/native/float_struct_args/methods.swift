// Regression cases from Raijin451, https://github.com/nullmoth/liberator/issues/93
/* Methods native code enters directly: a Swift class keeps its own implementations, with no bridge wrapper in front. */
import CoreGraphics
import Foundation

@objc(FloatStructTarget) public class FloatStructTarget: NSObject {
    @objc public var out = ""

    /* The shape of DockHelper's -popupWithMenu:direction:rect:...: a struct of four floats among nine arguments. */
    @objc public func menu(_ first: NSObject, direction: Int, rect r: FourFloats, flag: Bool, option: Int,
                           off: Bool, on: Bool, eighth: NSObject, ninth: NSObject) {
        out = "\(direction) \(r.left),\(r.top),\(r.right),\(r.bottom) \(flag) \(option) \(off) \(on) \(eighth) \(ninth)"
    }

    @objc public func pair(_ p: TwoFloats, pair q: TwoFloats, float x: Float, double y: Double) {
        out = "\(p.a),\(p.b) \(q.a),\(q.b) \(x) \(y)"
    }

    @objc public func three(_ p: ThreeFloats, int n: Int) {
        out = "\(p.a),\(p.b),\(p.c) \(n)"
    }

    @objc public func doubles(_ p: TwoDoubles, four q: FourFloats, range s: NSRange) {
        out = "\(p.a),\(p.b) \(q.left),\(q.top),\(q.right),\(q.bottom) \(s.location),\(s.length)"
    }

    @objc public func bigRect(_ g: CGRect, pair p: TwoFloats, int n: Int) {
        out = "\(g.origin.x),\(g.origin.y),\(g.size.width),\(g.size.height) \(p.a),\(p.b) \(n)"
    }

    @objc public func plain(_ x: Float, float y: Float) {
        out = "\(x) \(y)"
    }
}
